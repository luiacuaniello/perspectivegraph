package ingestion_test

// Integration tests for the correlation pipeline, exercised end-to-end minus the
// bus and database: real testdata files → collectors → normalization (identity
// resolution) → in-memory graph → attack-path analyzer. This is the behaviour
// `make seed` triggers against the running stack - including the resolver step
// that *infers* the Container→Image join from a container's image_ref (so this
// also covers identity resolution, not just the collectors).

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/custodian"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/dataclass"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/falco"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/semgrep"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/trivy"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// inferredHostsProb is the Container→Image edge probability the resolver assigns
// when it *infers* the join from a tagged image_ref (a "tag" match, confidence
// 0.85): 0.6 + 0.35*0.85. The seed's payments container declares only its
// image_ref, so this hop is resolver-inferred rather than hand-asserted.
const inferredHostsProb = 0.6 + 0.35*0.85

// Trivy + infra context correlate into the Log4Shell → admin-role path. The
// SAST-only crown jewel (customers-db) stays unreachable without Semgrep.
func TestCorrelatedAttackPath(t *testing.T) {
	ctx := context.Background()
	store := memory.New()

	applyContext(t, ctx, store)
	applyTrivy(t, ctx, store)

	paths := snapshotPaths(t, ctx, store)
	if len(paths) != 1 {
		t.Fatalf("expected 1 correlated attack path, got %d", len(paths))
	}
	p := paths[0]

	// LB(internet) →EXPOSES(.9)→ Container →HOSTS(inferred)→ Image →DEPENDS_ON(.95)→
	// log4j →AFFECTS(.9)→ CVE-2021-44228 →EXPLOITS(.8)→ admin role. The HOSTS hop is
	// inferred by the resolver from the container's image_ref (tag match, 0.85).
	want := 0.9 * inferredHostsProb * 0.95 * 0.9 * 0.8
	assertScore(t, p, want)
	if p.Target().Label != ontology.LabelIAMRole {
		t.Errorf("target label = %s, want IAM_Role", p.Target().Label)
	}
}

// Adding Semgrep yields a SECOND, independent path: an internet-reachable code
// weakness (command injection) that leads to the customers PII database. This
// is the cross-tool correlation that is PerspectiveGraph's whole point.
func TestThreeToolCorrelation(t *testing.T) {
	ctx := context.Background()
	store := memory.New()

	applyContext(t, ctx, store)
	applyTrivy(t, ctx, store)
	applySemgrep(t, ctx, store)

	paths := snapshotPaths(t, ctx, store)
	if len(paths) != 2 {
		t.Fatalf("expected 2 attack paths (one per crown jewel), got %d", len(paths))
	}

	byTarget := map[ontology.Label]analyzer.AttackPath{}
	for _, p := range paths {
		byTarget[p.Target().Label] = p
	}

	// Path A - Trivy/Log4Shell → admin IAM role.
	rolePath, ok := byTarget[ontology.LabelIAMRole]
	if !ok {
		t.Fatal("missing path to IAM_Role")
	}
	assertScore(t, rolePath, 0.9*inferredHostsProb*0.95*0.9*0.8)

	// Path B - Semgrep/command-injection → customers PII database.
	// LB →EXPOSES(.9)→ Container →HOSTS(inferred)→ Image →BUILT_FROM(.9)→ repo
	//    →AFFECTS(.8 = ERROR×HIGH)→ Weakness →EXPLOITS(.7)→ customers-db
	dbPath, ok := byTarget[ontology.LabelVirtualMachine]
	if !ok {
		t.Fatal("missing path to customers-db (VirtualMachine)")
	}
	assertScore(t, dbPath, 0.9*inferredHostsProb*0.9*0.7*0.7)

	var weaknessSeen bool
	for _, n := range dbPath.Nodes {
		if n.Label == ontology.LabelWeakness {
			weaknessSeen = true
		}
	}
	if !weaknessSeen {
		t.Error("SAST path should traverse a Weakness node")
	}
	t.Logf("path A (%.2f): %s", rolePath.Score, pathString(rolePath))
	t.Logf("path B (%.2f): %s", dbPath.Score, pathString(dbPath))
}

// Adding Falco runtime alerts on the payments container (which both paths
// traverse) flips both paths to runtime-confirmed - the responder's signal that
// these aren't theoretical, they're being exercised right now.
func TestRuntimeConfirmation(t *testing.T) {
	ctx := context.Background()
	store := memory.New()

	applyContext(t, ctx, store)
	applyTrivy(t, ctx, store)
	applySemgrep(t, ctx, store)
	applyFalco(t, ctx, store)

	paths := snapshotPaths(t, ctx, store)
	if len(paths) != 2 {
		t.Fatalf("expected 2 paths, got %d", len(paths))
	}
	for _, p := range paths {
		if !p.RuntimeConfirmed {
			t.Errorf("path to %s should be runtime-confirmed by the Falco alert", p.Target().Name)
		}
	}
}

// A workload meets the scan of the image it runs by whatever name each of them gives it, and
// in whichever order the two reports come. It meets no other image's.
func TestAWorkloadMeetsTheScanOfItsImage(t *testing.T) {
	const x, y = "@sha256:" + digestStem + "aa", "@sha256:" + digestStem + "bb"
	web := func(image, imageID string) string {
		return `"spec":{"containers":[{"name":"web","image":"` + image + `"}]},"status":{"containerStatuses":[{"name":"web","imageID":"` + imageID + `"}]}`
	}
	for _, tc := range []struct{ name, pod, scanned, digest, through string }{
		{"by the same tag, from two registries", web("eu.gcr.io/acme/web:1.4", ""), "ghcr.io/acme/web:1.4", "", "acme/web:1.4"},
		{"no tag, scanned as latest", web("nginx", ""), "docker.io/library/nginx:latest", "", "nginx:latest"},
		{"latest, scanned without a tag", web("nginx:latest", ""), "nginx", "", "nginx:latest"},
		{"pinned by digest, scanned by the tag", web("ghcr.io/acme/web"+x, ""), "ghcr.io/acme/web:1.4", "ghcr.io/acme/web" + x, "acme/web" + x + " acme/web:1.4"},
		{"by tag and digest, scanned by the tag", web("ghcr.io/acme/web:1.4"+x, ""), "ghcr.io/acme/web:1.4", "", "acme/web:1.4"},
		{"by tag and digest, scanned by the digest", web("ghcr.io/acme/web:1.4"+x, ""), "ghcr.io/acme/web" + x, "ghcr.io/acme/web" + x, "acme/web" + x},
		{"by tag and digest, scanned by both", web("ghcr.io/acme/web:1.4"+x, ""), "ghcr.io/acme/web:1.4" + x, "ghcr.io/acme/web" + x, "acme/web" + x},
		{"by the tag, scanned by the digest that runs", web("ghcr.io/acme/web:1.4", "ghcr.io/acme/web"+x), "ghcr.io/acme/web" + x, "", "acme/web" + x},
		// The tag's own edge stays the way, so the route keeps the id it had before digests were read.
		{"by the tag, scanned by it, the digest known to both", web("ghcr.io/acme/web:1.4", "ghcr.io/acme/web"+x), "ghcr.io/acme/web:1.4", "ghcr.io/acme/web" + x, "acme/web:1.4"},
		{"a second container's", `"spec":{"containers":[{"name":"proxy","image":"envoy:1.30"},{"name":"web","image":"acme/web:1.4"}]}`, "acme/web:1.4", "", "acme/web:1.4"},
		{"a sidecar's", `"spec":{"containers":[{"name":"web","image":"acme/web:1.4"}],"initContainers":[{"name":"p","image":"envoy:1.30","restartPolicy":"Always"}]}`, "envoy:1.30", "", "envoy:1.30"},

		{"another tag", web("acme/web:1.4", "acme/web"+x), "acme/web:1.5", "acme/web" + y, ""},
		{"another digest", web("acme/web"+x, ""), "acme/web:1.4", "acme/web" + y, ""},
		{"another repository", web("acme/web:1.4", ""), "acme/api:1.4", "", ""},
		{"a digest nothing ties to the tag", web("acme/web:1.4", ""), "acme/web" + x, "", ""},
	} {
		dump := `{"items":[{"kind":"Service","metadata":{"name":"door"},"spec":{"type":"LoadBalancer","selector":{"app":"web"}}},
			{"kind":"Pod","metadata":{"name":"web","labels":{"app":"web"}},` + tc.pod + `}]}`
		scan := `{"ArtifactName":"` + tc.scanned + `","ArtifactType":"container_image","Metadata":{"RepoDigests":["` + tc.digest + `"]},"Results":[
			{"Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j-core","InstalledVersion":"2.14.1","Severity":"CRITICAL"}]}]}`
		if tc.digest == "" {
			scan = strings.Replace(scan, `["`+tc.digest+`"]`, `[]`, 1)
		}
		for order, reports := range map[string][]func(*testing.T, graph.Store){
			"dump first": {parsed(k8s.New(), dump), parsed(trivy.New(), scan)},
			"scan first": {parsed(trivy.New(), scan), parsed(k8s.New(), dump)},
		} {
			store := memory.New()
			for _, report := range reports {
				report(t, store)
			}
			cve, vault := ontology.NewID(ontology.LabelCVE, "CVE-2021-44228"), ontology.NewID(ontology.LabelBucket, "vault")
			if err := normalizerFor(t, context.Background(), store).Handle(context.Background(), ontology.Event{
				Nodes: []ontology.Node{{ID: vault, Label: ontology.LabelBucket, Name: "vault", Properties: map[string]any{ontology.PropCrownJewel: true}}},
				Edges: []ontology.Edge{{Type: ontology.EdgeExploits, From: cve, To: vault, ExploitProbability: 0.9}},
			}); err != nil {
				t.Fatal(err)
			}
			through := ""
			if paths := snapshotPaths(t, context.Background(), store); len(paths) > 0 {
				var images []string
				for _, n := range paths[0].Nodes {
					if n.Label == ontology.LabelImage {
						images = append(images, normalization.NormalizeImageRef(n.Name))
					}
				}
				through = strings.Join(images, " ")
			}
			if through != tc.through {
				t.Errorf("%s, %s: the route goes through %q, want %q", tc.name, order, through, tc.through)
			}
		}
	}
}

// A scan of files is not the scan of an image that is called as the folder is.
func TestAScanOfFilesMeetsNoWorkload(t *testing.T) {
	ctx, store := context.Background(), memory.New()
	parsed(k8s.New(), `{"items":[{"kind":"Pod","metadata":{"name":"web"},"spec":{"containers":[{"name":"web","image":"web"}]}}]}`)(t, store)
	parsed(trivy.New(), `{"ArtifactName":"web","ArtifactType":"filesystem","Results":[
		{"Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"lib","InstalledVersion":"1.0"}]}]}`)(t, store)
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	image, files := ontology.NewID(ontology.LabelImage, "web:latest"), ""
	for _, e := range snap.Edges {
		if e.Type == ontology.EdgeDependsOn {
			files = snap.NodeByID()[e.From].Name
			if e.From == image {
				t.Error("the workload's image has what a folder's scan found")
			}
		}
	}
	if files != "./web" || snap.NodeByID()[image].ID == "" {
		t.Errorf("the scan is of %q, want ./web beside the image web:latest", files)
	}
}

// What a scan of a tag found is met by the digest the tag had then, and by no other: once
// the tag is on another image, a workload that stays on the old one is not given its CVEs.
func TestADigestLeavesWithTheTagThatMoves(t *testing.T) {
	const x, y = "acme/web@sha256:" + digestStem + "aa", "acme/web@sha256:" + digestStem + "bb"
	ctx, store := context.Background(), memory.New()
	scan := func(digest, version string) {
		t.Helper()
		taken := time.Now()
		parsed(trivy.New(), `{"ArtifactName":"acme/web:main","ArtifactType":"container_image","Metadata":{"RepoDigests":["`+digest+`"]},"Results":[
			{"Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-1","PkgName":"lib","InstalledVersion":"`+version+`"}]}]}`)(t, store)
		if err := normalizerFor(t, ctx, store).Sweep(ctx, "default", "trivy", "image:acme/web:main", taken); err != nil {
			t.Fatal(err)
		}
	}
	reaches := func(from, version string) bool {
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{ontology.NewID(ontology.LabelImage, from): true}
		for range snap.Edges {
			for _, e := range snap.Edges {
				found[e.To] = found[e.To] || found[e.From]
			}
		}
		return found[ingestion.ComponentID(ontology.LabelLibrary, "lib", version, "")]
	}
	scan(x, "1.0")
	if !reaches(x, "1.0") || reaches(y, "1.0") {
		t.Fatal("the scan of the tag is not met by the digest it had, or by another")
	}
	scan(y, "2.0")
	if !reaches(y, "2.0") || reaches(x, "2.0") || reaches(x, "1.0") {
		t.Fatal("after the tag moved, its scan is not met by its new digest alone")
	}
}

// An owner's tag takes back what the engine guessed from a store's name, for as long as the tag
// is there. It takes back nothing that a classifier found, whichever report came first, nor
// what a tag itself said before.
func TestTheOwnersTagTakesBackAGuess(t *testing.T) {
	store := func(tag string) func(*testing.T, graph.Store) {
		return parsed(custodian.New(), `{"policies":[{"resource":"aws.s3","resources":[{"Name":"customer-logos","Tags":[`+tag+`]}]}]}`)
	}
	untagged, no := store(""), store(`{"Key":"crown-jewel","Value":"false"}`)
	yes := store(`{"Key":"classification","Value":"confidential"}`)
	found := parsed(dataclass.New(), `{"source":"macie","records":[{"asset":"customer-logos","kind":"pii"}]}`)
	for _, tc := range []struct {
		name    string
		reports []func(*testing.T, graph.Store)
		want    bool
	}{
		{"no tag", []func(*testing.T, graph.Store){untagged}, true},
		{"tagged from the start", []func(*testing.T, graph.Store){no}, false},
		{"tagged later", []func(*testing.T, graph.Store){untagged, no}, false},
		{"the tag taken off again", []func(*testing.T, graph.Store){untagged, no, untagged}, true},
		{"then a classifier finds something", []func(*testing.T, graph.Store){no, found}, true},
		{"a classifier had found something", []func(*testing.T, graph.Store){found, no}, true},
		{"the same, and the guess came between", []func(*testing.T, graph.Store){found, untagged, no}, true},
		{"tagged as sensitive before", []func(*testing.T, graph.Store){yes, no}, true},
	} {
		s := memory.New()
		for _, report := range tc.reports {
			report(t, s)
		}
		snap, err := s.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if n := snap.Nodes[0]; n.Bool(ontology.PropCrownJewel) != tc.want {
			t.Errorf("%s: sensitive = %v, want %v (%v)", tc.name, !tc.want, tc.want, n.Properties)
		}
	}
}

// ── helpers ─────────────────────────────────────────────────────────

// digestStem is a digest without its last two characters.
const digestStem = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a"

// parsed applies a report to a graph, as the engine does with one that is posted.
func parsed(c ingestion.Collector, report string) func(*testing.T, graph.Store) {
	return func(t *testing.T, store graph.Store) {
		t.Helper()
		events, err := c.Parse(strings.NewReader(report), ingestion.Options{})
		if err != nil {
			t.Fatalf("%s parse: %v", c.Source(), err)
		}
		n := normalizerFor(t, context.Background(), store)
		for _, ev := range events {
			if err := n.Handle(context.Background(), ev); err != nil {
				t.Fatalf("apply %s: %v", c.Source(), err)
			}
		}
	}
}

func applyContext(t *testing.T, ctx context.Context, store graph.Store) {
	t.Helper()
	data, err := os.ReadFile("../../testdata/context.json")
	if err != nil {
		t.Fatal(err)
	}
	var ev ontology.Event
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatalf("decode context: %v", err)
	}
	if err := normalizerFor(t, ctx, store).Handle(ctx, ev); err != nil {
		t.Fatalf("apply context: %v", err)
	}
}

// normalizerFor builds a normalizer whose every tenant resolves to store, so the
// test runs the same identity-resolution + upsert path the live pipeline does.
func normalizerFor(t *testing.T, ctx context.Context, store graph.Store) *normalization.Normalizer {
	t.Helper()
	m, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	return normalization.New(m)
}

func applyTrivy(t *testing.T, ctx context.Context, store graph.Store) {
	t.Helper()
	applyReport(t, ctx, store, trivy.New(), "../../testdata/trivy-sample.json", ingestion.Options{})
}

func applySemgrep(t *testing.T, ctx context.Context, store graph.Store) {
	t.Helper()
	applyReport(t, ctx, store, semgrep.New(), "../../testdata/semgrep-sample.json",
		ingestion.Options{Repository: "payments-api"})
}

func applyFalco(t *testing.T, ctx context.Context, store graph.Store) {
	t.Helper()
	applyReport(t, ctx, store, falco.New(), "../../testdata/falco-sample.json", ingestion.Options{})
}

func applyReport(t *testing.T, ctx context.Context, store graph.Store, c ingestion.Collector, path string, opts ingestion.Options) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	events, err := c.Parse(f, opts)
	if err != nil {
		t.Fatalf("%s parse: %v", c.Source(), err)
	}
	n := normalizerFor(t, ctx, store)
	for _, ev := range events {
		if err := n.Handle(ctx, ev); err != nil {
			t.Fatalf("apply %s: %v", c.Source(), err)
		}
	}
}

func snapshotPaths(t *testing.T, ctx context.Context, store graph.Store) []analyzer.AttackPath {
	t.Helper()
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return analyzer.FindCriticalPaths(snap)
}

func assertScore(t *testing.T, p analyzer.AttackPath, want float64) {
	t.Helper()
	if math.Abs(p.Score-want) > 1e-9 {
		t.Errorf("path %s score = %.5f, want %.5f", p.ID, p.Score, want)
	}
	if !p.Source().Bool(ontology.PropInternetExposed) {
		t.Errorf("path %s should start at an internet-exposed node", p.ID)
	}
	if !p.Target().Bool(ontology.PropCrownJewel) {
		t.Errorf("path %s should end at a crown-jewel node", p.ID)
	}
}

func pathString(p analyzer.AttackPath) string {
	s := ""
	for i, n := range p.Nodes {
		if i > 0 {
			s += " → "
		}
		s += n.Name
	}
	return s
}
