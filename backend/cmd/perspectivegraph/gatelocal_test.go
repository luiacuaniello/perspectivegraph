package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion/k8s"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const (
	localSlug  = "acme/payments"
	localSHA   = "abc123def456"
	localImage = "payments-api:1.4.2" // the ArtifactName in testdata/trivy-sample.json
)

// estateEvents is the topology that puts a scanned image on an internet -> crown-jewel
// route. It is the same wiring `ingestreal` uses against a live stack, so this exercises
// the shape the product actually produces rather than one invented for the test:
//
//	load balancer (internet) --exposes--> image --affects--> CVE --exploits--> secret
//
// The image node itself is NOT declared here. It arrives with the scanner report, which
// is the whole point: the report is what carries the commit into the graph.
func estateEvents() []ontology.Event {
	imageID := ontology.NewID(ontology.LabelImage, localImage)
	cveID := ontology.NewID(ontology.LabelCVE, "CVE-2021-44228")
	lbID := ontology.NewID(ontology.LabelLoadBalancer, "edge-alb")
	jewelID := ontology.NewID(ontology.LabelSecret, "secrets-vault")

	return []ontology.Event{{
		Source:     "test-estate",
		Kind:       ontology.KindAsset,
		ObservedAt: time.Now().UTC(),
		Nodes: []ontology.Node{
			{ID: lbID, Label: ontology.LabelLoadBalancer, Name: "edge-alb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: jewelID, Label: ontology.LabelSecret, Name: "secrets-vault",
				Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged:operator"}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: lbID, To: imageID, ExploitProbability: 0.9},
			{Type: ontology.EdgeExploits, From: cveID, To: jewelID, ExploitProbability: 0.9},
		},
	}}
}

// writeEstate materialises the estate as the events JSON `-estate` reads.
func writeEstate(t *testing.T, events []ontology.Event) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "estate.json")
	b, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func trivySampleSpec(t *testing.T) reportSpec {
	t.Helper()
	p, err := filepath.Abs("../../testdata/trivy-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the trivy fixture moved: %v", err)
	}
	return reportSpec{source: "trivy", path: p}
}

func baseOpts(t *testing.T) localOpts {
	t.Helper()
	return localOpts{
		slug: localSlug, sha: localSHA, repository: localSlug,
		estate: writeEstate(t, estateEvents()),
	}
}

// The headline case: with no engine deployed anywhere, the runner reads the estate,
// ingests this pull request's scan, and finds that the change sits on a route to a
// sensitive asset.
func TestLocalModeFindsThePathThroughTheCommit(t *testing.T) {
	o := baseOpts(t)
	o.reports = []reportSpec{trivySampleSpec(t)}

	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Analysed {
		t.Fatal("the scanned image did not reach the graph, so the gate would report UNKNOWN for a commit it did analyse")
	}
	if v.CriticalPaths == 0 {
		t.Fatalf("no critical path attributed to the commit: %+v", v)
	}
	var named bool
	for _, p := range v.Paths {
		for _, n := range p.Nodes {
			if n.Name == localImage {
				named = true
			}
		}
		if p.Priority <= 0 {
			t.Errorf("path %s has priority %v - Prioritize did not run, so the gate ranks differently from the dashboard", p.ID, p.Priority)
		}
	}
	if !named {
		t.Errorf("the scanned image is not on the reported route: %+v", v.Paths)
	}
	if v.AnalysedAt == "" {
		t.Error("no analysedAt, so the verdict is not comparable with the server's")
	}
}

// Whatever the rule, the change is judged as if it were merged: a route it closes does not
// count, though the change is on it.
func TestLocalModeDoesNotCountARouteTheChangeCloses(t *testing.T) {
	manifests := func(service string) string {
		return `{"items": [
		  {"kind": "Service", "metadata": {"name": "web", "namespace": "prod"}, "spec": {"type": "` + service + `", "selector": {"app": "web"}}},
		  {"kind": "Pod", "metadata": {"name": "web-1", "namespace": "prod", "labels": {"app": "web"}}, "spec": {"serviceAccountName": "web", "containers": [{"name": "web", "image": "web:1"}]}},
		  {"kind": "ClusterRole", "metadata": {"name": "ops"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
		  {"kind": "ClusterRoleBinding", "metadata": {"name": "web-ops"}, "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "prod"}], "roleRef": {"kind": "ClusterRole", "name": "ops"}}]}`
	}
	estate, err := k8s.New().Parse(strings.NewReader(manifests("LoadBalancer")), ingestion.Options{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rendered.json")
	for _, attribution := range []string{"diff", "commit"} {
		for service, want := range map[string]int{"NodePort": 1, "ClusterIP": 0} {
			if err := os.WriteFile(path, []byte(manifests(service)), 0o600); err != nil {
				t.Fatal(err)
			}
			v, err := localVerdict(context.Background(), localOpts{slug: localSlug, sha: localSHA, repository: localSlug,
				attribution: attribution, estate: writeEstate(t, estate), reports: []reportSpec{{source: "k8s", path: path}}})
			if err != nil {
				t.Fatal(err)
			}
			if got := v.CriticalPaths + v.Preexisting; !v.Analysed || got != want {
				t.Errorf("%s, a Service of type %s: analysed %v, %d route(s), want %d", attribution, service, v.Analysed, got, want)
			}
		}
	}
}

// workloadEstateEvents is the shape live collectors actually produce: the workload
// declares the image it runs, and the resolver joins it to whatever Image node a scanner
// reports under that name. Unlike estateEvents, nothing here names the Image node, so a
// report that names the image wrongly is not an error - it just joins nothing.
//
//	load balancer (internet) --exposes--> container (runs payments-api:1.4.2)
//	                                          --hosts--> image --> library --> CVE --exploits--> secret
func workloadEstateEvents() []ontology.Event {
	lbID := ontology.NewID(ontology.LabelLoadBalancer, "edge-alb")
	podID := ontology.NewID(ontology.LabelContainer, "payments")
	cveID := ontology.NewID(ontology.LabelCVE, "CVE-2021-44228")
	jewelID := ontology.NewID(ontology.LabelSecret, "secrets-vault")

	return []ontology.Event{{
		Source:     "test-estate",
		Kind:       ontology.KindAsset,
		ObservedAt: time.Now().UTC(),
		Nodes: []ontology.Node{
			{ID: lbID, Label: ontology.LabelLoadBalancer, Name: "edge-alb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: podID, Label: ontology.LabelContainer, Name: "payments",
				Properties: map[string]any{ontology.PropImageRef: localImage}},
			{ID: jewelID, Label: ontology.LabelSecret, Name: "secrets-vault",
				Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged:operator"}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: lbID, To: podID, ExploitProbability: 0.9},
			{Type: ontology.EdgeExploits, From: cveID, To: jewelID, ExploitProbability: 0.9},
		},
	}}
}

// The same pull request, scanned the way CI usually has to without a Docker daemon:
// `docker save` the image, then `trivy image --input image.tar`. Trivy then reports the
// FILE PATH as ArtifactName, and a path matches no workload: the libraries and CVEs
// arrived joined to nothing, the commit still counted as analysed, and the gate answered
// CLEAN on a route it had simply failed to connect - a false negative that looks exactly
// like a pass. The report does carry the tag the archive was saved with, in
// Metadata.Reference and RepoTags, as real Trivy writes them (captured from
// `trivy image --input` against a `docker save` tarball).
//
// The by-reference scan of the same image is the control: without it, a test that
// simply stopped finding paths would read the same as this one.
//
// Verified to bite: without the name recovery in the trivy collector, the archive case
// fails with "answered CLEAN" while the control still blocks.
func TestLocalModeJoinsAnImageScannedFromAnArchive(t *testing.T) {
	raw, err := os.ReadFile(trivySampleSpec(t).path)
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	rep["ArtifactName"] = "/builds/acme/payments/image.tar"
	rep["Metadata"] = map[string]any{"Reference": localImage, "RepoTags": []string{localImage}}
	archived, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(t.TempDir(), "trivy-archive.json")
	if err := os.WriteFile(archivePath, archived, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		report reportSpec
	}{
		{"scanned by reference (control)", trivySampleSpec(t)},
		{"scanned from a docker-save archive", reportSpec{source: "trivy", path: archivePath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := baseOpts(t)
			o.estate = writeEstate(t, workloadEstateEvents())
			o.reports = []reportSpec{tc.report}
			v, err := localVerdict(context.Background(), o)
			if err != nil {
				t.Fatal(err)
			}
			if !v.Analysed {
				t.Fatal("the scan did not reach the graph at all")
			}
			if v.CriticalPaths == 0 {
				t.Fatalf("answered CLEAN: no critical path attributed to the commit, on a route that runs through the scanned image (%+v)", v)
			}
			for _, p := range v.Paths {
				for _, n := range p.Nodes {
					if strings.Contains(n.Name, "image.tar") {
						t.Errorf("the route names the archive path %q, not the image the workload runs", n.Name)
					}
				}
			}
		})
	}
}

// THE property that justifies local mode existing at all. It must be a different way to
// OBTAIN the graph, not a second engine with its own opinions - so on the same events it
// has to produce what the analyzer service produces, in the same order, with the same
// triage priority.
//
// Verified to bite: removing analyzer.Prioritize from localVerdict fails this test with
// "local priority 0, service 39.2". That mutation compiles and still returns paths, so
// nothing else would have caught a gate that ranks a pull request differently from the
// dashboard looking at the same estate.
func TestLocalModeAgreesWithTheAnalyzerService(t *testing.T) {
	ctx := context.Background()
	o := baseOpts(t)
	o.reports = []reportSpec{trivySampleSpec(t)}
	// The per-commit rule, which is what the server's prVerdict answers: the parity this
	// test holds is between the two ways of computing THAT rule.
	o.attribution = "commit"

	local, err := localVerdict(ctx, o)
	if err != nil {
		t.Fatal(err)
	}

	// The same events, through the service that runs inside the server.
	store := memory.New()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	norm := normalization.New(mgr)
	events := estateEvents()
	reports, err := o.parseReports(o.reports, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range append(reports[0].After, events...) {
		if err := norm.Handle(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	runCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	svc := analyzer.NewService(mgr, 5*time.Millisecond, nil)
	go func() { _ = svc.Run(runCtx) }()

	deadline := time.Now().Add(10 * time.Second)
	var served []analyzer.AttackPath
	for {
		served = svc.Latest(graph.DefaultTenant)
		if len(served) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the analyzer service produced no paths for an estate local mode found paths in")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Compare only the paths the commit is on, which is what a gate reports.
	var want []analyzer.AttackPath
	for _, p := range served {
		for _, n := range p.Nodes {
			if ontology.StampedWith(n.Properties, localSlug, localSHA) {
				want = append(want, p)
				break
			}
		}
	}

	if len(local.Paths) != len(want) {
		t.Fatalf("local mode found %d paths through the commit, the service found %d", len(local.Paths), len(want))
	}
	for i := range want {
		if local.Paths[i].ID != want[i].ID {
			t.Errorf("path %d: local %q, service %q - the two modes order paths differently", i, local.Paths[i].ID, want[i].ID)
		}
		if local.Paths[i].Priority != want[i].Priority {
			t.Errorf("path %d (%s): local priority %v, service %v", i, want[i].ID, local.Paths[i].Priority, want[i].Priority)
		}
		if local.Paths[i].Score != want[i].Score {
			t.Errorf("path %d (%s): local score %v, service %v", i, want[i].ID, local.Paths[i].Score, want[i].Score)
		}
	}
}

// standaloneEstate is a complete internet -> crown-jewel route that has nothing to do
// with the commit under test: no scanned image anywhere in it.
func standaloneEstate() []ontology.Event {
	lbID := ontology.NewID(ontology.LabelLoadBalancer, "legacy-alb")
	vmID := ontology.NewID(ontology.LabelVirtualMachine, "legacy-box")
	jewelID := ontology.NewID(ontology.LabelSecret, "secrets-vault")
	return []ontology.Event{{
		Source:     "test-estate",
		Kind:       ontology.KindAsset,
		ObservedAt: time.Now().UTC(),
		Nodes: []ontology.Node{
			{ID: lbID, Label: ontology.LabelLoadBalancer, Name: "legacy-alb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: vmID, Label: ontology.LabelVirtualMachine, Name: "legacy-box"},
			{ID: jewelID, Label: ontology.LabelSecret, Name: "secrets-vault",
				Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropCrownJewelBasis: "tagged:operator"}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: lbID, To: vmID, ExploitProbability: 0.9},
			{Type: ontology.EdgeExploits, From: vmID, To: jewelID, ExploitProbability: 0.9},
		},
	}}
}

// The distinction the whole gate rests on, in its hardest form: the estate is readable,
// the engine found real attack paths in it, and none of them is this commit's. That is
// UNKNOWN - nobody analysed this change - and it must NOT read as clean just because the
// count of paths attributable to the commit happens to be zero.
func TestLocalModeReportsUnknownWhenNoReportCarriesTheCommit(t *testing.T) {
	o := baseOpts(t)
	o.estate = writeEstate(t, standaloneEstate())

	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if v.Analysed {
		t.Fatal("reported as analysed with no scanner report ingested, which a gate would read as clean")
	}
	if v.CriticalPaths != 0 {
		t.Errorf("criticalPaths = %d for a commit nothing carries", v.CriticalPaths)
	}
}

// The boundary of what local mode is willing to claim. Without an estate there are no
// attack paths, only a flat list of findings - so it must refuse, loudly. Returning a
// clean verdict here would be the worst possible failure: a green check that means
// "I had nothing to reason about".
func TestLocalModeRefusesToAnswerWithoutAnEstate(t *testing.T) {
	_, err := localVerdict(context.Background(), localOpts{slug: localSlug, sha: localSHA})
	if err == nil {
		t.Fatal("answered with no estate at all")
	}
	if !strings.Contains(err.Error(), "-aws-region") || !strings.Contains(err.Error(), "-estate") {
		t.Errorf("the error does not say how to supply an estate: %v", err)
	}
}

// An estate file that parses but describes nothing is the same mistake wearing different
// clothes: credentials that read no resources, or a region with nothing in it.
func TestLocalModeRefusesAnEmptyEstate(t *testing.T) {
	o := baseOpts(t)
	o.estate = writeEstate(t, nil)
	if _, err := localVerdict(context.Background(), o); err == nil {
		t.Fatal("accepted an estate with no events")
	}
}

// A misspelled -source must fail before an AWS collection is paid for, and must say what
// the valid names are rather than leaving the operator to guess.
func TestUnknownSourceIsRejectedUpFront(t *testing.T) {
	var r reportFlag
	if err := r.Set("trivvy=report.json"); err != nil {
		t.Fatal(err)
	}
	_, err := r.resolveSources("trivy")
	if err == nil {
		t.Fatal("accepted a source no collector handles")
	}
	if !strings.Contains(err.Error(), "trivvy") || !strings.Contains(err.Error(), "semgrep") {
		t.Errorf("the error names neither the mistake nor the alternatives: %v", err)
	}
}

func TestReportFlagParsing(t *testing.T) {
	var r reportFlag
	for _, v := range []string{"trivy=t.json", "s.json", "semgrep=sem.json"} {
		if err := r.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	got, err := r.resolveSources("trivy")
	if err != nil {
		t.Fatal(err)
	}
	want := []reportSpec{
		{source: "trivy", path: "t.json"},
		{source: "trivy", path: "s.json"}, // bare path inherits -source
		{source: "semgrep", path: "sem.json"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d specs, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("spec %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	var bad reportFlag
	for _, v := range []string{"", "=x.json", "trivy="} {
		if err := bad.Set(v); err == nil {
			t.Errorf("Set(%q) was accepted", v)
		}
	}
}

// An estate that points at an asset no report supplied must fail with a message that
// says what to do. Silently dropping the edge would be the dangerous alternative: it
// removes the link that made the commit reachable and turns a blocked build green.
func TestLocalModeExplainsAnEstateReferringToAMissingAsset(t *testing.T) {
	o := baseOpts(t) // this estate points at the scanned image
	_, err := localVerdict(context.Background(), o)
	if err == nil {
		t.Fatal("accepted an estate whose edge had no endpoint, so the route was silently incomplete")
	}
	if !strings.Contains(err.Error(), "-report") {
		t.Errorf("the error does not say how to fix it: %v", err)
	}
}

// Estate sources add up. Almost nobody's environment is one cloud region, so the file is
// the escape hatch for what the connector cannot read - another provider, on-prem, the CI
// provenance linking an image to where it runs. Letting one source silently override the
// other would drop half the environment and then answer confidently about the remainder,
// and for a reachability question a route that leaves the part that WAS read looks
// exactly like no route at all.
//
// This was a real defect: the first version picked one source with a switch, so passing
// both silently discarded the live collection.
func TestEstateSourcesAddUpRatherThanOverride(t *testing.T) {
	fromCloud := standaloneEstate() // 3 nodes, a complete route of its own
	o := localOpts{
		slug: localSlug, sha: localSHA,
		estate:       writeEstate(t, estateEvents()), // 2 nodes
		collectAWSFn: func(context.Context) (liveRead, error) { return liveRead{events: fromCloud}, nil },
	}

	got, err := o.collectEstate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.events) != len(estateEvents())+len(fromCloud) {
		t.Fatalf("collectEstate returned %d events, want %d - one source overrode the other",
			len(got.events), len(estateEvents())+len(fromCloud))
	}

	var sawFile, sawCloud bool
	for _, ev := range got.events {
		for _, n := range ev.Nodes {
			switch n.Name {
			case "edge-alb":
				sawFile = true
			case "legacy-alb":
				sawCloud = true
			}
		}
	}
	if !sawFile {
		t.Error("the -estate file's assets are missing from the merged estate")
	}
	if !sawCloud {
		t.Error("the live collection's assets are missing from the merged estate")
	}
}

// A failure reading the live account must stop the run. Continuing on whatever the file
// happened to contain would grade the commit against a fraction of the environment and
// call the result clean.
func TestLocalModeStopsWhenTheLiveCollectionFails(t *testing.T) {
	o := localOpts{
		slug: localSlug, sha: localSHA,
		estate:       writeEstate(t, estateEvents()),
		collectAWSFn: func(context.Context) (liveRead, error) { return liveRead{}, errors.New("AccessDenied") },
	}
	if _, err := o.collectEstate(context.Background()); err == nil {
		t.Fatal("carried on after failing to read the live account")
	}
}

// Forward references are normal here, not exceptional: the report introduces the image,
// the cloud connector describes the roles, and a supplement links the two - so whichever
// is applied first points at something that does not exist yet. Publishing an ordering
// rule and letting anyone who gets it wrong watch the run die on an edge is not a fix.
//
// This was found against a real AWS account: a supplement referring to a live IAM role
// died because the file was read before the connector ran.
func TestEventsApplyRegardlessOfOrder(t *testing.T) {
	ctx := context.Background()
	forward := append(parseTrivyForTest(t), estateEvents()...)

	reversed := make([]ontology.Event, len(forward))
	for i, ev := range forward {
		reversed[len(forward)-1-i] = ev
	}

	for name, events := range map[string][]ontology.Event{"forward": forward, "reversed": reversed} {
		t.Run(name, func(t *testing.T) {
			store := memory.New()
			mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
			if err != nil {
				t.Fatal(err)
			}
			if err := applyEvents(ctx, normalization.New(mgr), events); err != nil {
				t.Fatalf("applying in %s order failed: %v", name, err)
			}
			if _, n, err := store.PendingEdges(ctx, 1); err != nil || n != 0 {
				t.Fatalf("%s order left %d edge(s) waiting, err %v", name, n, err)
			}
			snap, err := store.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			paths := analyzer.CriticalPathsVia(ctx, store, snap, localMaxHops, false)
			if len(paths) == 0 {
				t.Fatalf("%s order built a graph with no attack path - an edge was lost", name)
			}
		})
	}
}

// A reference that nothing anywhere describes is a genuine hole, not a forward reference,
// and no ordering would have saved it. It must stop the run: the edge that would be
// dropped is exactly the one that made the commit reachable, and losing it reports clean.
func TestATrulyDanglingReferenceStillFails(t *testing.T) {
	for _, attribution := range []string{"diff", "commit"} {
		o := baseOpts(t) // the estate alone: its edges point at an image no report supplies
		o.attribution = attribution
		v, err := localVerdict(context.Background(), o)
		if !errors.Is(err, graph.ErrEndpointsMissing) {
			t.Fatalf("%s: err = %v, verdict %+v: an edge whose endpoint nothing described, and the route with it, was lost", attribution, err, v)
		}
		// It names one of the edges, and the flags that bring the scan: a comparison takes one of
		// what runs now as well.
		if !strings.Contains(err.Error(), "2 edge(s) wait for an endpoint, e.g. "+string(ontology.EdgeExploits)+" CVE:") || strings.Contains(err.Error(), "-base-reports") != (attribution == "diff") {
			t.Errorf("%s: the error does not say what is missing, or how to pass it: %v", attribution, err)
		}
	}
}

func parseTrivyForTest(t *testing.T) []ontology.Event {
	t.Helper()
	o := localOpts{slug: localSlug, sha: localSHA, repository: localSlug, reports: []reportSpec{trivySampleSpec(t)}}
	reports, err := o.parseReports(o.reports, true)
	if err != nil {
		t.Fatal(err)
	}
	return reports[0].After
}

// Reading NOTHING from the live account - bad credentials, a wrong region, a denied role
// - must stop the run. This was a real defect: it printed a warning and carried on with
// whatever the -estate file happened to hold, so a green build could be reported for an
// environment nobody ever read. Verified by hand against a nonexistent region.
func TestLocalModeFailsWhenTheLiveReadReturnedNothing(t *testing.T) {
	o := localOpts{
		slug: localSlug, sha: localSHA,
		estate: writeEstate(t, standaloneEstate()), // a perfectly readable file
		collectAWSFn: func(context.Context) (liveRead, error) {
			return liveRead{}, errors.New("InvalidClientTokenId")
		},
	}
	_, err := o.collectEstate(context.Background())
	if err == nil {
		t.Fatal("carried on with the file alone after reading nothing from the account")
	}
	if !strings.Contains(err.Error(), "nothing to judge this commit against") {
		t.Errorf("the error does not say why it refuses: %v", err)
	}
}

// A PARTIAL read is survivable - one throttled feed should not make the gate flaky - but
// it cannot be downgraded to a log line, because "no attack path" on half an estate is
// indistinguishable from a path through the half that failed to read.
func TestPartialEstateTurnsACleanVerdictIntoUnknown(t *testing.T) {
	// Exactly the shape that produced a green build by hand: the commit IS in the graph
	// (the scan was ingested) and no path runs through it - but the estate that could
	// have provided one was only read in part.
	partial := errors.New("describe security groups: throttled")
	o := localOpts{
		slug: localSlug, sha: localSHA, repository: localSlug,
		reports: []reportSpec{trivySampleSpec(t)},
		estate:  writeEstate(t, standaloneEstate()),
		collectAWSFn: func(context.Context) (liveRead, error) {
			return liveRead{events: standaloneEstate()}, partial // read something, but not everything
		},
	}
	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Analysed {
		t.Fatal("the ingested scan did not reach the graph, so this is not the case under test")
	}
	if v.CriticalPaths != 0 {
		t.Fatalf("expected a clean-looking verdict, got %d paths", v.CriticalPaths)
	}
	if v.Incomplete == "" {
		t.Fatal("a partial read was not carried on the verdict, so it scrolls past in a log")
	}

	// A clean-looking verdict on partial data must exit UNKNOWN, not CLEAN.
	var buf bytes.Buffer
	printGateVerdict(&buf, v, localSlug, localSHA, 0)
	out := buf.String()
	if !strings.Contains(out, "UNKNOWN") {
		t.Errorf("reported as clean despite an incomplete estate: %q", out)
	}
	if !strings.Contains(out, "read only in part") {
		t.Errorf("the output does not say why it is unknown: %q", out)
	}
}

// But a path found on partial data is still a real path: BLOCKED must survive, or an
// operator would learn that a flaky read downgrades a genuine finding.
func TestPartialEstateStillBlocksOnARealPath(t *testing.T) {
	v := gateVerdict{Analysed: true, CriticalPaths: 1, Incomplete: "throttled",
		Paths: []gatePath{{ID: "p1", Nodes: []gateNode{{Name: "a"}, {Name: "b"}}}}}
	var buf bytes.Buffer
	printGateVerdict(&buf, v, localSlug, localSHA, 0)
	if !strings.Contains(buf.String(), "BLOCKED") {
		t.Errorf("a real path was downgraded because the estate read was partial: %q", buf.String())
	}
}

// The path an output plugin takes: `trivy image -f json -o plugin=perspectivegraph
// --output-plugin-arg "gate -local ... -report -"` pipes the report in on stdin. Local mode
// used to open a file literally named "-", so the plugin failed on its first invocation -
// and Trivy, left holding a pipe nobody read, hung instead of failing.
func TestLocalModeReadsTheReportFromStdin(t *testing.T) {
	raw, err := os.ReadFile(trivySampleSpec(t).path)
	if err != nil {
		t.Fatal(err)
	}
	o := baseOpts(t)
	o.reports = []reportSpec{{source: "trivy", path: "-"}}
	o.stdin = raw
	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatalf("a report on stdin was not read: %v", err)
	}
	if v.CriticalPaths == 0 {
		t.Fatalf("the stdin report reached no path: %+v", v)
	}
}

// failingReader fails the test if anything reads it: stdin must be left alone when no
// report asks for it, or a gate run from a terminal would sit waiting for EOF.
type failingReader struct{ t *testing.T }

func (f failingReader) Read([]byte) (int, error) {
	f.t.Error("stdin was read although no report asked for it")
	return 0, io.EOF
}

// countingReader records whether it was drained to EOF.
type countingReader struct {
	r       io.Reader
	drained bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err == io.EOF {
		c.drained = true
	}
	return n, err
}

func TestDrainStdinReport(t *testing.T) {
	t.Run("nothing asks for stdin", func(t *testing.T) {
		b, err := drainStdinReport(failingReader{t}, "trivy.json", reportFlag{{source: "semgrep", path: "s.json"}})
		if err != nil || b != nil {
			t.Fatalf("got %q, %v", b, err)
		}
	})
	t.Run("-report -", func(t *testing.T) {
		b, err := drainStdinReport(strings.NewReader(`{"report":1}`), "-", nil)
		if err != nil || string(b) != `{"report":1}` {
			t.Fatalf("got %q, %v", b, err)
		}
	})
	t.Run("-reports trivy=-", func(t *testing.T) {
		b, err := drainStdinReport(strings.NewReader(`{}`), "", reportFlag{{source: "trivy", path: "-"}})
		if err != nil || string(b) != `{}` {
			t.Fatalf("got %q, %v", b, err)
		}
	})
	t.Run("two reports cannot share one stream, and stdin is still drained", func(t *testing.T) {
		in := &countingReader{r: strings.NewReader(`{}`)}
		_, err := drainStdinReport(in, "-", reportFlag{{source: "semgrep", path: "-"}})
		if err == nil {
			t.Fatal("accepted two reports from one stdin")
		}
		if !in.drained {
			t.Error("refused without draining stdin, which is the early exit that leaves an output plugin's writer hanging")
		}
	})
}
