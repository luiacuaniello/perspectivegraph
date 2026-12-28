package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func bigEvent(nodes, edges int) ontology.Event {
	ev := ontology.Event{Source: "k8s", Kind: ontology.KindAsset, Tenant: "acme",
		ObservedAt: time.Unix(1_700_000_000, 0).UTC()}
	for i := 0; i < nodes; i++ {
		ev.Nodes = append(ev.Nodes, ontology.Node{ID: fmt.Sprintf("n-%d", i), Label: ontology.LabelContainer,
			Name: fmt.Sprintf("workload-%d", i), Properties: map[string]any{"ns": "prod", "i": float64(i)}})
	}
	for i := 0; i < edges; i++ {
		ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeConnectsTo,
			From: fmt.Sprintf("n-%d", i), To: fmt.Sprintf("n-%d", (i+1)%nodes), ExploitProbability: 0.5})
	}
	return ev
}

// A split event is the same event: every chunk fits, carries the original's source,
// kind, time and tenant, and the chunks together hold every node and edge, in order,
// nodes first.
func TestSplitEventKeepsEverythingAndFits(t *testing.T) {
	ev := bigEvent(300, 250)
	const limit = 4096
	chunks, err := splitEvent(ev, limit)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 3 {
		t.Fatalf("%d chunks for a %d-node event under %d bytes; want several", len(chunks), len(ev.Nodes), limit)
	}
	var nodes []ontology.Node
	var edges []ontology.Edge
	seenEdges := false
	for i, c := range chunks {
		if len(c) > limit {
			t.Errorf("chunk %d is %d bytes, over the %d limit", i, len(c), limit)
		}
		var got ontology.Event
		if err := json.Unmarshal(c, &got); err != nil {
			t.Fatal(err)
		}
		if got.Source != ev.Source || got.Kind != ev.Kind || got.Tenant != ev.Tenant || !got.ObservedAt.Equal(ev.ObservedAt) {
			t.Errorf("chunk %d lost the event's metadata: %+v", i, got)
		}
		if len(got.Nodes) > 0 && seenEdges {
			t.Errorf("chunk %d carries nodes after edges were sent", i)
		}
		seenEdges = seenEdges || len(got.Edges) > 0
		nodes = append(nodes, got.Nodes...)
		edges = append(edges, got.Edges...)
	}
	var want ontology.Event
	whole, _ := json.Marshal(ev)
	_ = json.Unmarshal(whole, &want)
	if !reflect.DeepEqual(nodes, want.Nodes) || !reflect.DeepEqual(edges, want.Edges) {
		t.Errorf("the chunks do not add up to the event: %d/%d nodes, %d/%d edges", len(nodes), len(want.Nodes), len(edges), len(want.Edges))
	}
}

func TestSplitEventLeavesASmallEventWhole(t *testing.T) {
	ev := bigEvent(3, 2)
	chunks, err := splitEvent(ev, 1<<20)
	if err != nil || len(chunks) != 1 {
		t.Fatalf("chunks=%d err=%v, want one", len(chunks), err)
	}
	whole, _ := json.Marshal(ev)
	if string(chunks[0]) != string(whole) {
		t.Error("a small event was re-encoded differently")
	}
}

// One element that cannot fit alone is refused with an error that says so, rather than
// sent to fail at the server with a message about payloads.
func TestSplitEventRefusesAnElementLargerThanAMessage(t *testing.T) {
	ev := bigEvent(2, 0)
	ev.Nodes[0].Properties["blob"] = strings.Repeat("x", 10_000)
	if _, err := splitEvent(ev, 4096); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

// listedIntel is a pair of feeds that know some CVEs.
type listedIntel map[string]threatintel.Intel

func (listedIntel) Enabled() bool { return true }
func (l listedIntel) Scores(_ context.Context, cves []string) map[string]threatintel.Intel {
	out := map[string]threatintel.Intel{}
	for _, c := range cves {
		in := l[c]
		in.KEVRead, in.EPSSRead = true, true
		out[c] = in
	}
	return out
}

// estate is one event with everything the normalizer works out by looking from one element
// to another: images named with a registry, edges into CVEs the feeds know, workloads that
// run an image of the event and one that runs another, a stated join beside a guessed one -
// and what it works out from one node alone.
func estate() (ontology.Event, listedIntel) {
	ev := ontology.Event{Source: "export", Kind: ontology.KindFinding, ObservedAt: time.Unix(1_700_000_000, 0).UTC(),
		Snapshot: &ontology.Snapshot{Scope: "image:registry.example.com:5000/acme/web:1.0", Taken: time.Unix(1_700_000_001, 0).UTC()}}
	node := func(l ontology.Label, name string, props map[string]any) string {
		id := ontology.NewID(l, name)
		ev.Nodes = append(ev.Nodes, ontology.Node{ID: id, Label: l, Name: name, Properties: props})
		return id
	}
	edge := func(ty ontology.EdgeType, from, to string, p float64) {
		ev.Edges = append(ev.Edges, ontology.Edge{Type: ty, From: from, To: to, ExploitProbability: p})
	}
	web := node(ontology.LabelImage, "registry.example.com:5000/acme/web:1.0", map[string]any{"artifact_type": "container_image"})
	api := node(ontology.LabelImage, "ghcr.io/acme/api:2.1", map[string]any{ontology.PropSigned: false})
	repo := node(ontology.LabelRepository, "acme/api", nil)
	edge(ontology.EdgeBuiltFrom, api, repo, 0.9)

	intel := listedIntel{}
	var cves []string
	for i := range 12 {
		name := fmt.Sprintf("CVE-2024-%04d", i)
		cves = append(cves, node(ontology.LabelCVE, name, map[string]any{ontology.PropSeverity: "MEDIUM", "title": "a flaw in library " + name}))
		switch i % 3 {
		case 0:
			intel[name] = threatintel.Intel{KEV: true, EPSS: 0.6, Percentile: 0.9}
		case 1:
			intel[name] = threatintel.Intel{EPSS: 0.03 * float64(i), Percentile: 0.5}
		}
	}
	for i := range 14 {
		lib := node(ontology.LabelLibrary, fmt.Sprintf("lib%d@1.%d", i, i), map[string]any{"version": fmt.Sprintf("1.%d", i)})
		edge(ontology.EdgeDependsOn, web, lib, 0.9)
		if i%4 == 0 {
			edge(ontology.EdgeDependsOn, api, lib, 0.9)
		}
		edge(ontology.EdgeAffects, lib, cves[i%len(cves)], 0.4)
		edge(ontology.EdgeAffects, lib, cves[(i*5+3)%len(cves)], 0.4) // a CVE two distant libraries share
	}
	node(ontology.LabelContainer, "prod/web-1", map[string]any{ontology.PropImageRef: "docker.io/acme/web:1.0"})
	node(ontology.LabelContainer, "prod/pod", map[string]any{ontology.PropImageRef: "docker.io/acme/web:1.0",
		ontology.PropImageRefs: "docker.io/acme/web:1.0,ghcr.io/acme/api:2.1"})
	stated := node(ontology.LabelContainer, "prod/web-2", map[string]any{ontology.PropImageRef: "registry.example.com:5000/acme/web:1.0"})
	edge(ontology.EdgeHosts, stated, web, 0.95)
	node(ontology.LabelVirtualMachine, "api-host", map[string]any{ontology.PropImageRef: "ghcr.io/acme/api:2.1"})
	node(ontology.LabelContainer, "prod/other", map[string]any{ontology.PropImageRef: "quay.io/acme/other:3"})
	node(ontology.LabelBucket, "customer-exports", nil)
	node(ontology.LabelDatabase, "billing", map[string]any{ontology.PropCrownJewel: false})
	node(ontology.LabelBucket, "reports", map[string]any{ontology.PropClassification: "pii"})
	node(ontology.LabelSecret, "ci token", map[string]any{"value": "ghp_" + strings.Repeat("a1B2", 10)})
	edge(ontology.EdgeExploits, cves[0], "Bucket:not-in-this-event", 0.5)
	return ev, intel
}

// landed is the graph the messages leave behind, written out so that two can be compared.
func landed(t *testing.T, intel threatintel.Source, bodies [][]byte) string {
	t.Helper()
	ctx := context.Background()
	store := memory.New()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	n := normalization.New(mgr).WithThreatIntel(intel)
	for _, body := range bodies {
		var ev ontology.Event
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Fatal(err)
		}
		if err := n.Handle(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	waiting, _, err := store.PendingEdges(ctx, -1)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	add := func(kind string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, kind+" "+string(b))
	}
	for _, n := range snap.Nodes {
		add("node", n)
	}
	for _, e := range snap.Edges {
		add("edge", e)
	}
	for _, e := range waiting {
		add("waiting", e)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// onlyIn is the lines of a that b has not.
func onlyIn(a, b string) string {
	have := strings.Split(b, "\n")
	return strings.Join(slices.DeleteFunc(strings.Split(a, "\n"), func(l string) bool { return slices.Contains(have, l) }), "\n")
}

// However an event is cut, and whichever of its messages lands first, it leaves the graph
// it would have left whole. A report over the message limit used to lose every edge of an
// image named with a registry, and to weigh known-exploited CVEs by their severity.
func TestASplitEventLeavesTheGraphTheWholeOneWould(t *testing.T) {
	ev, intel := estate()
	whole, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	want := landed(t, intel, [][]byte{whole})
	for _, must := range []string{`"weight_basis":"kev"`, `"weight_basis":"epss"`, `"crown_jewel_basis":"inferred:customer"`, "waiting"} {
		if !strings.Contains(want, must) {
			t.Fatalf("the event does not exercise %s:\n%s", must, want)
		}
	}
	var before []byte
	cuts, most := 0, 0
	for limit := len(whole) - 1; limit > 700; limit-- { // a pod and its two images need 700 bytes
		bodies, err := splitEvent(ev, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range bodies {
			if len(b) > limit {
				t.Fatalf("a message of %d bytes, over the limit of %d", len(b), limit)
			}
		}
		all := bytes.Join(bodies, nil)
		if bytes.Equal(all, before) {
			continue // the same cut as at the size before
		}
		before = all
		cuts, most = cuts+1, max(most, len(bodies))
		for _, order := range []string{"in order", "backwards"} { // backwards: the first ones failed, and were delivered again
			if got := landed(t, intel, bodies); got != want {
				t.Fatalf("cut into %d messages of at most %d bytes and delivered %s, the graph has\n%s\n\nand lacks\n%s",
					len(bodies), limit, order, onlyIn(got, want), onlyIn(want, got))
			}
			slices.Reverse(bodies)
		}
	}
	if cuts < 100 || most < 25 {
		t.Errorf("tried %d different cuts, into %d messages at most; want many, down to small ones", cuts, most)
	}
}

// heavy is a node of about 1,500 bytes.
func heavy(l ontology.Label, name string) ontology.Node {
	return ontology.Node{ID: ontology.NewID(l, name), Label: l, Name: name, Properties: map[string]any{"blob": strings.Repeat("x", 1_400)}}
}

// What travels with the edges costs little: a host's kernel packages share hundreds of
// CVEs, listed once for each package, and each CVE is sent about once all the same. An export
// of a registry, whose images share their base's CVEs, costs more and is taken all the same.
// But an event cannot be arranged to make the bus carry many times what was posted.
func TestSplitEventSendsLittleTwice(t *testing.T) {
	const limit = 8192
	host := ontology.Event{Source: "trivy", ObservedAt: time.Unix(1_700_000_000, 0).UTC()}
	for i := range 40 {
		host.Nodes = append(host.Nodes, heavy(ontology.LabelCVE, fmt.Sprintf("CVE-2024-%04d", i)))
	}
	for i := range 6 {
		pkg := ontology.Node{ID: fmt.Sprintf("pkg-%d", i), Label: ontology.LabelLibrary, Name: fmt.Sprintf("linux-headers-%d", i)}
		host.Nodes = append(host.Nodes, pkg)
		for _, cve := range host.Nodes[:40] {
			host.Edges = append(host.Edges, ontology.Edge{Type: ontology.EdgeAffects, From: pkg.ID, To: cve.ID, ExploitProbability: 0.7})
		}
	}
	whole, _ := json.Marshal(host)
	bodies, err := splitEvent(host, limit)
	if err != nil {
		t.Fatal(err)
	}
	if sent := len(bytes.Join(bodies, nil)); sent > len(whole)*3/2 {
		t.Errorf("sent %d bytes for an event of %d", sent, len(whole))
	}

	registry := ontology.Event{Source: "export", ObservedAt: host.ObservedAt}
	for i := range 60 {
		image := heavy(ontology.LabelImage, fmt.Sprintf("app-%d:1", i))
		image.Properties["blob"] = strings.Repeat("x", 250)
		registry.Nodes = append(registry.Nodes, image)
	}
	for i := range 20 {
		cve := heavy(ontology.LabelCVE, fmt.Sprintf("CVE-2023-%04d", i))
		registry.Nodes = append(registry.Nodes, cve)
		for _, image := range registry.Nodes[:60] {
			registry.Edges = append(registry.Edges, ontology.Edge{Type: ontology.EdgeAffects, From: image.ID, To: cve.ID, ExploitProbability: 0.7})
		}
	}
	if _, err := splitEvent(registry, limit); err != nil {
		t.Errorf("60 images that share 20 CVEs: %v", err)
	}

	// Many images of a few common CVEs: it is the CVEs that are sent again.
	fleet := ontology.Event{Source: "export", ObservedAt: host.ObservedAt}
	for i := range 6 {
		name := fmt.Sprintf("CVE-2022-%04d", i)
		fleet.Nodes = append(fleet.Nodes, ontology.Node{ID: ontology.NewID(ontology.LabelCVE, name), Label: ontology.LabelCVE, Name: name})
	}
	for i := range 200 {
		image := heavy(ontology.LabelImage, fmt.Sprintf("service-%d:1", i))
		image.Properties["blob"] = strings.Repeat("x", 450)
		fleet.Nodes = append(fleet.Nodes, image)
		for _, cve := range fleet.Nodes[:6] {
			fleet.Edges = append(fleet.Edges, ontology.Edge{Type: ontology.EdgeAffects, From: image.ID, To: cve.ID, ExploitProbability: 0.7})
		}
	}
	whole, _ = json.Marshal(fleet)
	if bodies, err = splitEvent(fleet, limit); err != nil {
		t.Fatal(err)
	}
	if sent := len(bytes.Join(bodies, nil)); sent > len(whole)*3/2 {
		t.Errorf("200 images that share 6 CVEs: sent %d bytes for an event of %d", sent, len(whole))
	}

	web := ontology.Event{Source: "export", ObservedAt: host.ObservedAt}
	for i := range 8 {
		web.Nodes = append(web.Nodes, heavy(ontology.LabelImage, fmt.Sprintf("app-%d:1", i)), heavy(ontology.LabelCVE, fmt.Sprintf("CVE-2025-%04d", i)))
	}
	for i := range web.Nodes {
		for j := range web.Nodes {
			if i%2 == 0 && j%2 == 1 {
				web.Edges = append(web.Edges, ontology.Edge{Type: ontology.EdgeAffects, From: web.Nodes[i].ID, To: web.Nodes[j].ID, ExploitProbability: 0.7})
			}
		}
	}
	if bodies, err := splitEvent(web, 4096); !errors.Is(err, ErrTooLarge) {
		t.Errorf("every image joined to every CVE went out as %d messages, err %v; want ErrTooLarge", len(bodies), err)
	} else if !strings.Contains(err.Error(), "send it in parts") {
		t.Errorf("no element of it is too large, and its sender is told: %v", err)
	}
}

// Every container of a pod may run another tag of one repository.
func TestAWorkloadTakesEachOfItsImagesOnce(t *testing.T) {
	var ev ontology.Event
	for _, name := range []string{"acme/web:1", "acme/web:2", "acme/api:1", "acme/job:1"} {
		ev.Nodes = append(ev.Nodes, ontology.Node{ID: ontology.NewID(ontology.LabelImage, name), Label: ontology.LabelImage, Name: name})
	}
	pod := ontology.Node{ID: "pod", Label: ontology.LabelContainer, Properties: map[string]any{
		ontology.PropImageRefs: "acme/web:1,registry.example.com/acme/web:2,acme/api:1"}}
	if got := newSplitter(ev, 4096, 0).runs(pod); !slices.Equal(got, []int{0, 1, 2}) {
		t.Errorf("the pod travels with images %v, want 0, 1 and 2", got)
	}
}

// An image that cannot travel with the workload that runs it does not keep the workload
// out: the join is made from the reference alone.
func TestSplitEventSendsAWorkloadWithoutImagesThatDoNotFit(t *testing.T) {
	ev := ontology.Event{Source: "export", ObservedAt: time.Unix(1_700_000_000, 0).UTC()}
	for i := range 6 {
		ev.Nodes = append(ev.Nodes, heavy(ontology.LabelImage, fmt.Sprintf("registry.example.com/team-%d/app:1", i)))
	}
	ev.Nodes = append(ev.Nodes, ontology.Node{ID: "pod", Label: ontology.LabelContainer, Name: "prod/app",
		Properties: map[string]any{ontology.PropImageRef: "app:1"}})
	bodies, err := splitEvent(ev, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if all := string(bytes.Join(bodies, nil)); strings.Count(all, `"blob"`) != 6 || !strings.Contains(all, `"prod/app"`) {
		t.Errorf("%d messages do not hold the six images once and the workload", len(bodies))
	}
}
