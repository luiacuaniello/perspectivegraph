package normalization

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// stubIntel serves a fixed intel table and records what was asked for, so a test can
// assert that only CVEs are looked up rather than every node in the event. A feed that is
// down says nothing about any CVE.
type stubIntel struct {
	table             map[string]threatintel.Intel
	enabled           bool
	kevDown, epssDown bool
	asked             []string
}

func (s *stubIntel) Enabled() bool { return s.enabled }
func (s *stubIntel) Scores(_ context.Context, cves []string) map[string]threatintel.Intel {
	s.asked = append(s.asked, cves...)
	out := map[string]threatintel.Intel{}
	for _, c := range cves {
		var in threatintel.Intel
		if !s.kevDown {
			in.KEV, in.KEVRead = s.table[c].KEV, true
		}
		if !s.epssDown {
			in.EPSS, in.Percentile, in.EPSSRead = s.table[c].EPSS, s.table[c].Percentile, true
		}
		out[c] = in
	}
	return out
}

// enrich runs the enrichment over an empty graph.
func enrich(t *testing.T, n *Normalizer, ev *ontology.Event) {
	t.Helper()
	if err := n.enrichThreatIntel(context.Background(), memory.New(), ev); err != nil {
		t.Fatal(err)
	}
}

func eventWithCVE() *ontology.Event {
	return &ontology.Event{
		Source: "trivy",
		Nodes: []ontology.Node{
			{ID: "img", Label: ontology.LabelImage, Name: "payments-api:1.4.2"},
			{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2021-44228"},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeAffects, From: "cve", To: "cve", ExploitProbability: 0.3},
		},
	}
}

// Threat intel is what turns a severity label into an exploitation fact, so the CVE
// node must come back carrying KEV and EPSS for the analyzer to weigh.
func TestEnrichStampsKEVAndEPSSOntoTheCVE(t *testing.T) {
	n := New(nil)
	n.WithThreatIntel(&stubIntel{enabled: true, table: map[string]threatintel.Intel{
		"CVE-2021-44228": {EPSS: 0.97, Percentile: 0.99, KEV: true},
	}})

	ev := eventWithCVE()
	enrich(t, n, ev)

	cve := ev.Nodes[1]
	if cve.Properties[ontology.PropKEV] != true {
		t.Errorf("KEV not stamped: %+v", cve.Properties)
	}
	if p, _ := cve.Properties[ontology.PropEPSS].(float64); p != 0.97 {
		t.Errorf("EPSS = %v, want 0.97", cve.Properties[ontology.PropEPSS])
	}
	if p, _ := cve.Properties[ontology.PropEPSSPercentile].(float64); p != 0.99 {
		t.Errorf("percentile = %v", cve.Properties[ontology.PropEPSSPercentile])
	}
}

// The AFFECTS edge is where the enrichment actually changes an attack path's score, and
// the basis has to travel with it - a hop weighted from KEV is evidence, one weighted
// from a severity label is an estimate, and the dashboard shows the difference.
func TestEnrichReweightsTheAffectsEdgeAndRecordsItsBasis(t *testing.T) {
	n := New(nil)
	n.WithThreatIntel(&stubIntel{enabled: true, table: map[string]threatintel.Intel{
		"CVE-2021-44228": {EPSS: 0.97, KEV: true},
	}})

	ev := eventWithCVE()
	before := ev.Edges[0].ExploitProbability
	enrich(t, n, ev)

	e := ev.Edges[0]
	if e.ExploitProbability <= before {
		t.Errorf("a KEV CVE left the edge at %v (was %v): the path score would not move", e.ExploitProbability, before)
	}
	if basis, _ := e.Properties[ontology.PropWeightBasis].(string); basis == "" {
		t.Error("no weight basis recorded, so the UI cannot tell evidence from estimate")
	}
}

// Disabled intel is the default configuration; it must leave the event exactly as it
// arrived rather than stamping zero values that look like measurements.
func TestEnrichIsANoOpWhenIntelIsDisabled(t *testing.T) {
	n := New(nil)
	s := &stubIntel{enabled: false, table: map[string]threatintel.Intel{"CVE-2021-44228": {KEV: true}}}
	n.WithThreatIntel(s)

	ev := eventWithCVE()
	enrich(t, n, ev)

	if len(s.asked) != 0 {
		t.Errorf("a disabled source was queried for %v", s.asked)
	}
	if _, present := ev.Nodes[1].Properties[ontology.PropKEV]; present {
		t.Error("a disabled source still stamped KEV, which would read as a measured false")
	}
}

// Only CVE nodes are looked up: sending every node name to the feed would leak asset
// names off the estate and waste the request.
func TestEnrichOnlyLooksUpCVEs(t *testing.T) {
	s := &stubIntel{enabled: true, table: map[string]threatintel.Intel{"CVE-2021-44228": {EPSS: 0.5}}}
	n := New(nil)
	n.WithThreatIntel(s)

	enrich(t, n, eventWithCVE())

	for _, asked := range s.asked {
		if asked != "CVE-2021-44228" {
			t.Errorf("looked up %q, which is not a CVE - asset names must not leave the estate", asked)
		}
	}
}

func TestEnrichHandlesAnEventWithNoCVEs(t *testing.T) {
	s := &stubIntel{enabled: true}
	n := New(nil)
	n.WithThreatIntel(s)

	ev := &ontology.Event{Nodes: []ontology.Node{{ID: "img", Label: ontology.LabelImage, Name: "x"}}}
	enrich(t, n, ev) // must not query or panic
	if len(s.asked) != 0 {
		t.Errorf("queried the feed for an event with no CVEs: %v", s.asked)
	}
}

// A CVE the feed does not know must be left alone rather than stamped with zeroes,
// which would present "no data" as "measured zero risk".
func TestEnrichLeavesUnknownCVEsUntouched(t *testing.T) {
	n := New(nil)
	n.WithThreatIntel(&stubIntel{enabled: true, table: map[string]threatintel.Intel{}})

	ev := eventWithCVE()
	enrich(t, n, ev)

	if _, present := ev.Nodes[1].Properties[ontology.PropEPSS]; present {
		t.Error("an unknown CVE was stamped with an EPSS value")
	}
	// Its edge says that no feed made the weight: a store that merges an edge's properties
	// would keep the basis of a scan made when one did.
	if basis, said := ev.Edges[0].Properties[ontology.PropWeightBasis]; !said || basis != nil {
		t.Errorf("the edge's basis is %v (set: %v), want it taken off", basis, said)
	}
}

// The option setters chain, or `New(m).WithX().WithY()` silently drops configuration.
func TestOptionSettersChain(t *testing.T) {
	n := New(nil)
	if n.WithThreatIntel(nil) != n || n.WithIndexer(nil) != n || n.WithScrub(true) != n {
		t.Fatal("an option setter did not return the normalizer")
	}
}

// scanned is a graph in which an image's scan found two CVEs, the first of them in KEV and
// the second scored by EPSS, and a way to scan it again.
func scanned(t *testing.T, src *stubIntel) (*Normalizer, *graph.VersionedStore, func(...ontology.Edge)) {
	t.Helper()
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	store, err := mgr.For(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	src.enabled = true
	n := New(mgr).WithThreatIntel(src)
	scan := func(more ...ontology.Edge) {
		t.Helper()
		ev := ontology.Event{Source: "trivy", ObservedAt: time.Unix(1_700_000_000, 0)}
		for i, name := range []string{"lib@1", "CVE-2024-0001", "CVE-2024-0002"} {
			node := ontology.Node{Label: ontology.LabelCVE, Name: name, Properties: map[string]any{ontology.PropSeverity: "HIGH"}}
			if i == 0 {
				node = ontology.Node{Label: ontology.LabelLibrary, Name: name}
			} else {
				ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeAffects, From: ev.Nodes[0].ID,
					To: ontology.NewID(ontology.LabelCVE, name), ExploitProbability: 0.7})
			}
			node.ID = ontology.NewID(node.Label, name)
			ev.Nodes = append(ev.Nodes, node)
		}
		ev.Edges = append(ev.Edges, more...)
		if err := n.Handle(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	return n, store, scan
}

// cveState is what the graph says of a CVE and of the edge from lib@1 into it.
type cveState struct {
	kev, epss any
	p         float64
	basis     string
}

func stateOf(t *testing.T, store graph.Store, cve string) cveState {
	t.Helper()
	snap, err := store.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, ok := snap.NodeByID()[ontology.NewID(ontology.LabelCVE, cve)]
	if !ok {
		t.Fatalf("%s is not in the graph", cve)
	}
	out := cveState{kev: node.Properties[ontology.PropKEV], epss: node.Properties[ontology.PropEPSS]}
	for _, e := range snap.Edges {
		if e.To == node.ID && e.From == ontology.NewID(ontology.LabelLibrary, "lib@1") {
			out.p = e.ExploitProbability
			out.basis, _ = e.Properties[ontology.PropWeightBasis].(string)
		}
	}
	return out
}

func feedsKnowTwo() *stubIntel {
	return &stubIntel{table: map[string]threatintel.Intel{
		"CVE-2024-0001": {KEV: true, EPSS: 0.6, Percentile: 0.9},
		"CVE-2024-0002": {EPSS: 0.03, Percentile: 0.5},
	}}
}

// A feed that cannot be read has said nothing. The same scan, sent again while one is down,
// used to mark a known-exploited CVE as not exploited and to put its severity's weight back.
func TestAScanWhileAFeedIsDownKeepsWhatTheGraphKnows(t *testing.T) {
	for name, down := range map[string]stubIntel{
		"both": {kevDown: true, epssDown: true}, "KEV": {kevDown: true}, "EPSS": {epssDown: true},
	} {
		t.Run(name, func(t *testing.T) {
			src := feedsKnowTwo()
			_, store, scan := scanned(t, src)
			exploited, scored := stateOf(t, store, "CVE-2024-0001"), stateOf(t, store, "CVE-2024-0002")
			if exploited != (cveState{true, 0.6, 0.95, "kev"}) || scored != (cveState{false, 0.03, 0.03, "epss"}) {
				t.Fatalf("before the outage: %+v and %+v", exploited, scored)
			}

			src.kevDown, src.epssDown = down.kevDown, down.epssDown
			scan()
			if got := stateOf(t, store, "CVE-2024-0001"); got != exploited {
				t.Errorf("the exploited CVE is now %+v, was %+v", got, exploited)
			}
			if got := stateOf(t, store, "CVE-2024-0002"); got != scored {
				t.Errorf("the scored CVE is now %+v, was %+v", got, scored)
			}
		})
	}
}

// blindStore cannot read a CVE back.
type blindStore struct{ *memory.Store }

func (blindStore) NodesByID(context.Context, ontology.Label, []string) ([]ontology.Node, error) {
	return nil, errors.New("the database is away")
}

// When neither the feeds nor the graph can be read, nobody knows what the event would
// overwrite: it is refused, and the bus delivers it again.
func TestAScanThatCouldOverwriteWhatIsKnownWaits(t *testing.T) {
	src := feedsKnowTwo()
	src.kevDown = true
	store := blindStore{memory.New()}
	mgr, err := graph.NewManager(context.Background(), func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	src.enabled = true
	if err := New(mgr).WithThreatIntel(src).Handle(context.Background(), *eventWithCVE()); err == nil {
		t.Error("the event was applied, with a severity guess for a weight nobody could check")
	}
}

// A CVE first seen while the feeds are down is weighed by its severity, and is not said to
// be unexploited: nobody looked.
func TestACVEFirstSeenWhileTheFeedsAreDownIsLeftOpen(t *testing.T) {
	src := feedsKnowTwo()
	src.kevDown, src.epssDown = true, true
	_, store, _ := scanned(t, src)
	if got := stateOf(t, store, "CVE-2024-0001"); got != (cveState{nil, nil, 0.7, ""}) {
		t.Errorf("got %+v, want its severity's weight and nothing about its exploitation", got)
	}
}

// An edge is weighed by the CVE it leads to, whether or not its event carries the CVE.
func TestAnEdgeWithoutItsCVEIsWeighedAllTheSame(t *testing.T) {
	n, store, _ := scanned(t, feedsKnowTwo())
	ev := ontology.Event{Source: "trivy", ObservedAt: time.Unix(1_700_000_060, 0), Edges: []ontology.Edge{
		{Type: ontology.EdgeAffects, From: ontology.NewID(ontology.LabelLibrary, "lib@1"), To: ontology.NewID(ontology.LabelCVE, "CVE-2024-0001"), ExploitProbability: 0.7}}}
	if err := n.Handle(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if got := stateOf(t, store, "CVE-2024-0001"); got.p != 0.95 || got.basis != "kev" {
		t.Errorf("the edge is %+v, want the weight of an exploited CVE", got)
	}
}

// amendCount counts what a refresh hands to the store.
type amendCount struct {
	*memory.Store
	calls, elements int
}

func (a *amendCount) Amend(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	a.calls++
	a.elements += len(nodes) + len(edges)
	return a.Store.Amend(ctx, nodes, edges)
}

// What the feeds say changes while nobody scans anything. A refresh writes back what
// changed and nothing else: with nothing new, no write, so no analysis either.
func TestARefreshWritesBackWhatTheFeedsChanged(t *testing.T) {
	ctx := context.Background()
	src := feedsKnowTwo()
	n, store, _ := scanned(t, src)
	counted := &amendCount{Store: store.Store.(*memory.Store)}
	store.Store = counted
	refresh := func(what string, changed int, read bool) {
		t.Helper()
		before := store.Version()
		counted.calls, counted.elements = 0, 0
		got, all, err := n.RefreshIntel(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		if got != changed || all != read {
			t.Errorf("%s: %d changed, feeds read %v; want %d and %v", what, got, all, changed, read)
		}
		if moved := store.Version() != before; moved != (changed > 0) {
			t.Errorf("%s: the graph's version moved = %v", what, moved)
		}
		if counted.elements != changed || (counted.calls > 0) != (changed > 0) {
			t.Errorf("%s: the store was asked %d times to write %d elements, want only the %d that changed",
				what, counted.calls, counted.elements, changed)
		}
	}
	refresh("nothing new", 0, true)

	src.table["CVE-2024-0001"] = threatintel.Intel{EPSS: 0.7, Percentile: 0.9}
	src.table["CVE-2024-0002"] = threatintel.Intel{KEV: true, EPSS: 0.03, Percentile: 0.5}
	src.kevDown, src.epssDown = true, true
	refresh("feeds down", 0, false)
	src.kevDown, src.epssDown = false, false
	refresh("one left KEV, the other entered it", 4, true)
	if got := stateOf(t, store, "CVE-2024-0001"); got != (cveState{false, 0.7, 0.7, "epss"}) {
		t.Errorf("the CVE that left KEV is %+v", got)
	}
	if got := stateOf(t, store, "CVE-2024-0002"); got != (cveState{true, 0.03, 0.95, "kev"}) {
		t.Errorf("the CVE that entered KEV is %+v", got)
	}
	refresh("the same again", 0, true)

	src.table = nil
	src.epssDown = true
	refresh("KEV alone has news", 2, false)
	if got := stateOf(t, store, "CVE-2024-0002"); got != (cveState{false, 0.03, 0.03, "epss"}) {
		t.Errorf("out of KEV, and EPSS not read: %+v", got)
	}
	src.epssDown = false
	refresh("no feed lists them any more", 4, true)
	if got := stateOf(t, store, "CVE-2024-0001"); got != (cveState{false, nil, 0.7, ""}) {
		t.Errorf("with no evidence left it is %+v, want its severity's weight", got)
	}
	if got := stateOf(t, store, "CVE-2024-0002"); got != (cveState{false, nil, 0.7, ""}) {
		t.Errorf("the other CVE, which left the tables too: %+v", got)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range snap.Nodes {
		if ls, _ := graph.LastSeen(node.Properties); ls != 1_700_000_000 {
			t.Errorf("%s: last_seen %d: a refresh is not a sighting", node.Name, ls)
		}
	}
}

// The weight a scan would give is by the severity its own package has, not by the one that the
// CVE's node keeps of all that have it.
func TestARefreshPutsBackThePackagesOwnWeight(t *testing.T) {
	src := feedsKnowTwo()
	n, store, scan := scanned(t, src)
	scan(ontology.Edge{Type: ontology.EdgeAffects, From: ontology.NewID(ontology.LabelLibrary, "lib@1"),
		To: ontology.NewID(ontology.LabelCVE, "CVE-2024-0001"), ExploitProbability: 0.4,
		Properties: map[string]any{ontology.PropSeverity: "MEDIUM"}})
	src.table = nil
	if _, _, err := n.RefreshIntel(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if got := stateOf(t, store, "CVE-2024-0001"); got.p != 0.4 || got.basis != "" {
		t.Errorf("out of the feeds the edge is %+v, want the 0.4 of its own severity", got)
	}
	if got := stateOf(t, store, "CVE-2024-0002"); got.p != 0.7 {
		t.Errorf("an edge that says no severity is %+v, want the 0.7 of the CVE's", got)
	}
}

// A weight no feed made is not the feeds' to correct.
func TestARefreshLeavesOtherWeightsAlone(t *testing.T) {
	src := &stubIntel{}
	n, store, scan := scanned(t, src)
	scan(ontology.Edge{Type: ontology.EdgeAffects, From: ontology.NewID(ontology.LabelLibrary, "lib@1"),
		To: ontology.NewID(ontology.LabelCVE, "CVE-2024-0002"), ExploitProbability: 0.33,
		Properties: map[string]any{ontology.PropWeightBasis: "red team"}})
	if changed, _, err := n.RefreshIntel(context.Background(), ""); err != nil || changed != 0 {
		t.Fatalf("%d changed, err %v; want nothing", changed, err)
	}
	if got := stateOf(t, store, "CVE-2024-0002"); got.p != 0.33 || got.basis != "red team" {
		t.Errorf("the edge is %+v", got)
	}
}
