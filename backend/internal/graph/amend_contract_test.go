package graph_test

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// assertAmendCorrectsWhatIsThere holds the stores to what an amendment is: it changes what
// the graph says of an element, and nothing about whether, since when or on whose word the
// element is there. A CVE enters the list of exploited ones without anybody scanning.
func assertAmendCorrectsWhatIsThere(t *testing.T, s graph.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	taken := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	scan := func(at time.Time, nodes []ontology.Node, edges []ontology.Edge) {
		t.Helper()
		must(graph.ApplyEvent(ctx, s, ontology.Event{Source: "trivy", ObservedAt: at,
			Snapshot: &ontology.Snapshot{Scope: "image:am-app", Taken: at}, Nodes: nodes, Edges: edges}), "scan")
	}
	lib := ontology.Node{ID: "am-lib", Label: ontology.LabelLibrary, Name: "lib@1"}
	cve := ontology.Node{ID: "am-cve", Label: ontology.LabelCVE, Name: "CVE-2024-0001",
		Properties: map[string]any{ontology.PropSeverity: "HIGH"}}
	affects := ontology.Edge{Type: ontology.EdgeAffects, From: "am-lib", To: "am-cve", ExploitProbability: 0.7,
		Properties: map[string]any{"fixed_in": "2"}}
	scan(taken, []ontology.Node{lib, cve}, []ontology.Edge{affects})

	amender, ok := s.(graph.Amender)
	if !ok {
		t.Fatal("store does not implement graph.Amender")
	}
	reader, ok := s.(graph.NodeReader)
	if !ok {
		t.Fatal("store does not implement graph.NodeReader")
	}
	read := func() (ontology.Node, ontology.Edge) {
		t.Helper()
		snap, err := s.Snapshot(ctx)
		must(err, "snapshot")
		if _, there := snap.NodeByID()["am-ghost"]; there {
			t.Fatal("an amendment created a node")
		}
		for _, e := range snap.Edges {
			if e.Type == affects.Type && e.From == affects.From && e.To == affects.To {
				return snap.NodeByID()["am-cve"], e
			}
		}
		t.Fatal("the edge is gone")
		return ontology.Node{}, ontology.Edge{}
	}
	epoch := func() int64 {
		t.Helper()
		v, err := s.(graph.RemovalEpocher).RemovalEpoch(ctx)
		must(err, "removal epoch")
		return v
	}
	version := func() int64 {
		t.Helper()
		sv, ok := s.(graph.SharedVersioner)
		if !ok {
			return epoch() // the memory store's version is its wrapper's
		}
		v, err := sv.GraphVersion(ctx)
		must(err, "version")
		return v
	}
	amend := func(what string, want int, nodes []ontology.Node, edges []ontology.Edge) {
		t.Helper()
		v, e := version(), epoch()
		got, err := amender.Amend(ctx, nodes, edges)
		must(err, what)
		if got != want {
			t.Errorf("%s: %d elements changed, want %d", what, got, want)
		}
		if moved := version() != v; moved != (want > 0) {
			t.Errorf("%s: the version moved = %v", what, moved)
		}
		if moved := epoch() != e; moved != (want > 0) {
			t.Errorf("%s: the removal epoch moved = %v: a reader of deltas is not told", what, moved)
		}
	}
	number := func(props map[string]any, k string) float64 { v, _ := props[k].(float64); return v }

	stored, _ := read()
	seen, _ := graph.LastSeen(stored.Properties)
	if seen != taken.Unix() {
		t.Fatalf("last_seen %d after the scan, want %d", seen, taken.Unix())
	}

	// The CVE is exploited now. A node and an edge the graph does not have stay out of it.
	exploited := []ontology.Node{
		{ID: "am-cve", Label: ontology.LabelCVE, Properties: map[string]any{ontology.PropKEV: true, ontology.PropEPSS: 0.25}},
		{ID: "am-ghost", Label: ontology.LabelCVE, Properties: map[string]any{ontology.PropKEV: true}}}
	weighed := []ontology.Edge{
		{Type: ontology.EdgeAffects, From: "am-lib", To: "am-cve", ExploitProbability: 0.95, Properties: map[string]any{ontology.PropWeightBasis: "kev"}},
		{Type: ontology.EdgeAffects, From: "am-lib", To: "am-ghost", ExploitProbability: 0.95}}
	amend("a new fact", 2, exploited, weighed)
	n, e := read()
	if !n.Bool(ontology.PropKEV) || number(n.Properties, ontology.PropEPSS) != 0.25 ||
		n.Properties[ontology.PropSeverity] != "HIGH" || n.Name != cve.Name {
		t.Errorf("the amended node is %+v", n)
	}
	if e.ExploitProbability != 0.95 || e.Properties[ontology.PropWeightBasis] != "kev" || e.Properties["fixed_in"] != "2" {
		t.Errorf("the amended edge is %+v", e)
	}
	for what, props := range map[string]map[string]any{"node": n.Properties, "edge": e.Properties} {
		if got, _ := graph.LastSeen(props); got != seen {
			t.Errorf("the %s's last_seen is %d, want %d: nobody saw it again", what, got, seen)
		}
	}
	amend("the same again", 0, exploited, weighed)

	// The nodes are read back by label and id; one that is not there is left out.
	nodes, err := reader.NodesByID(ctx, ontology.LabelCVE, []string{"am-ghost", "am-cve", "am-lib"})
	must(err, "nodes by id")
	if len(nodes) != 1 || nodes[0].ID != "am-cve" || nodes[0].Label != ontology.LabelCVE || nodes[0].Name != cve.Name ||
		!nodes[0].Bool(ontology.PropKEV) || number(nodes[0].Properties, ontology.PropEPSS) != 0.25 {
		t.Errorf("read %+v, want the CVE alone, as it was amended", nodes)
	}

	// A nil takes a property away.
	amend("a fact withdrawn", 2,
		[]ontology.Node{{ID: "am-cve", Label: ontology.LabelCVE, Properties: map[string]any{ontology.PropKEV: false, ontology.PropEPSS: nil}}},
		[]ontology.Edge{{Type: ontology.EdgeAffects, From: "am-lib", To: "am-cve", ExploitProbability: 0.7, Properties: map[string]any{ontology.PropWeightBasis: nil}}})
	n, e = read()
	if _, has := n.Properties[ontology.PropEPSS]; has || n.Bool(ontology.PropKEV) {
		t.Errorf("the node kept what was withdrawn: %+v", n.Properties)
	}
	if _, has := e.Properties[ontology.PropWeightBasis]; has || e.ExploitProbability != 0.7 {
		t.Errorf("the edge kept what was withdrawn: %+v", e)
	}

	// The amendment put nobody's name on the CVE: the scan that no longer lists it takes it out.
	scan(taken.Add(time.Minute), []ontology.Node{lib}, nil)
	_, err = s.(graph.Sweeper).Sweep(ctx, "trivy", "image:am-app", taken.Add(time.Minute))
	must(err, "sweep")
	snap, err := s.Snapshot(ctx)
	must(err, "snapshot")
	if _, there := snap.NodeByID()["am-cve"]; there {
		t.Error("an amended CVE outlived the scan that no longer lists it")
	}
}
