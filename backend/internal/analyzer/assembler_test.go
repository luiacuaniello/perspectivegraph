package analyzer

import (
	"context"
	"reflect"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// TestBothBuildersAgree is the guard on the shared assembler. An AttackPath can be
// produced two ways - the in-process Dijkstra (reconstruct) and the database
// pathfinder (attackPathFromRaw) - and before assembleAttackPath existed each one
// carried its own copy of the scoring assembly, so an edit to one could silently
// diverge from the other. This pins them to the same output for the same route.
func TestBothBuildersAgree(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "app-vm",
				Properties: map[string]any{ontology.PropRuntimeAlert: true}},
			{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2021-44228",
				Properties: map[string]any{ontology.PropCVSS: 10.0, ontology.PropKEV: true}},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "admin-role",
				Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: "lb", To: "vm", ExploitProbability: 0.9},
			{Type: ontology.EdgeAffects, From: "vm", To: "cve", ExploitProbability: 0.8},
			{Type: ontology.EdgeExploits, From: "cve", To: "role", ExploitProbability: 0.7,
				Properties: map[string]any{ontology.PropWeightBasis: "kev"}},
		},
	}

	viaDijkstra := FindCriticalPaths(snap)
	if len(viaDijkstra) != 1 {
		t.Fatalf("expected 1 path from the in-process pathfinder, got %d", len(viaDijkstra))
	}

	byID := snap.NodeByID()
	viaDB, ok := attackPathFromRaw(graph.RawPath{
		Nodes: []ontology.Node{byID["lb"], byID["vm"], byID["cve"], byID["role"]},
		Edges: snap.Edges,
	})
	if !ok {
		t.Fatal("the database pathfinder rejected a well-formed route")
	}

	if !reflect.DeepEqual(viaDijkstra[0], viaDB) {
		a, b := viaDijkstra[0], viaDB
		t.Errorf("the two builders diverged:\n  dijkstra: id=%s score=%.6f ub=%.6f conf=%.6f post=%.6f mix=%.6f runtime=%v corr=%v\n  database: id=%s score=%.6f ub=%.6f conf=%.6f post=%.6f mix=%.6f runtime=%v corr=%v",
			a.ID, a.Score, a.ScoreUpperBound, a.Confidence, a.PosteriorMean, a.MixtureScore, a.RuntimeConfirmed, a.CorrelatedHops,
			b.ID, b.Score, b.ScoreUpperBound, b.Confidence, b.PosteriorMean, b.MixtureScore, b.RuntimeConfirmed, b.CorrelatedHops)
	}
}

// One CVE is in two packages, each with a fix and a severity of its own, and its node can hold
// only one of each. A route shows what was reported of the package it goes through, whichever
// search found it. What the edge does not say, as in a graph from before, the node does.
func TestARouteShowsTheFindingOfItsOwnPackage(t *testing.T) {
	cve := func(severity, fixed string) map[string]any {
		return map[string]any{ontology.PropSeverity: severity, ontology.PropFixedVersion: fixed, ontology.PropKEV: true}
	}
	for _, tc := range []struct {
		name string
		says map[string]any
		want map[string]any
	}{
		{"its own fix and severity", map[string]any{ontology.PropSeverity: "MEDIUM", ontology.PropFixedVersion: "0.17.0"}, cve("MEDIUM", "0.17.0")},
		{"no fix yet", map[string]any{ontology.PropSeverity: "HIGH", ontology.PropFixedVersion: ""}, cve("HIGH", "")},
		{"nothing", nil, cve("HIGH", "1.52.0-1+deb12u1")},
	} {
		snap := graph.Snapshot{
			Nodes: []ontology.Node{
				{ID: "net", Label: ontology.LabelLibrary, Name: "golang.org/x/net@0.7.0", Properties: map[string]any{ontology.PropInternetExposed: true}},
				{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2023-44487", Properties: cve("HIGH", "1.52.0-1+deb12u1")},
				{ID: "db", Label: ontology.LabelDatabase, Name: "db", Properties: map[string]any{ontology.PropCrownJewel: true}},
			},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeAffects, From: "net", To: "cve", ExploitProbability: 0.4, Properties: tc.says},
				{Type: ontology.EdgeExploits, From: "cve", To: "db", ExploitProbability: 0.7},
			},
		}
		best, err := KShortestPaths(context.Background(), snap, "net", "db", 1)
		if err != nil {
			t.Fatal(err)
		}
		viaDB, _ := attackPathFromRaw(graph.RawPath(snap))
		for search, p := range map[string]AttackPath{"the paths": FindCriticalPaths(snap)[0], "the alternatives": best[0], "the database": viaDB} {
			if got := p.Nodes[1].Properties; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s: %s show %v, want %v", tc.name, search, got, tc.want)
			}
		}
		if got := snap.Nodes[1].Properties; !reflect.DeepEqual(got, cve("HIGH", "1.52.0-1+deb12u1")) {
			t.Errorf("%s: the graph's own CVE was changed to %v", tc.name, got)
		}
	}
}

func TestClampProbability(t *testing.T) {
	cases := map[float64]float64{0: 0.01, -1: 0.01, 0.5: 0.5, 1: 1, 1.5: 1}
	for in, want := range cases {
		if got := graph.ClampProbability(in); got != want {
			t.Errorf("graph.ClampProbability(%v) = %v, want %v", in, got, want)
		}
	}
}
