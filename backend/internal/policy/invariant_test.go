package policy

import (
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func TestBuiltinInvariants(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "alb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "c", Label: ontology.LabelContainer, Name: "app"},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
				Properties: map[string]any{ontology.PropCrownJewel: true}},
			{ID: "bucket", Label: ontology.LabelBucket, Name: "public-data",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: "lb", To: "c"},
			{Type: ontology.EdgeAssumes, From: "c", To: "role"},
		},
	}

	violations := NewEngine(Builtins()...).Evaluate(snap)

	got := map[string]Violation{}
	for _, v := range violations {
		got[v.InvariantID] = v
	}

	// Path invariant: lb -> c -> role should fire.
	v, ok := got["no-internet-to-sensitive-asset"]
	if !ok {
		t.Fatal("expected no-internet-to-sensitive-asset violation")
	}
	if len(v.Nodes) != 3 || v.Nodes[0].ID != "lb" || v.Nodes[2].ID != "role" {
		t.Errorf("unexpected violation path: %+v", v.Nodes)
	}

	// Node invariant: the public bucket should fire.
	if pb, ok := got["no-public-data-store"]; !ok {
		t.Error("expected no-public-data-store violation")
	} else if len(pb.Nodes) != 1 || pb.Nodes[0].ID != "bucket" {
		t.Errorf("unexpected public-data-store node: %+v", pb.Nodes)
	}

	// There is no Secret, so that invariant must NOT fire.
	if _, ok := got["no-internet-to-secret"]; ok {
		t.Error("did not expect a secret violation")
	}
}

func TestNoViolationsWhenSegmented(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "role", Label: ontology.LabelIAMRole, Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		// no edges connecting them
	}
	if v := NewEngine(Builtins()...).Evaluate(snap); len(v) != 0 {
		t.Fatalf("expected 0 violations, got %d: %+v", len(v), v)
	}
}

// A sensitive asset that is itself internet-exposed has no path to report - there is no
// edge to cross - so the path invariant never fired on it. Merely reachable, it is not
// counted as compromised either; this is where it is reported. Any label: the data-store
// invariant covers buckets and databases only.
func TestAnInternetExposedSensitiveAssetIsReported(t *testing.T) {
	snap := graph.Snapshot{Nodes: []ontology.Node{
		{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "ledger-host",
			Properties: map[string]any{ontology.PropInternetExposed: true, ontology.PropCrownJewel: true}},
		{ID: "db", Label: ontology.LabelDatabase, Name: "internal",
			Properties: map[string]any{ontology.PropCrownJewel: true}},
		{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge",
			Properties: map[string]any{ontology.PropInternetExposed: true}},
	}}
	var hits []string
	for _, v := range NewEngine(Builtins()...).Evaluate(snap) {
		if v.InvariantID == "no-internet-exposed-sensitive-asset" {
			hits = append(hits, v.Nodes[0].ID)
		}
	}
	if len(hits) != 1 || hits[0] != "vm" {
		t.Errorf("violations on %v, want exactly the exposed sensitive VM", hits)
	}
}

// Every target is reported, once, from the source nearest to it, and in one order whatever
// order the store returns the graph in. The search stopped at the first target of each source:
// with two unsigned images behind one load balancer, one was named and nothing said of the
// other.
func TestEveryTargetIsReportedOnce(t *testing.T) {
	entry := func(id string) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}}
	}
	unsigned := func(id string) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelImage, Properties: map[string]any{ontology.PropSigned: false}}
	}
	snap := graph.Snapshot{
		Nodes: []ontology.Node{entry("lb"), entry("vpn"), entry("waf"), {ID: "shop"}, {ID: "bank"}, {ID: "atm"},
			unsigned("shop:1"), unsigned("bank:1"), unsigned("idle:1"), {ID: "key", Label: ontology.LabelSecret}},
		Edges: []ontology.Edge{{From: "lb", To: "shop"}, {From: "lb", To: "bank"}, {From: "shop", To: "shop:1"},
			{From: "bank", To: "bank:1"}, {From: "bank", To: "key"}, {From: "vpn", To: "key"},
			{From: "lb", To: "atm"}, {From: "atm", To: "bank:1"}, // as short a way as by bank
			{Type: ontology.EdgeMitigates, From: "waf", To: "idle:1"}}, // no way in
	}
	want := []string{"no-internet-to-secret: vpn key", "no-internet-to-unsigned-image: lb atm bank:1", "no-internet-to-unsigned-image: lb shop shop:1"}
	for range 2 {
		var got []string
		for _, v := range NewEngine(Builtins()...).Evaluate(snap) {
			ids := make([]string, len(v.Nodes))
			for i, n := range v.Nodes {
				ids[i] = n.ID
			}
			got = append(got, v.InvariantID+": "+strings.Join(ids, " "))
		}
		if !slices.Equal(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
		slices.Reverse(snap.Nodes)
		slices.Reverse(snap.Edges)
	}
}

// The one search finds what a search from each source on its own does: for every target that
// another source reaches, a real path of the shortest length. Small dense graphs have the
// cases that are easy to miss - a target that is a source itself and lies in a loop.
func TestTheSearchFindsWhatOneFromEachSourceDoes(t *testing.T) {
	inv := Invariant{ID: "x",
		Source: func(n ontology.Node) bool { return n.Bool("source") },
		Target: func(n ontology.Node) bool { return n.Bool("target") }}
	rng := rand.New(rand.NewPCG(7, 73))
	reported := 0
	for range 3000 {
		size := 2 + rng.IntN(5)
		var snap graph.Snapshot
		leads := make([][]bool, size)
		for from := range size {
			snap.Nodes = append(snap.Nodes, ontology.Node{ID: strconv.Itoa(from),
				Properties: map[string]any{"source": rng.IntN(2) == 0, "target": rng.IntN(2) == 0}})
			leads[from] = make([]bool, size)
			for to := range size {
				if leads[from][to] = rng.IntN(4) == 0; leads[from][to] {
					snap.Edges = append(snap.Edges, ontology.Edge{From: strconv.Itoa(from), To: strconv.Itoa(to)})
				}
			}
		}
		want := map[string]int{} // the target to the length of the shortest way there
		for i, src := range snap.Nodes {
			if !inv.Source(src) {
				continue
			}
			for to, steps := range distances(i, leads) {
				if best, seen := want[strconv.Itoa(to)]; to != i && inv.Target(snap.Nodes[to]) && (!seen || steps < best) {
					want[strconv.Itoa(to)] = steps
				}
			}
		}
		got := map[string]int{}
		for _, v := range NewEngine(inv).Evaluate(snap) {
			last := len(v.Nodes) - 1
			got[v.Nodes[last].ID] = last
			for i := range last {
				from, _ := strconv.Atoi(v.Nodes[i].ID)
				to, _ := strconv.Atoi(v.Nodes[i+1].ID)
				if !leads[from][to] || !inv.Source(v.Nodes[0]) {
					t.Fatalf("no path: %v, over %v", v.Nodes, snap.Edges)
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("got %v, want %v\nnodes %v\nedges %v", got, want, snap.Nodes, snap.Edges)
		}
		reported += len(got)
	}
	if reported < 1000 {
		t.Errorf("only %d violations in all: the graphs are too sparse to test anything", reported)
	}
}

// distances is how many steps every node is from one, for those that can be reached.
func distances(from int, leads [][]bool) map[int]int {
	steps := map[int]int{from: 0}
	for next := []int{from}; len(next) > 0; next = next[1:] {
		for to, ok := range leads[next[0]] {
			if _, seen := steps[to]; ok && !seen {
				steps[to] = steps[next[0]] + 1
				next = append(next, to)
			}
		}
	}
	return steps
}
