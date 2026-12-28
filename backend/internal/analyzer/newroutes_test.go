package analyzer

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func itself(id string) []string { return []string{id} }

// NewRoutes looks only where the second graph has something the first had not. Whatever the
// two are, it finds what comparing every route of each finds.
func TestNewRoutesAreWhatComparingEveryRouteFinds(t *testing.T) {
	const tolerance = 1e-9
	type key [2]string
	routes := func(snap graph.Snapshot) map[key]float64 {
		out := map[key]float64{}
		for _, p := range FindCriticalPaths(snap) {
			out[key{p.Source().ID, p.Target().ID}] = p.Score
		}
		return out
	}
	found, listed := 0, 0
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 7))
		n := 4 + r.IntN(9)
		id := func(i int) string { return fmt.Sprintf("n%02d", i) }
		draw := func() graph.Snapshot {
			var g graph.Snapshot
			for i := range n {
				g.Nodes = append(g.Nodes, ontology.Node{ID: id(i), Label: ontology.LabelContainer, Properties: map[string]any{
					ontology.PropInternetExposed: r.IntN(4) == 0, ontology.PropCrownJewel: r.IntN(4) == 0, ontology.PropPublicAccess: r.IntN(12) == 0}})
			}
			for range n * 2 {
				g.Edges = append(g.Edges, ontology.Edge{Type: ontology.EdgeConnectsTo, From: id(r.IntN(n)), To: id(r.IntN(n)), ExploitProbability: float64(1+r.IntN(9)) / 10})
			}
			return g
		}
		before := draw()
		// after is before with a few of its parts drawn again, or taken away.
		after, other := graph.Snapshot{Nodes: append([]ontology.Node(nil), before.Nodes...), Edges: append([]ontology.Edge(nil), before.Edges...)}, draw()
		for range r.IntN(4) {
			i := r.IntN(n)
			after.Nodes[i] = other.Nodes[i]
		}
		for range r.IntN(5) {
			i := r.IntN(len(after.Edges))
			if after.Edges[i] = other.Edges[i]; r.IntN(3) == 0 {
				after.Edges = append(after.Edges[:i], after.Edges[i+1:]...)
			}
		}

		was, now := routes(before), routes(after)
		want := map[key]float64{}
		for k, score := range now {
			if old, ok := was[k]; !ok || score > old+tolerance {
				want[k] = score
			}
		}
		got, err := NewRoutes(context.Background(), before, after, itself, tolerance)
		if err != nil {
			t.Fatal(err)
		}
		last := 2.0
		for _, rt := range got {
			k := key{rt.Source, rt.Target}
			score, ok := want[k]
			if !ok || score != rt.Score {
				t.Fatalf("graph %d: route %v scored %v: want %v, there %v", seed, k, rt.Score, score, ok)
			}
			if rt.Score > last {
				t.Fatalf("graph %d: the routes are not the likeliest first", seed)
			}
			last = rt.Score
			at, product := rt.Source, 1.0
			for _, st := range rt.Steps {
				if st.From != at {
					t.Fatalf("graph %d: route %v is not a chain of hops: %+v", seed, k, rt.Steps)
				}
				at, product = st.To, product*st.Probability
			}
			if at != rt.Target || product != rt.Score {
				t.Fatalf("graph %d: the hops of %v lead to %s with %v, want %v", seed, k, at, product, rt.Score)
			}
			delete(want, k)
		}
		if len(want) != 0 {
			t.Fatalf("graph %d: routes missed: %v", seed, want)
		}
		found += len(got)
		listed += len(now)
	}
	if found < 200 || listed < 2*found {
		t.Fatalf("%d new routes of %d: the graphs drawn prove little", found, listed)
	}
}

// An asset may have gone by another id, or by one that stands for more: a route between
// what the two ends were is an old one, unless it was less likely.
func TestARouteBetweenWhatItsEndsWereIsAnOldOne(t *testing.T) {
	exposed := func(id string) ontology.Node {
		return ontology.Node{ID: id, Properties: map[string]any{ontology.PropInternetExposed: true}}
	}
	jewel := func(id string) ontology.Node {
		return ontology.Node{ID: id, Properties: map[string]any{ontology.PropCrownJewel: true}}
	}
	to := func(from, to string, p float64) ontology.Edge {
		return ontology.Edge{Type: ontology.EdgeAssumes, From: from, To: to, ExploitProbability: p}
	}
	before := graph.Snapshot{Nodes: []ontology.Node{exposed("old"), jewel("admin"), exposed("other")}, Edges: []ontology.Edge{to("old", "admin", 0.8)}}
	was := func(id string) []string {
		switch id {
		case "new":
			return []string{"new", "old"}
		case "admin/policy":
			return []string{"admin/policy", "admin"}
		}
		return []string{id}
	}
	for _, c := range []struct {
		name string
		edge ontology.Edge
		want int
	}{
		{"to the same", to("new", "admin", 0.8), 0},
		{"to one that stood for it", to("new", "admin/policy", 0.8), 0},
		{"likelier", to("new", "admin/policy", 0.9), 1},
		{"from another, that led nowhere", to("other", "admin/policy", 0.8), 1},
	} {
		after := graph.Snapshot{Nodes: []ontology.Node{exposed("new"), exposed("other"), jewel("admin"), jewel("admin/policy")}, Edges: []ontology.Edge{c.edge}}
		if got, err := NewRoutes(context.Background(), before, after, was, 1e-9); err != nil || len(got) != c.want {
			t.Errorf("%s: %+v, %v: want %d", c.name, got, err, c.want)
		}
	}

	// So is one that an attacker holds from the start, where any that stood for it was held.
	public := jewel("bucket-2")
	public.Properties[ontology.PropPublicAccess] = true
	after := graph.Snapshot{Nodes: []ontology.Node{public}}
	stood := func(string) []string { return []string{"bucket-0", "bucket-1"} }
	for want, held := range []bool{true, false} {
		one := jewel("bucket-1")
		one.Properties[ontology.PropPublicAccess] = held
		if got, err := NewRoutes(context.Background(), graph.Snapshot{Nodes: []ontology.Node{jewel("bucket-0"), one}}, after, stood, 1e-9); err != nil || len(got) != want {
			t.Errorf("a public asset, one that stood for it public %v: %+v, %v: want %d", held, got, err, want)
		}
	}
}

// Two hops on one cause count once, as in the score of a path.
func TestANewRouteIsScoredAsItsPathIs(t *testing.T) {
	nodes := []ontology.Node{{ID: "in", Properties: map[string]any{ontology.PropInternetExposed: true}}, {ID: "mid"}, {ID: "end", Properties: map[string]any{ontology.PropCrownJewel: true}}}
	caused := func(from, to string) ontology.Edge {
		return ontology.Edge{Type: ontology.EdgeExploits, From: from, To: to, ExploitProbability: 0.5, Properties: map[string]any{ontology.PropWeightCause: "CVE-2026-1"}}
	}
	after := graph.Snapshot{Nodes: nodes, Edges: []ontology.Edge{caused("in", "mid"), caused("mid", "end")}}
	got, err := NewRoutes(context.Background(), graph.Snapshot{Nodes: nodes}, after, itself, 1e-9)
	if err != nil || len(got) != 1 || got[0].Score != FindCriticalPaths(after)[0].Score || got[0].Score != 0.5 {
		t.Errorf("%+v, %v: want one route scored 0.5, as FindCriticalPaths does", got, err)
	}
	// The same hop on a cause of its own is another hop.
	apart := after.Edges[1]
	apart.Properties = nil
	if got, err = NewRoutes(context.Background(), graph.Snapshot{Nodes: nodes, Edges: []ontology.Edge{after.Edges[0], apart}}, after, itself, 1e-9); err != nil || len(got) != 1 {
		t.Errorf("%+v, %v: want the route that became likelier", got, err)
	}
}

// Whoever asked has gone: the search stops, and answers nothing from the part it did.
func TestTheSearchForNewRoutesStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	after := graph.Snapshot{Nodes: []ontology.Node{{ID: "in", Properties: map[string]any{ontology.PropInternetExposed: true}}, {ID: "end", Properties: map[string]any{ontology.PropCrownJewel: true}}},
		Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: "in", To: "end", ExploitProbability: 0.9}}}
	if got, err := NewRoutes(ctx, graph.Snapshot{}, after, itself, 0); err == nil || got != nil {
		t.Errorf("%+v, %v: want nothing and the context's error", got, err)
	}
}
