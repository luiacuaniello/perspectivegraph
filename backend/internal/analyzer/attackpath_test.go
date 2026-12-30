package analyzer

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Graph under test:
//
//	(LB, internet)  --EXPOSES p=0.9-->  (Container)
//	(Container)     --AFFECTS p=0.5-->  (CVE)
//	(CVE)           --EXPLOITS p=0.8-->  (Role, crown jewel)
//	(Container)     --ASSUMES p=0.2-->  (Role)          // a weaker direct route
//
// Best path LB→Container→CVE→Role:  0.9 * 0.5 * 0.8 = 0.36
// Direct   LB→Container→Role:       0.9 * 0.2       = 0.18
// Dijkstra over -ln(p) must pick the 0.36 route.
func TestFindCriticalPaths(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb",
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "c1", Label: ontology.LabelContainer, Name: "payments"},
			{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2021-44228"},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
				Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: "lb", To: "c1", ExploitProbability: 0.9},
			{Type: ontology.EdgeAffects, From: "c1", To: "cve", ExploitProbability: 0.5},
			{Type: ontology.EdgeExploits, From: "cve", To: "role", ExploitProbability: 0.8},
			{Type: ontology.EdgeAssumes, From: "c1", To: "role", ExploitProbability: 0.2},
		},
	}

	paths := FindCriticalPaths(snap)
	if len(paths) != 1 {
		t.Fatalf("expected 1 critical path, got %d", len(paths))
	}

	best := paths[0]
	if got, want := best.Score, 0.36; math.Abs(got-want) > 1e-9 {
		t.Errorf("score = %v, want %v", got, want)
	}
	if best.Source().ID != "lb" || best.Target().ID != "role" {
		t.Errorf("path endpoints = %s..%s, want lb..role", best.Source().ID, best.Target().ID)
	}
	wantNodes := []string{"lb", "c1", "cve", "role"}
	if len(best.Nodes) != len(wantNodes) {
		t.Fatalf("path length = %d, want %d", len(best.Nodes), len(wantNodes))
	}
	for i, id := range wantNodes {
		if best.Nodes[i].ID != id {
			t.Errorf("node[%d] = %s, want %s", i, best.Nodes[i].ID, id)
		}
	}
}

// TestScoreBandAndCorrelation pins the C1 independence honesty: the headline
// Score is the product (independence), ScoreUpperBound is the weakest hop (the
// shared-cause / comonotonic bound), and CorrelatedHops flags when two hops rest
// on the same weight basis.
func TestScoreBandAndCorrelation(t *testing.T) {
	jewel := map[string]any{ontology.PropCrownJewel: true}
	internet := map[string]any{ontology.PropInternetExposed: true}

	t.Run("correlated heuristic hops", func(t *testing.T) {
		// Two hops, both topology defaults → basis "heuristic" twice → correlated.
		// Score = 0.9*0.4 = 0.36; ScoreUpperBound = min(0.9,0.4) = 0.4.
		snap := graph.Snapshot{
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb", Properties: internet},
				{ID: "c1", Label: ontology.LabelContainer, Name: "payments"},
				{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: jewel},
			},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: "lb", To: "c1", ExploitProbability: 0.9},
				{Type: ontology.EdgeAssumes, From: "c1", To: "role", ExploitProbability: 0.4},
			},
		}
		p := onlyPath(t, snap)
		if math.Abs(p.Score-0.36) > 1e-9 {
			t.Errorf("score = %v, want 0.36 (product)", p.Score)
		}
		if math.Abs(p.ScoreUpperBound-0.4) > 1e-9 {
			t.Errorf("scoreUpperBound = %v, want 0.4 (weakest hop)", p.ScoreUpperBound)
		}
		if p.ScoreUpperBound < p.Score {
			t.Errorf("upper bound %v < score %v - band inverted", p.ScoreUpperBound, p.Score)
		}
		if !p.CorrelatedHops {
			t.Errorf("expected correlatedHops=true for two heuristic hops")
		}
	})

	t.Run("distinct bases not correlated", func(t *testing.T) {
		// EXPOSES → heuristic, AFFECTS onto a CVSS-anchored CVE → cvss. Distinct
		// bases → not flagged.
		snap := graph.Snapshot{
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb", Properties: internet},
				{ID: "c1", Label: ontology.LabelContainer, Name: "payments"},
				{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2024-0001",
					Properties: map[string]any{ontology.PropCVSS: 9.1, ontology.PropCrownJewel: true}},
			},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: "lb", To: "c1", ExploitProbability: 0.8},
				{Type: ontology.EdgeAffects, From: "c1", To: "cve", ExploitProbability: 0.6},
			},
		}
		p := onlyPath(t, snap)
		if p.CorrelatedHops {
			t.Errorf("expected correlatedHops=false for distinct bases")
		}
	})

	t.Run("single hop collapses the band", func(t *testing.T) {
		snap := graph.Snapshot{
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb", Properties: internet},
				{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: jewel},
			},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: "lb", To: "role", ExploitProbability: 0.7},
			},
		}
		p := onlyPath(t, snap)
		if math.Abs(p.ScoreUpperBound-p.Score) > 1e-9 {
			t.Errorf("single-hop band should collapse: score=%v upper=%v", p.Score, p.ScoreUpperBound)
		}
		if p.CorrelatedHops {
			t.Errorf("a single hop cannot be correlated")
		}
	})
}

func onlyPath(t *testing.T, snap graph.Snapshot) AttackPath {
	t.Helper()
	paths := FindCriticalPaths(snap)
	if len(paths) != 1 {
		t.Fatalf("expected 1 path, got %d", len(paths))
	}
	return paths[0]
}

func TestNoPathWhenUnreachable(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer,
				Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "db", Label: ontology.LabelVirtualMachine,
				Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		// no edges connecting them
	}
	if paths := FindCriticalPaths(snap); len(paths) != 0 {
		t.Fatalf("expected 0 paths, got %d", len(paths))
	}
}

// Route is how history, the red-team oracle and the OSCAL export name a path, and the
// weakest basis is what calibration files a verdict under: the least-evidenced hop's,
// whatever its place on the path, and only among the hops that carry one.
func TestRouteAndWeakestBasis(t *testing.T) {
	p := AttackPath{
		Nodes: []ontology.Node{{Name: "lb"}, {Name: "vm"}, {Name: "db"}},
		Steps: []Step{
			{WeightBasis: "heuristic", WeightConfidence: 0.4},
			{WeightConfidence: 0.1}, // no basis: not a candidate, however weak
			{WeightBasis: "kev", WeightConfidence: 0.9},
		},
	}
	if got := p.Route(); got != "lb → vm → db" {
		t.Errorf("Route() = %q, want %q", got, "lb → vm → db")
	}
	if got := p.WeakestBasis(); got != "heuristic" {
		t.Errorf("WeakestBasis() = %q, want the least-evidenced hop's, heuristic", got)
	}
	if got := (AttackPath{Steps: []Step{{WeightConfidence: 0.2}}}).WeakestBasis(); got != "" {
		t.Errorf("no hop carries a basis: WeakestBasis() = %q, want empty", got)
	}
}

// tiedGraph is a small graph full of routes that are exactly as likely: two probabilities,
// one of them 1, which costs a route nothing; hops back, so that the certain ones close
// loops; and several relationships between the same assets.
func tiedGraph(rng *rand.Rand) graph.Snapshot {
	probs := []float64{1, 1, 0.5}
	types := []ontology.EdgeType{ontology.EdgeExposes, ontology.EdgeAssumes, ontology.EdgeConnectsTo}
	var snap graph.Snapshot
	const n = 12
	for i := range n {
		props := map[string]any{}
		if i < 2 {
			props[ontology.PropInternetExposed] = true
		}
		if i >= n-2 {
			props[ontology.PropCrownJewel] = true
		}
		if rng.Intn(6) == 0 {
			props[ontology.PropRuntimeAlert] = true
		}
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: fmt.Sprintf("n%02d", i), Label: ontology.LabelContainer, Name: fmt.Sprintf("n%02d", i), Properties: props})
	}
	type key struct {
		from, to int
		typ      ontology.EdgeType
	}
	drawn := map[key]bool{} // a store keeps one relationship of a type between two assets
	for range 40 {
		k := key{rng.Intn(n), rng.Intn(n), types[rng.Intn(len(types))]}
		if drawn[k] {
			continue
		}
		drawn[k] = true
		snap.Edges = append(snap.Edges, ontology.Edge{Type: k.typ, From: snap.Nodes[k.from].ID, To: snap.Nodes[k.to].ID, ExploitProbability: probs[rng.Intn(len(probs))]})
	}
	return snap
}

// A store hands the graph over in any order: a map's, or that of a SELECT with no ORDER BY.
// The routes, their ids, their hops and their order do not depend on it. They did wherever
// two routes were as likely, so the id of an unchanged route changed from one pass to the
// next, and with it went the suppression, the ticket and the age kept under that id.
func TestSameGraphSameRoutesWhateverItsOrder(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(3))
	routes, tied := 0, 0
	for g := range 60 {
		snap := tiedGraph(rng)
		all := everyRoute(snap)
		decided := halfOf(all)
		read := func(snap graph.Snapshot) (string, []AttackPath) {
			var b strings.Builder
			show := func(what string, paths []AttackPath) {
				for _, p := range paths {
					fmt.Fprintf(&b, "%s %s", what, p.ID)
					for _, st := range p.Steps {
						fmt.Fprintf(&b, " %s-%s>%s", st.From, st.EdgeType, st.To)
					}
					b.WriteByte('\n')
				}
			}
			paths := FindCriticalPaths(snap)
			show("found", paths)
			// Each ranking puts the routes in order itself, however it is given them.
			ranked := slices.Clone(paths)
			shuffle := func() {
				rng.Shuffle(len(ranked), func(i, j int) { ranked[i], ranked[j] = ranked[j], ranked[i] })
			}
			shuffle()
			Prioritize(ranked)
			show("ranked", ranked)
			shuffle()
			show("judged", ApplyVerdicts(ranked, func(string) (Verdict, bool) { return Verdict{Outcome: "confirmed"}, true }))
			Prioritize(ranked)
			show("beside", besideDecided(ctx, snap, ranked, decided))
			for _, jewel := range []string{"n10", "n11"} {
				alt, err := KShortestToTarget(ctx, snap, "", jewel, 6)
				if err != nil {
					t.Fatal(err)
				}
				show("other", alt)
			}
			return b.String(), paths
		}
		want, paths := read(snap)
		for _, p := range paths {
			routes++
			met := map[string]bool{}
			for _, n := range p.Nodes {
				if met[n.ID] {
					t.Fatalf("graph %d: the route %s goes through %s twice", g, p.Route(), n.ID)
				}
				met[n.ID] = true
			}
			if as, hops := likeliest(snap, p.Source().ID, p.Target().ID); as != p.Score || hops != len(p.Steps) {
				t.Fatalf("graph %d: %s scores %v in %d hops, and the likeliest route %v in %d", g, p.Route(), p.Score, len(p.Steps), as, hops)
			}
		}
		for range 4 {
			other := graph.Snapshot{Nodes: slices.Clone(snap.Nodes), Edges: slices.Clone(snap.Edges)}
			rng.Shuffle(len(other.Nodes), func(i, j int) { other.Nodes[i], other.Nodes[j] = other.Nodes[j], other.Nodes[i] })
			rng.Shuffle(len(other.Edges), func(i, j int) { other.Edges[i], other.Edges[j] = other.Edges[j], other.Edges[i] })
			if got, _ := read(other); got != want {
				t.Fatalf("graph %d: the same graph in another order gave other routes\n got:\n%s\nwant:\n%s", g, got, want)
			}
		}
		for i := 1; i < len(paths); i++ {
			if paths[i].Score == paths[i-1].Score {
				tied++
			}
		}
		// The database's path finder lists every route in no order at all, and the best of
		// them are the search's. (It scores each of them in full: some of the graphs will do.)
		if g%6 == 0 {
			rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
			if got, want := jsonOf(t, rankRawPaths(all, nil)), jsonOf(t, paths); got != want {
				t.Fatalf("graph %d: ranked out of every route\n%s\nand searched for\n%s", g, got, want)
			}
		}
	}
	if routes < 100 || tied < 50 {
		t.Fatalf("only %d routes and %d ties: the graphs do not test what they should", routes, tied)
	}
}

// everyRoute lists the routes from an entry to a sensitive asset that go through no asset
// twice, one for each relationship where two assets have several.
func everyRoute(snap graph.Snapshot) []graph.RawPath {
	nodes := snap.NodeByID()
	var out []graph.RawPath
	var from func(route graph.RawPath)
	from = func(route graph.RawPath) {
		last := route.Nodes[len(route.Nodes)-1]
		if len(route.Edges) > 0 && last.Bool(ontology.PropCrownJewel) {
			out = append(out, graph.RawPath{Nodes: slices.Clone(route.Nodes), Edges: slices.Clone(route.Edges)})
		}
		for _, e := range snap.Edges {
			if e.From == last.ID && !slices.ContainsFunc(route.Nodes, func(n ontology.Node) bool { return n.ID == e.To }) {
				from(graph.RawPath{Nodes: append(slices.Clone(route.Nodes), nodes[e.To]), Edges: append(slices.Clone(route.Edges), e)})
			}
		}
	}
	for _, n := range snap.Nodes {
		if n.IsSeed() {
			from(graph.RawPath{Nodes: []ontology.Node{n}})
		}
	}
	return out
}

// A control and what it protects are drawn together, and that is no way in. A firewall facing
// the internet was an entry to all there is behind the weakness it protects, so describing it
// raised the risk.
func TestAControlIsNoWayIn(t *testing.T) {
	ctx := context.Background()
	bare := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "web", Label: ontology.LabelContainer},
			{ID: "cve", Label: ontology.LabelCVE},
			{ID: "orders", Label: ontology.LabelDatabase, Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeRoutesTo, From: "lb", To: "web", ExploitProbability: 0.9},
			{Type: ontology.EdgeAffects, From: "web", To: "cve", ExploitProbability: 0.2},
			{Type: ontology.EdgeExploits, From: "cve", To: "orders", ExploitProbability: 0.6},
		},
	}
	waf := ontology.Node{ID: "waf", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}}
	guarded := graph.Snapshot{
		Nodes: append(slices.Clone(bare.Nodes), waf, ontology.Node{ID: "agent", Label: ontology.LabelContainer}),
		Edges: append(slices.Clone(bare.Edges),
			ontology.Edge{Type: ontology.EdgeMitigates, From: "waf", To: "cve", ExploitProbability: 0.9},
			ontology.Edge{Type: ontology.EdgeRoutesTo, From: "web", To: "agent", ExploitProbability: 0.9}, // beside the workload
			ontology.Edge{Type: ontology.EdgeMitigates, From: "agent", To: "cve", ExploitProbability: 0.9}),
	}
	want := jsonOf(t, FindCriticalPaths(bare))
	if got := jsonOf(t, FindCriticalPaths(guarded)); got != want {
		t.Errorf("with the controls the search lists\n%s\nwant what there is without them\n%s", got, want)
	}
	if got := jsonOf(t, rankRawPaths(everyRoute(guarded), nil)); got != want {
		t.Errorf("of what the database's path finder lists\n%s\nwant\n%s", got, want)
	}
	if ways, err := KShortestToTarget(ctx, guarded, "", "orders", 10); err != nil || len(ways) != 1 {
		t.Errorf("%d ways to the asset (%v), want one", len(ways), err)
	}
	risk := func(snap graph.Snapshot) float64 {
		sim, err := SimulateRisk(ctx, snap, 2000, 1)
		if err != nil {
			t.Fatal(err)
		}
		return sim.AnyCompromiseProbability
	}
	if before, after := risk(bare), risk(guarded); after != before {
		t.Errorf("the controls move the risk from %v to %v", before, after)
	}
	// A route an earlier release listed over a control is closed, not hidden behind another.
	old := legsOf(AttackPath{Nodes: []ontology.Node{waf, bare.Nodes[2], bare.Nodes[3]}})
	if openIn(guarded, map[string]string{"old": old})["old"] {
		t.Error("a route over a control counts as open")
	}
}

// halfOf is a decision on about half of the routes there are, whether a pass lists them or not.
func halfOf(routes []graph.RawPath) map[string]bool {
	decided := map[string]bool{}
	for _, r := range routes {
		if id := pathID(r.Nodes); fnv64(id)%2 == 0 {
			decided[id] = true
		}
	}
	return decided
}

// replicated is snap with some of its assets run as replicas of a workload: each asset of
// replicas becomes that many, equal in all but the id, which is drawn anew. That is what a
// roll-out, a restart and a change of scale do to a graph.
func replicated(snap graph.Snapshot, replicas map[string]int, rng *rand.Rand) graph.Snapshot {
	var out graph.Snapshot
	ids := map[string][]string{}
	for _, n := range snap.Nodes {
		if replicas[n.ID] == 0 {
			ids[n.ID] = []string{n.ID}
			out.Nodes = append(out.Nodes, n)
			continue
		}
		props := maps.Clone(n.Properties)
		props[ontology.PropWorkload] = "prod/Deployment/" + n.ID
		for range replicas[n.ID] {
			id := fmt.Sprintf("Container:%016x", rng.Uint64())
			ids[n.ID] = append(ids[n.ID], id)
			out.Nodes = append(out.Nodes, ontology.Node{ID: id, Label: n.Label, Name: n.Name, Properties: props})
		}
	}
	for _, e := range snap.Edges {
		for _, e.From = range ids[e.From] {
			for _, to := range ids[e.To] {
				e := e
				e.To = to
				out.Edges = append(out.Edges, e)
			}
		}
	}
	return out
}

// A route is the same route while the workloads it goes through are the same: every pod
// replaced, one more or two fewer, and its id, its place in the list and the other routes
// beside it stay what they were. The id used to change with the pods, so a roll-out lost every
// suppression, ticket, verdict and age kept under it.
func TestARolloutChangesNoRoute(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(5))
	ids := func(snap graph.Snapshot, decided map[string]bool) (out []string) {
		all := FindCriticalPaths(snap)
		for _, p := range oncePerID(slices.Clone(all)) {
			out = append(out, "found "+p.ID)
		}
		Prioritize(all)
		for _, p := range withBeside(oncePerID(slices.Clone(all)), besideDecided(ctx, snap, all, decided)) {
			out = append(out, p.ID+" beside "+p.Beside)
		}
		for _, jewel := range []string{"n10", "n11"} {
			other, err := KShortestToTarget(ctx, snap, "", jewel, 6)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range other {
				out = append(out, "other "+p.ID)
			}
		}
		return out
	}
	through := 0
	for g := range 30 {
		snap := tiedGraph(rng)
		// The assets between the entries and the sensitive ones, and one of the entries or both.
		scale := func(n int) map[string]int {
			return map[string]int{"n00": n, "n01": n * (g % 2), "n03": n, "n04": n, "n05": 1 + rng.Intn(3), "n06": n}
		}
		decided := halfOf(everyRoute(replicated(snap, scale(1), rng)))
		before := replicated(snap, scale(2), rng)
		want := ids(before, decided)
		for _, p := range FindCriticalPaths(before) {
			if slices.ContainsFunc(p.Nodes[1:], func(n ontology.Node) bool { return ontology.RouteKey(n) != n.ID }) {
				through++
			}
		}
		for _, n := range []int{2, 1, 3} {
			if got := ids(replicated(snap, scale(n), rng), decided); !slices.Equal(got, want) {
				t.Fatalf("graph %d, every replica replaced and %d of each: the routes changed\n got %v\nwant %v", g, n, got, want)
			}
		}
	}
	if through < 25 {
		t.Fatalf("only %d routes go through a replica: the graphs do not test what they should", through)
	}
}

// A route that is not listed is told to be open or closed by its legs: the entry, each hop and
// the asset, by the names a roll-out does not change. It is open while all of them are in the
// graph, and closed as soon as one is not.
func TestARouteIsOpenWhileItsLegsAreInTheGraph(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	base := ways(map[string]float64{"web": 0.9})
	run := func(replicas int, change func(*graph.Snapshot)) graph.Snapshot {
		snap := replicated(base, map[string]int{"web": replicas}, rng)
		snap.Nodes = slices.Clone(snap.Nodes)
		for i := range snap.Nodes {
			snap.Nodes[i].Properties = maps.Clone(snap.Nodes[i].Properties)
		}
		if change != nil {
			change(&snap)
		}
		return snap
	}
	set := func(id, prop string, v any) func(*graph.Snapshot) {
		return func(snap *graph.Snapshot) {
			for _, n := range snap.Nodes {
				if n.ID == id {
					n.Properties[prop] = v
				}
			}
		}
	}
	route := onlyPath(t, run(1, nil))
	bucket := graph.Snapshot{Nodes: []ontology.Node{{ID: "bucket", Label: ontology.LabelBucket, Properties: map[string]any{
		ontology.PropCrownJewel: true, ontology.PropPublicAccess: true}}}}
	exposed := graph.Snapshot{Nodes: []ontology.Node{{ID: "bucket", Label: ontology.LabelBucket, Properties: map[string]any{
		ontology.PropCrownJewel: true, ontology.PropInternetExposed: true}}}}

	for _, c := range []struct {
		what string
		legs string
		snap graph.Snapshot
		open bool
	}{
		{"every replica replaced, and two more", legsOf(route), run(3, nil), true},
		{"one replica of two loses its way in", legsOf(route), run(2, func(s *graph.Snapshot) { s.Edges = s.Edges[1:] }), true},
		{"one replica has the way in and the other the way on", legsOf(route), run(2, func(s *graph.Snapshot) {
			in, on := "", ""
			s.Edges = slices.DeleteFunc(s.Edges, func(e ontology.Edge) bool {
				if e.From == "lb" {
					in = cmp.Or(in, e.To)
					return e.To != in
				}
				if e.From != in {
					on = cmp.Or(on, e.From)
				}
				return e.From == in
			})
			if in == "" || on == "" || in == on || len(s.Edges) != 2 {
				t.Fatalf("the graph is not the one this is about: %+v", s.Edges)
			}
		}), false},
		{"no replica has a way in", legsOf(route), run(2, func(s *graph.Snapshot) {
			s.Edges = slices.DeleteFunc(s.Edges, func(e ontology.Edge) bool { return e.From == "lb" })
		}), false},
		{"another relationship joins the same two", legsOf(route), run(1, func(s *graph.Snapshot) { s.Edges[0].Type = ontology.EdgeConnectsTo }), true},
		{"the hop runs the other way", legsOf(route), run(1, func(s *graph.Snapshot) {
			s.Edges[0].From, s.Edges[0].To = s.Edges[0].To, s.Edges[0].From
		}), false},
		{"the entry is no entry any more", legsOf(route), run(1, set("lb", ontology.PropInternetExposed, false)), false},
		{"the asset is not sensitive any more", legsOf(route), run(1, set("role", ontology.PropCrownJewel, false)), false},
		{"another workload took its place", legsOf(route), replicated(ways(map[string]float64{"api": 0.9}), map[string]int{"api": 1}, rng), false},
		{"legs nobody recorded", "", run(1, nil), false},
		{"legs in a form not known here", legsOf(route) + " x", run(1, nil), false},
		{"an asset open to anyone", legsOf(onlyPath(t, bucket)), bucket, true},
		{"it is only exposed now: not open to anyone", legsOf(onlyPath(t, bucket)), exposed, false},
	} {
		if got := openIn(c.snap, map[string]string{"r": c.legs})["r"]; got != c.open {
			t.Errorf("%s: the route is open %v, want %v", c.what, got, c.open)
		}
	}
}

// likeliest is the probability of the likeliest route between two assets and the fewest hops
// it takes, found without the code under test: every route, one hop longer at a time.
func likeliest(snap graph.Snapshot, from, to string) (score float64, hops int) {
	at := map[string]float64{from: 1}
	for h := 1; h < len(snap.Nodes); h++ {
		next := map[string]float64{}
		for _, e := range snap.Edges {
			if p, ok := at[e.From]; ok {
				next[e.To] = max(next[e.To], p*e.ExploitProbability)
			}
		}
		if at = next; at[to] > score {
			score, hops = at[to], h
		}
	}
	return score, hops
}
