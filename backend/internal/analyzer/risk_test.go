package analyzer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Two routes from the internet seed to the crown jewel that share the lb→c1 edge:
//
//	lb --0.9--> c1 --0.5--> cve --0.8--> role   (S = 0.36)
//	lb --0.9--> c1 --0.2-------------->  role   (S = 0.18)
//
// P(role compromised) = P(lb→c1) * [1 - (1-0.2)(1-0.5*0.8)] = 0.9 * 0.52 = 0.468,
// which is strictly greater than the best single path (0.36): the whole point of
// the Monte Carlo union.
func twoRouteSnap() graph.Snapshot {
	return graph.Snapshot{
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
}

// sharedCauseSnap: two internet routes reach the jewel, both gated by the same
// weakness. With cause set, the two final hops are one shared draw (comonotonic), so
// they fail together; with cause empty they are independent.
func sharedCauseSnap(cause string) graph.Snapshot {
	return graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-lb", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "a", Label: ontology.LabelContainer, Name: "a"},
			{ID: "b", Label: ontology.LabelContainer, Name: "b"},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeExposes, From: "lb", To: "a", ExploitProbability: 1.0},
			{Type: ontology.EdgeExposes, From: "lb", To: "b", ExploitProbability: 1.0},
			{Type: ontology.EdgeExploits, From: "a", To: "role", ExploitProbability: 0.5, Properties: map[string]any{ontology.PropWeightCause: cause}},
			{Type: ontology.EdgeExploits, From: "b", To: "role", ExploitProbability: 0.5, Properties: map[string]any{ontology.PropWeightCause: cause}},
		},
	}
}

// P3: two routes that rest on the SAME weakness are not real redundancy. Independent
// sampling reports P(jewel) = 1-(1-0.5)² = 0.75; the common-cause coupling reports the
// honest 0.5 (one weakness: it holds or it doesn't, and both routes go with it).
func TestSharedCauseCouplesReachability(t *testing.T) {
	indep := mustSimulate(t, sharedCauseSnap(""), 20000, 1).AnyCompromiseProbability
	if math.Abs(indep-0.75) > 0.02 {
		t.Errorf("independent routes: P(jewel) = %.4f, want ≈ 0.75", indep)
	}
	coupled := mustSimulate(t, sharedCauseSnap("CVE-X"), 20000, 1).AnyCompromiseProbability
	if math.Abs(coupled-0.5) > 0.02 {
		t.Errorf("common-cause routes: P(jewel) = %.4f, want ≈ 0.50 (they fail together)", coupled)
	}
	if coupled >= indep {
		t.Errorf("common-cause coupling (%.4f) should reduce compromise vs independent (%.4f)", coupled, indep)
	}
}

func TestSimulateRiskUnionExceedsBestPath(t *testing.T) {
	sim := mustSimulate(t, twoRouteSnap(), 20000, 1)
	if len(sim.CrownJewels) != 1 {
		t.Fatalf("expected 1 crown jewel, got %d", len(sim.CrownJewels))
	}
	got := sim.CrownJewels[0].CompromiseProbability
	if math.Abs(got-0.468) > 0.02 {
		t.Errorf("P(role) = %.4f, want ≈ 0.468", got)
	}
	// The union must exceed the single best path's score (0.36).
	if got <= 0.36 {
		t.Errorf("union probability %.4f should exceed best single path 0.36", got)
	}
	// The estimate must sit within its own reported CI.
	cj := sim.CrownJewels[0]
	if got < cj.CILow || got > cj.CIHigh {
		t.Errorf("point estimate %.4f outside CI [%.4f, %.4f]", got, cj.CILow, cj.CIHigh)
	}
	if math.Abs(sim.AnyCompromiseProbability-got) > 1e-9 {
		t.Errorf("with one jewel, any-compromise (%.4f) should equal its probability (%.4f)", sim.AnyCompromiseProbability, got)
	}
}

func TestSimulateRiskSensitivityBand(t *testing.T) {
	sim := mustSimulate(t, twoRouteSnap(), 20000, 1)
	// The credible band (per-edge Beta resampling) must bracket the nominal estimate
	// and be visibly wide, since these inputs are heuristic/severity-derived (low
	// basis confidence ⇒ loose posteriors ⇒ a wide band).
	if !(sim.SensitivityLow < sim.AnyCompromiseProbability && sim.AnyCompromiseProbability < sim.SensitivityHigh) {
		t.Errorf("nominal %.3f not bracketed by band [%.3f, %.3f]",
			sim.AnyCompromiseProbability, sim.SensitivityLow, sim.SensitivityHigh)
	}
	if sim.SensitivityHigh-sim.SensitivityLow < 0.2 {
		t.Errorf("expected a wide sensitivity band for heuristic inputs, got [%.3f, %.3f]",
			sim.SensitivityLow, sim.SensitivityHigh)
	}
}

// The band measures the inputs, not the sampler. An edge backed by a million
// observations is known to within a twentieth of a point, and its band must say so; it
// used to be about ±4 points wide, the binomial noise of the 400 trials behind each
// posterior sample, and the dashboard read that as "soft inputs".
func TestTheBandOfAnInputKnownForSureIsNarrow(t *testing.T) {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "db", Label: ontology.LabelDatabase, Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{{Type: ontology.EdgeConnectsTo, From: "lb", To: "db", ExploitProbability: 0.5,
			Properties: map[string]any{ontology.PropWeightBasis: "kev", ontology.PropEvidenceCount: 1000000}}},
	}
	for seed := uint64(1); seed <= 20; seed++ {
		sim := mustSimulate(t, snap, 2000, seed)
		if w := sim.SensitivityHigh - sim.SensitivityLow; w > 0.012 {
			t.Fatalf("seed %d: band [%.3f, %.3f] is %.1f points wide for an input known to ±0.05",
				seed, sim.SensitivityLow, sim.SensitivityHigh, w*100)
		}
		if sim.SensitivityLow > sim.AnyCompromiseProbability || sim.AnyCompromiseProbability > sim.SensitivityHigh {
			t.Fatalf("seed %d: band [%.3f, %.3f] does not bracket %.3f", seed, sim.SensitivityLow, sim.SensitivityHigh, sim.AnyCompromiseProbability)
		}
	}
}

func TestMixtureCompromiseByProfile(t *testing.T) {
	SetAttackerProfilePriors("") // built-in defaults (commodity/criminal/apt)
	sim := mustSimulate(t, twoRouteSnap(), 20000, 1)
	if len(sim.ProfileCompromise) != 3 {
		t.Fatalf("expected 3 profiles, got %d", len(sim.ProfileCompromise))
	}
	by := map[string]float64{}
	for _, pc := range sim.ProfileCompromise {
		by[pc.Profile] = pc.Probability
	}
	apt, crim, comm := by["apt"], by["criminal"], by["commodity"]
	if !(apt > crim && crim > comm) {
		t.Errorf("capability ordering broken: apt=%.3f criminal=%.3f commodity=%.3f", apt, crim, comm)
	}
	// The profiles are anchored on each edge's own probability, not on one of them: over
	// a single edge they average back to the independent headline exactly, so the mixture
	// changes the correlation and nothing else. (It used to anchor on the "criminal", and
	// the weak-attacker-heavy priors pulled every figure below the inputs.)
	one := graph.Snapshot{Nodes: twoRouteSnap().Nodes[:2], Edges: twoRouteSnap().Edges[:1]}
	one.Nodes[1].Properties = map[string]any{ontology.PropCrownJewel: true}
	single := mustSimulate(t, one, 20000, 1)
	if math.Abs(single.MixtureCompromiseProbability-single.AnyCompromiseProbability) > 0.01 {
		t.Errorf("one edge: mixture %.3f, independent %.3f - the profiles must average back to the edge's probability",
			single.MixtureCompromiseProbability, single.AnyCompromiseProbability)
	}
	want := 0.0
	for _, pc := range sim.ProfileCompromise {
		want += pc.Prior * pc.Probability
	}
	if math.Abs(sim.MixtureCompromiseProbability-want) > 1e-9 {
		t.Errorf("mixture %.6f != Σ prior·R %.6f", sim.MixtureCompromiseProbability, want)
	}
}

func TestSimulateRiskReproducible(t *testing.T) {
	a := mustSimulate(t, twoRouteSnap(), 5000, 42)
	b := mustSimulate(t, twoRouteSnap(), 5000, 42)
	if a.AnyCompromiseProbability != b.AnyCompromiseProbability {
		t.Errorf("same seed must be reproducible: %v vs %v", a.AnyCompromiseProbability, b.AnyCompromiseProbability)
	}
}

func TestKShortestPathsEnumeratesBothRoutes(t *testing.T) {
	paths := mustKShortest(t, twoRouteSnap(), "lb", "role", 5)
	if len(paths) != 2 {
		t.Fatalf("expected 2 loopless paths, got %d", len(paths))
	}
	if math.Abs(paths[0].Score-0.36) > 1e-9 {
		t.Errorf("best path score = %.4f, want 0.36", paths[0].Score)
	}
	if math.Abs(paths[1].Score-0.18) > 1e-9 {
		t.Errorf("second path score = %.4f, want 0.18", paths[1].Score)
	}
	if paths[0].ID == paths[1].ID {
		t.Error("the two paths must have distinct IDs")
	}
}

// aDeployment is an entry in front of a workload of n replicas. Each can escape to the machine
// it runs on - one of an autoscaling group, a machine each - and from any of these an attacker
// reaches the sensitive role. The replicas also hold a service account that reaches it.
//
//	lb --0.9--> pod-i --0.9--> vm-i --0.8--> role
//	            pod-i --0.5--> sa --0.8--> role
func aDeployment(n int) graph.Snapshot {
	snap := graph.Snapshot{
		Nodes: []ontology.Node{
			{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "sa", Label: ontology.LabelServiceAccount, Name: "prod/api"},
			{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}},
		},
		Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: "sa", To: "role", ExploitProbability: 0.8}},
	}
	for i := range n {
		// The machine of the first pod by name is the last by name: a pair is not kept by keeping
		// the first of each.
		pod, vm := fmt.Sprintf("pod-%d", i), fmt.Sprintf("vm-%d", n-i)
		snap.Nodes = append(snap.Nodes,
			ontology.Node{ID: pod, Label: ontology.LabelContainer, Name: pod, Properties: map[string]any{ontology.PropWorkload: "prod/Deployment/api"}},
			ontology.Node{ID: vm, Label: ontology.LabelVirtualMachine, Name: vm, Properties: map[string]any{ontology.PropWorkload: "vpc-1/AutoScalingGroup/nodes"}})
		snap.Edges = append(snap.Edges,
			ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: pod, ExploitProbability: 0.9},
			ontology.Edge{Type: ontology.EdgeEscapesTo, From: pod, To: vm, ExploitProbability: 0.9},
			ontology.Edge{Type: ontology.EdgeAssumes, From: vm, To: "role", ExploitProbability: 0.8},
			ontology.Edge{Type: ontology.EdgeAssumes, From: pod, To: "sa", ExploitProbability: 0.5})
	}
	return snap
}

func routesOf(paths []AttackPath) (out []string) {
	for _, p := range paths {
		keys := make([]string, len(p.Nodes))
		for i, n := range p.Nodes {
			keys[i] = ontology.RouteKey(n)
		}
		out = append(out, strings.Join(keys, " > "))
	}
	return out
}

// The other routes to an asset are other routes. A workload of forty replicas is one step of a
// route, not forty: its replicas used to fill the list with the same route through one pod
// after the next, and the way round it was never shown.
func TestOtherRoutesAreNotTheSameRouteThroughTheNextReplica(t *testing.T) {
	const pod, vm = "Container:prod/Deployment/api", "VirtualMachine:vpc-1/AutoScalingGroup/nodes"
	escape, account := "lb > "+pod+" > "+vm+" > role", "lb > "+pod+" > sa > role"
	for _, n := range []int{1, 2, 40} {
		if got := routesOf(mustKShortest(t, aDeployment(n), "lb", "role", 5)); !slices.Equal(got, []string{escape, account}) {
			t.Errorf("%d replicas: the routes are %q, want the escape to the node and the service account", n, got)
		}
	}

	// A replica that differs is no repetition: the one that reaches a database of its own is
	// gone through too, and the routes they share are listed once.
	snap := aDeployment(3)
	snap.Nodes = append(snap.Nodes, ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders"})
	snap.Edges = append(snap.Edges, ontology.Edge{Type: ontology.EdgeConnectsTo, From: "pod-2", To: "db", ExploitProbability: 0.3},
		ontology.Edge{Type: ontology.EdgeAssumes, From: "db", To: "role", ExploitProbability: 0.8})
	want := []string{escape, account, "lb > " + pod + " > db > role"}
	if got := routesOf(mustKShortest(t, snap, "lb", "role", 5)); !slices.Equal(got, want) {
		t.Errorf("a replica that differs: the routes are %q, want %q", got, want)
	}

	// The asset asked about can be a replica itself, and the way to it lead through the next one:
	// that one is a step, and not the end.
	snap = graph.Snapshot{Nodes: []ontology.Node{{ID: "lb", Label: ontology.LabelLoadBalancer}, {ID: "a", Label: ontology.LabelUser}, {ID: "b", Label: ontology.LabelUser}},
		Edges: []ontology.Edge{{Type: ontology.EdgeExposes, From: "lb", To: "db-1", ExploitProbability: 0.9}}}
	for _, db := range []string{"db-0", "db-1"} {
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: db, Label: ontology.LabelContainer, Properties: map[string]any{ontology.PropWorkload: "prod/StatefulSet/db"}})
		for user, p := range map[string]float64{"a": 0.8, "b": 0.7} {
			snap.Edges = append(snap.Edges, ontology.Edge{Type: ontology.EdgeAssumes, From: db, To: user, ExploitProbability: p},
				ontology.Edge{Type: ontology.EdgeHasPermission, From: user, To: db, ExploitProbability: p})
		}
	}
	const db = "Container:prod/StatefulSet/db"
	want = []string{"lb > " + db + " > a > " + db, "lb > " + db + " > b > " + db}
	if got := routesOf(mustKShortest(t, snap, "lb", "db-0", 5)); !slices.Equal(got, want) {
		t.Errorf("to one replica through the next: the routes are %q, want %q", got, want)
	}
}

// Once a route is suppressed or refuted, what is open between its two ends is the next one, and
// the one after that when that is decided on too: the routes there are, taken in order, up to
// the first that nobody has decided on. The order is told here from every route there is.
func TestADecisionListsTheNextRoute(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(11))
	none, some, chains := 0, 0, 0
	for g := range 60 {
		snap := tiedGraph(rng)
		every := everyRoute(snap)
		decided := halfOf(every)
		between := map[[2]string][]AttackPath{}
		for _, r := range every {
			p := AttackPath{ID: pathID(r.Nodes), Nodes: r.Nodes, Score: 1}
			for _, e := range r.Edges {
				p.Score *= e.ExploitProbability
				p.Steps = append(p.Steps, Step{EdgeType: e.Type})
			}
			ends := [2]string{p.Source().ID, p.Target().ID}
			between[ends] = append(between[ends], p)
		}
		found := FindCriticalPaths(snap)
		var want []string
		for _, p := range found {
			all := between[[2]string{p.Source().ID, p.Target().ID}]
			slices.SortFunc(all, func(a, b AttackPath) int {
				if goesFirst(a, b) {
					return -1
				}
				return 1
			})
			all = oncePerID(all) // two relationships between two assets are one route
			for i := 0; decided[all[i].ID] && i+1 < len(all) && i+1 < maxBeside; i++ {
				want = append(want, all[i+1].ID+" beside "+all[i].ID)
			}
			switch {
			case !decided[p.ID]:
				none++
			case len(all) > 2 && decided[all[1].ID]:
				chains++
			default:
				some++
			}
		}
		var got []string
		for _, p := range besideDecided(ctx, snap, found, decided) {
			got = append(got, p.ID+" beside "+p.Beside)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("graph %d: the routes listed are\n%s\nwant\n%s", g, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	if none < 30 || some < 20 || chains < 20 {
		t.Fatalf("%d routes with no decision, %d with one and %d with more behind them: the graphs do not test what they should", none, some, chains)
	}
}

// A decision on a route is one for every replica of the workloads on it, and what it would hide
// is another route: not the same one through the next pod.
func TestADecisionHoldsForEveryReplica(t *testing.T) {
	ctx := context.Background()
	const pod, vm = "Container:prod/Deployment/api", "VirtualMachine:vpc-1/AutoScalingGroup/nodes"
	escape, account, own := pod+" > "+vm+" > role", pod+" > sa > role", pod+" > db > role"
	listed := func(snap graph.Snapshot, decided ...string) (found, beside []string) {
		t.Helper()
		all := FindCriticalPaths(snap)
		ids := map[string]bool{}
		for _, r := range everyRoute(snap) {
			if slices.Contains(decided, routesOf([]AttackPath{{Nodes: r.Nodes}})[0]) {
				ids[pathID(r.Nodes)] = true
			}
		}
		if len(ids) != len(decided) {
			t.Fatalf("%d of the routes %q are in the graph", len(ids), decided)
		}
		return routesOf(oncePerID(slices.Clone(all))), routesOf(withBeside(nil, besideDecided(ctx, snap, all, ids)))
	}
	want := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	for _, n := range []int{1, 2, 12} {
		found, beside := listed(aDeployment(n), "lb > "+escape)
		want(fmt.Sprintf("%d replicas, found", n), found, "lb > "+escape)
		want(fmt.Sprintf("%d replicas, beside", n), beside, "lb > "+account)
	}

	// The replicas are the entry, and one of them has a way of its own: each kind of replica is
	// gone through, not only the one the list shows.
	snap := aDeployment(3)
	for i, n := range snap.Nodes {
		if ontology.RouteKey(n) == pod {
			snap.Nodes[i].Properties = map[string]any{ontology.PropWorkload: "prod/Deployment/api", ontology.PropInternetExposed: true}
		}
	}
	_, beside := listed(snap, escape)
	want("replicas as the entry", beside, account)
	snap.Nodes = append(snap.Nodes, ontology.Node{ID: "db", Label: ontology.LabelDatabase, Name: "orders"})
	snap.Edges = append(snap.Edges, ontology.Edge{Type: ontology.EdgeConnectsTo, From: "pod-2", To: "db", ExploitProbability: 0.6},
		ontology.Edge{Type: ontology.EdgeAssumes, From: "db", To: "role", ExploitProbability: 0.8})
	_, beside = listed(snap, escape)
	want("a replica that differs as an entry", beside, own, account)

	// An asset open to anyone has no route behind its own.
	open := graph.Snapshot{Nodes: []ontology.Node{{ID: "bucket", Label: ontology.LabelBucket, Name: "exports",
		Properties: map[string]any{ontology.PropCrownJewel: true, ontology.PropPublicAccess: true}}}}
	if all := FindCriticalPaths(open); len(all) != 1 || besideDecided(ctx, open, all, map[string]bool{all[0].ID: true}) != nil {
		t.Errorf("an asset open to anyone: %d routes, and some beside a decision on it", len(all))
	}
}

// The walk past the decided routes ends somewhere. Where it does, the log says that a route
// nobody decided on may be left out.
func TestTheWalkPastDecidedRoutesIsBounded(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, n := range []int{maxBeside - 1, maxBeside, maxBeside + 4} {
		logged.Reset()
		likely := map[string]float64{"last": 0.1}
		decided := map[string]bool{}
		for i := range n {
			way := fmt.Sprintf("w%02d", i)
			likely[way], decided[wayID(way)] = 0.9-float64(i)/100, true
		}
		snap := ways(likely)
		beside := besideDecided(context.Background(), snap, FindCriticalPaths(snap), decided)
		last := beside[len(beside)-1].ID == wayID("last")
		if whole := n < maxBeside; last != whole || strings.Contains(logged.String(), "may be missing from the list") == whole || len(beside) != min(n, maxBeside-1) {
			t.Errorf("%d routes decided on: %d listed beside the first, the one nobody decided on %v, and the log says %q",
				n, len(beside), last, logged.String())
		}
	}
}

// The replicas of a big workload are one route however much they differ, so they do not use up
// the searches that go past it.
func TestManyDifferentReplicasAreOneRoute(t *testing.T) {
	const replicas = 3 * maxBeside
	snap := graph.Snapshot{Nodes: []ontology.Node{
		{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true}},
		{ID: "vm", Label: ontology.LabelVirtualMachine, Name: "bastion"},
		{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}},
	}, Edges: []ontology.Edge{
		{Type: ontology.EdgeRoutesTo, From: "lb", To: "vm", ExploitProbability: 0.1},
		{Type: ontology.EdgeConnectsTo, From: "vm", To: "db", ExploitProbability: 0.5},
	}}
	for i := range replicas {
		pod := fmt.Sprintf("pod-%03d", i)
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: pod, Label: ontology.LabelContainer, Name: pod,
			Properties: map[string]any{ontology.PropWorkload: "prod/StatefulSet/api"}})
		snap.Edges = append(snap.Edges,
			ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: pod, ExploitProbability: 0.9 - float64(i)/1000},
			ontology.Edge{Type: ontology.EdgeConnectsTo, From: pod, To: "db", ExploitProbability: 0.9})
	}
	want := []string{"lb > Container:prod/StatefulSet/api > db", "lb > vm > db"}

	all, err := KShortestPaths(context.Background(), snap, "lb", "db", 5)
	if err != nil {
		t.Fatal(err)
	}
	if got := routesOf(all); !slices.Equal(got, want) {
		t.Errorf("the routes are %q, want %q", got, want)
	}
	found := FindCriticalPaths(snap)
	if got := routesOf(besideDecided(context.Background(), snap, found, map[string]bool{found[0].ID: true})); !slices.Equal(got, want[1:]) {
		t.Errorf("behind the route somebody suppressed: %q, want %q", got, want[1:])
	}
}

// A cut between two assets holds for every replica of theirs. A fix acts on the workload, the
// security group or the role: proving it on one pod's edge left the route open through the
// next pod, and the fix read as one that removes nothing.
func TestACutHoldsForEveryReplica(t *testing.T) {
	r := mustWhatIf(t, aDeployment(3), []EdgeCut{{From: "pod-1", To: "vm-2", Type: ontology.EdgeEscapesTo}}, 2000, 7)
	if r.RemovedEdges != 3 {
		t.Errorf("%d hops removed, want the escape of each of the 3 replicas", r.RemovedEdges)
	}
	if got := routesOf(r.After); len(r.Before) != 1 || !slices.Equal(got, []string{"lb > Container:prod/Deployment/api > sa > role"}) {
		t.Errorf("the routes after the cut are %q, want the service account's alone", got)
	}
	if r.RiskReduction() <= 0 {
		t.Errorf("the cut reduced the risk by %v, want a reduction", r.RiskReduction())
	}
}

// Of two replicas that are equal but for a runtime alert, the route goes through the one it
// fired on, wherever it comes by id: behind its quiet sibling the alert would never be seen.
func TestTheRouteGoesThroughTheReplicaAnAlertFiredOn(t *testing.T) {
	for _, alerted := range []string{"pod-0", "pod-1", "pod-2"} {
		snap := aDeployment(3)
		for i, n := range snap.Nodes {
			if n.ID == alerted {
				snap.Nodes[i].Properties = map[string]any{ontology.PropWorkload: "prod/Deployment/api", ontology.PropRuntimeAlert: true}
			}
		}
		if p := onlyPath(t, snap); !p.RuntimeConfirmed || p.Nodes[1].ID != alerted {
			t.Errorf("an alert on %s: the route goes through %s, runtime-confirmed %v", alerted, p.Nodes[1].ID, p.RuntimeConfirmed)
		} else if quiet := onlyPath(t, aDeployment(3)); quiet.ID != p.ID {
			t.Errorf("an alert on %s changed the route's id from %s to %s", alerted, quiet.ID, p.ID)
		}
	}
}

func TestWhatIfCuttingExploitEdgeLowersRisk(t *testing.T) {
	snap := twoRouteSnap()
	cuts := []EdgeCut{{From: "cve", To: "role", Type: ontology.EdgeExploits}}
	r := mustWhatIf(t, snap, cuts, 20000, 7)

	if r.RemovedEdges != 1 {
		t.Fatalf("expected 1 edge removed, got %d", r.RemovedEdges)
	}
	if len(r.Before) != 1 || len(r.After) != 1 {
		t.Fatalf("expected one path before and after, got %d / %d", len(r.Before), len(r.After))
	}
	// After the cut only the weak direct route (0.18) survives.
	if math.Abs(r.After[0].Score-0.18) > 1e-9 {
		t.Errorf("surviving path score = %.4f, want 0.18", r.After[0].Score)
	}
	// Quantified risk must drop, toward 0.9*0.2 = 0.18.
	if r.RiskReduction() <= 0 {
		t.Errorf("expected positive risk reduction, got %.4f", r.RiskReduction())
	}
	if math.Abs(r.AfterRisk.AnyCompromiseProbability-0.18) > 0.02 {
		t.Errorf("post-cut risk = %.4f, want ≈ 0.18", r.AfterRisk.AnyCompromiseProbability)
	}
}

// The analyzer's expensive entry points take a context and return an error so an
// abandoned request stops the work (see SimulateRisk). These helpers keep the tests
// reading as before while still exercising the real signature.
func mustSimulate(t *testing.T, snap graph.Snapshot, iterations int, seed uint64) RiskSimulation {
	t.Helper()
	sim, err := SimulateRisk(context.Background(), snap, iterations, seed)
	if err != nil {
		t.Fatalf("SimulateRisk: %v", err)
	}
	return sim
}

func mustKShortest(t *testing.T, snap graph.Snapshot, src, dst string, k int) []AttackPath {
	t.Helper()
	paths, err := KShortestPaths(context.Background(), snap, src, dst, k)
	if err != nil {
		t.Fatalf("KShortestPaths: %v", err)
	}
	return paths
}

func mustWhatIf(t *testing.T, snap graph.Snapshot, cuts []EdgeCut, iterations int, seed uint64) WhatIfResult {
	t.Helper()
	res, err := WhatIf(context.Background(), snap, cuts, iterations, seed)
	if err != nil {
		t.Fatalf("WhatIf: %v", err)
	}
	return res
}

// A simulation must stop when its request is abandoned. Before this, the work was
// uninterruptible: a query that had already blown the server's write timeout, or whose
// client had hung up, kept a core busy until the last trial. That is what made aliasing
// the field an amplifier rather than merely a slow query.
func TestSimulateRiskStopsWhenTheRequestIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the client is already gone

	start := time.Now()
	_, err := SimulateRisk(ctx, twoRouteSnap(), 50_000_000, 1)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a cancelled simulation returned a result - a truncated Monte Carlo would be published as fact")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	// 50M trials would take minutes; cancellation must land in milliseconds.
	if elapsed > 2*time.Second {
		t.Fatalf("cancellation took %v - the work is not actually interruptible", elapsed)
	}
}

// The deadline case, which is what the HTTP write timeout produces.
func TestSimulateRiskHonoursADeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := SimulateRisk(ctx, twoRouteSnap(), 50_000_000, 1)
	if err == nil {
		t.Fatal("a simulation outran its deadline and returned a result anyway")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("overran the deadline by %v", d)
	}
}

// WhatIf runs two simulations; both must be interruptible, not just the first.
func TestWhatIfStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WhatIf(ctx, twoRouteSnap(), nil, 50_000_000, 1); err == nil {
		t.Fatal("a cancelled what-if returned a result")
	}
}
