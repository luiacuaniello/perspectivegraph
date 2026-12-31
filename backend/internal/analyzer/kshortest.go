package analyzer

// K-shortest paths (Yen's algorithm) and what-if simulation.
//
// FindCriticalPaths returns the single best route per (seed, jewel). But cutting
// that one edge rarely closes the exposure: there are usually *several* near-best
// routes, and an honest remediation conversation needs to see them. Yen's
// algorithm enumerates the top-K loopless paths in order of decreasing
// probability, built on the same Dijkstra/-ln(p) machinery.
//
// What-if then asks the inverse: given a set of edges we intend to cut (fix),
// what do the surviving paths and the quantified risk look like? It re-runs the
// analyzer and the Monte Carlo simulation on the pruned graph, using common
// random numbers so the before/after risk delta reflects the cut, not noise (see
// montecarlo.go).

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// wgraph is a simple-graph view for path enumeration: parallel edges between the
// same ordered pair collapse to the highest-probability one, so a node sequence
// names exactly one path (the strongest route through those nodes).
type wgraph struct {
	adj      map[string]map[string]outEdge
	nodes    map[string]ontology.Node
	keys     routeKeys
	reported reported
}

func newWGraph(snap graph.Snapshot) *wgraph {
	s := searched(snap)
	g := &wgraph{adj: make(map[string]map[string]outEdge, len(s.adj)), nodes: s.nodes, keys: s.keys, reported: s.reported}
	for from, edges := range s.adj {
		m := make(map[string]outEdge, len(edges))
		for _, e := range edges {
			if cur, ok := m[e.to]; !ok || e.weight < cur.weight || e.weight == cur.weight && e.typ < cur.typ {
				m[e.to] = e
			}
		}
		g.adj[from] = m
	}
	return g
}

// shortest returns the route from src to dst that dijkstra finds, over the graph without
// the assets named in closed and without the first hops into those named in taken: of
// several as likely it takes the same one, so the first route enumerated is the one listed.
func (g *wgraph) shortest(src, dst string, closed, taken map[string]bool, names routeKeys) ([]string, bool) {
	dist := map[string]reach{src: {}}
	prev := map[string]string{}
	pq := &minHeap{{node: src}}

	for pq.Len() > 0 {
		cur := pq.pop()
		if cur.node == dst {
			break // every way there that is as good has been seen
		}
		if cur.at != dist[cur.node] {
			continue // stale entry
		}
		for to, e := range g.adj[cur.node] {
			if name := names.of(to); closed[name] || cur.node == src && taken[name] {
				continue
			}
			next := cur.at.over(e)
			old, seen := dist[to]
			better := !seen || next.before(old)
			if !better && (next != old || g.keys.compare(cur.node, prev[to]) >= 0) {
				continue
			}
			prev[to] = cur.node
			if better {
				dist[to] = next
				pq.push(heapItem{node: to, at: next})
			}
		}
	}

	if _, ok := dist[dst]; !ok {
		return nil, false
	}
	seq := []string{dst}
	for at := dst; at != src; {
		at = prev[at]
		seq = append(seq, at)
	}
	slices.Reverse(seq)
	return seq, true
}

// twins names the replicas a route may go through one for the other: those of one workload
// whose hops lead to the same assets, or to replicas that are twins in their turn, as likely
// and over the same types of relationship. Every route through one of them is there through
// each. dst is a twin of none: a route has to end at it, not at its sibling.
func (g *wgraph) twins(dst string) routeKeys {
	names := maps.Clone(g.keys)
	delete(names, dst)
	for groups := 0; ; {
		next, seen := make(routeKeys, len(names)), map[string]bool{}
		for id := range names {
			hops := make([]string, 0, len(g.adj[id])+1)
			for to, e := range g.adj[id] {
				hops = append(hops, fmt.Sprintf("%s %v %s", e.typ, e.prob, names.of(to)))
			}
			slices.Sort(hops)
			name := fmt.Sprintf("%s %016x", g.keys[id], fnv64(hops...))
			next[id], seen[name] = name, true
		}
		if len(seen) == groups {
			return names // telling them apart by where their hops lead told no more apart
		}
		names, groups = next, len(seen)
	}
}

// candPath is a route found on the way to the next one.
type candPath struct {
	nodes []string
	cost  reach
}

// routes gives the loopless routes from src to dst, the likeliest first, until there are no
// more, the caller stops or ctx ends (Yen's algorithm). The order is one for a given graph,
// and begins with the route the critical-path search lists. Of replicas that are twins it
// goes through one, so that the next route is another route and not the same one through the
// next pod. Replicas that differ are all gone through, so two routes can have one id. names are
// the twins there are for dst.
func (g *wgraph) routes(ctx context.Context, src, dst string, names routeKeys) iter.Seq[[]string] {
	return func(yield func([]string) bool) {
		var given [][]string
		var cands []candPath
		known := map[string]bool{}

		next, ok := g.shortest(src, dst, nil, nil, names)
		for ok && yield(next) {
			given = append(given, next)
			for i := range len(next) - 1 {
				if ctx.Err() != nil {
					return
				}
				root := next[:i+1]
				closed, taken := map[string]bool{}, map[string]bool{}
				for _, id := range root {
					closed[names.of(id)] = true
				}
				for _, p := range given {
					if equalPrefix(p, root) {
						taken[names.of(p[i+1])] = true
					}
				}
				rest, found := g.shortest(next[i], dst, closed, taken, names)
				if !found {
					continue
				}
				route := slices.Concat(root[:i], rest)
				if key := pathKey(route); !known[key] {
					known[key] = true
					cands = append(cands, candPath{route, g.cost(route)})
				}
			}
			if ok = len(cands) > 0; ok {
				best := 0
				for i := range cands {
					if g.goesFirst(cands[i], cands[best]) {
						best = i
					}
				}
				next = cands[best].nodes
				cands = slices.Delete(cands, best, best+1)
			}
		}
	}
}

func (g *wgraph) cost(seq []string) (r reach) {
	for i := range len(seq) - 1 {
		r = r.over(g.adj[seq[i]][seq[i+1]])
	}
	return r
}

// goesFirst is dijkstra's choice between two routes that join the same two assets.
func (g *wgraph) goesFirst(a, b candPath) bool {
	if a.cost != b.cost {
		return a.cost.before(b.cost)
	}
	for i := len(a.nodes) - 1; i >= 0; i-- { // the same rank, so the same number of hops
		if c := g.keys.compare(a.nodes[i], b.nodes[i]); c != 0 {
			return c < 0
		}
	}
	return false
}

// toAttackPath materializes a node sequence into a scored AttackPath - through
// assembleAttackPath, like every other path. It used to score the route itself, and an
// alternative route came back without its interval, its mixture, its upper bound or the
// provenance of its joins: the same route read differently depending on which list
// showed it.
func (g *wgraph) toAttackPath(seq []string) AttackPath {
	var steps []Step
	for i, id := range seq {
		if i+1 < len(seq) {
			e := g.adj[id][seq[i+1]]
			steps = append(steps, Step{EdgeType: e.typ, From: id, To: seq[i+1], Probability: e.prob,
				ResolutionMethod: e.resMethod, ResolutionConfidence: e.resConf, WeightBasis: e.basis,
				WeightConfidence: e.basisConf, EvidenceCount: e.evid, WeightCause: e.cause, Via: e.via})
		}
	}
	return assembleAttackPath(g.nodesOf(seq), steps)
}

func (g *wgraph) nodesOf(seq []string) []ontology.Node { return g.reported.along(seq, g.nodes) }

// KShortestPaths returns up to k highest-probability loopless paths from src to
// dst (node IDs), best first.
//
// Yen's algorithm is O(k · n · (m + n log n)): k is a multiplier on real work, and it
// comes straight from the caller. Cancellation is the backstop that keeps a hostile k
// from outliving the request that asked for it - the api layer bounds k itself.
func KShortestPaths(ctx context.Context, snap graph.Snapshot, src, dst string, k int) ([]AttackPath, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := newWGraph(snap)
	return g.best(ctx, src, dst, k, g.twins(dst))
}

// maxRepeats bounds how many routes an enumeration goes through that say nothing new - the
// same route through a replica that differs from the one before - looking for one that does.
// It is a bound on the work, far above the replicas of a real workload.
const maxRepeats = 512

// best returns up to k routes from src to dst, the likeliest first, no two of one id.
func (g *wgraph) best(ctx context.Context, src, dst string, k int, names routeKeys) ([]AttackPath, error) {
	k = max(k, 1)
	out := make([]AttackPath, 0, k)
	had, repeats := map[string]bool{}, 0
	for seq := range g.routes(ctx, src, dst, names) {
		if id := pathID(g.nodesOf(seq)); !had[id] {
			had[id] = true
			out = append(out, g.toAttackPath(seq))
		} else {
			repeats++
		}
		if len(out) == k || repeats == maxRepeats {
			break
		}
	}
	return out, ctx.Err()
}

// KShortestToTarget enumerates the top-k routes to dst from every seed - the same seeds
// the path list and the risk simulation start from (ontology.Node.IsSeed) - or from
// `from` when non-empty, merged and ranked best-first.
func KShortestToTarget(ctx context.Context, snap graph.Snapshot, from, dst string, k int) ([]AttackPath, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := newWGraph(snap)
	seeds := []string{from}
	if from == "" {
		seeds = seeds[:0]
		for id, n := range g.nodes {
			if n.IsSeed() {
				seeds = append(seeds, id)
			}
		}
		slices.Sort(seeds)
	}
	names := g.twins(dst)
	var all []AttackPath
	for _, s := range seeds {
		if s == dst {
			continue
		}
		// One Yen run per seed: the loop multiplies k by the number of seeds,
		// so the check belongs here rather than only at the top.
		found, err := g.best(ctx, s, dst, k, names)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Score != all[j].Score {
			return all[i].Score > all[j].Score
		}
		return all[i].ID < all[j].ID
	})
	all = oncePerID(all)
	if k > 0 && len(all) > k {
		all = all[:k]
	}
	return all, nil
}

// ── what a decision would hide ──────────────────────────────────────

// maxBeside bounds how many decided routes between two assets are gone through, looking for
// one that nobody decided on. The same route through another replica is not one more
// (maxRepeats).
const maxBeside = 32

// besideDecided gives the routes a decision would hide. The search finds one route between an
// entry and a sensitive asset, the likeliest; once somebody has suppressed or refuted it, what
// is open between the two is the next one. So for each route found that is decided it gives the
// routes that come after, up to the first that is not. Those on the way are decided too, and
// are given as the first one is: a decision marks a route, it does not take it off the list.
// Each says which route it stands behind (AttackPath.Beside).
//
// found are the routes as the search gives them, one for each replica of a workload: replicas
// that differ have different ways on.
func besideDecided(ctx context.Context, snap graph.Snapshot, found []AttackPath, decided map[string]bool) []AttackPath {
	listed := make(map[string]bool, len(found))
	var hiding []AttackPath
	for _, p := range found {
		listed[p.ID] = true
		if decided[p.ID] && len(p.Steps) > 0 {
			hiding = append(hiding, p)
		}
	}
	if len(hiding) == 0 {
		return nil
	}

	g := newWGraph(snap)
	twins := map[string]routeKeys{}
	twinsFor := func(dst string) routeKeys {
		if _, replica := g.keys[dst]; !replica {
			dst = "" // they are the same for every asset that is no replica
		}
		if twins[dst] == nil {
			twins[dst] = g.twins(dst)
		}
		return twins[dst]
	}
	type walk struct {
		from  AttackPath
		names routeKeys
	}
	var walks []walk
	had := map[[2]string]bool{}
	for _, p := range hiding {
		names := twinsFor(p.Target().ID)
		if ends := [2]string{names.of(p.Source().ID), p.Target().ID}; !had[ends] { // twins have the same routes
			had[ends] = true
			walks = append(walks, walk{p, names})
		}
	}

	beside := make([][]AttackPath, len(walks))
	var unfinished atomic.Int64
	eachOf(len(walks), func(i int, _ *scratch) {
		w := walks[i]
		last, passed, repeats := w.from.ID, map[string]bool{}, 0
		for seq := range g.routes(ctx, w.from.Source().ID, w.from.Target().ID, w.names) {
			id := pathID(g.nodesOf(seq))
			if passed[id] {
				if repeats++; repeats == maxRepeats {
					unfinished.Add(1)
					return
				}
				continue
			}
			if !listed[id] {
				p := g.toAttackPath(seq)
				p.Beside = last
				beside[i] = append(beside[i], p)
			}
			if !decided[id] {
				return
			}
			last, passed[id] = id, true
			if len(passed) == maxBeside {
				unfinished.Add(1)
				return
			}
		}
	})
	if n := unfinished.Load(); n > 0 {
		slog.Warn("analyzer: a route that nobody suppressed or refuted may be missing from the list: between some assets the search for one stopped at its bound",
			"pairs", n, "decided_routes", maxBeside, "replicas", maxRepeats)
	}
	return slices.Concat(beside...)
}

// withBeside is the list with the routes a decision would hide in their place in the ranking.
func withBeside(found, beside []AttackPath) []AttackPath {
	if len(beside) == 0 {
		return found
	}
	all := slices.Concat(found, beside)
	Prioritize(all)
	return oncePerID(all)
}

// Listed is the list a pass makes of a graph (service.go): the likeliest route from each entry
// to each sensitive asset and, behind one that is decided on, the next. It is for whoever asks
// what the list would be, of a graph with something taken out of it.
func Listed(ctx context.Context, snap graph.Snapshot, decided map[string]bool) []AttackPath {
	found := FindCriticalPaths(snap)
	return withBeside(oncePerID(slices.Clone(found)), besideDecided(ctx, snap, found, decided))
}

// besideOf returns the paths that are listed only because a likelier one is decided on.
func besideOf(paths []AttackPath) []AttackPath {
	var beside []AttackPath
	for _, p := range paths {
		if p.Beside != "" {
			beside = append(beside, p)
		}
	}
	return beside
}

// ── what-if ─────────────────────────────────────────────────────────

// EdgeCut identifies edges to remove. An empty Type matches any edge between
// From and To. A cut holds for every replica of the two assets (ontology.RouteKey): what
// closes a route - a policy, a security group, a role's permissions - acts on the workload,
// and a cut of one pod's edge alone would leave the same route open through the next pod.
type EdgeCut struct {
	From string
	To   string
	Type ontology.EdgeType
}

// WhatIfResult is the before/after of cutting a set of edges.
type WhatIfResult struct {
	RemovedEdges int            `json:"removed_edges"`
	Before       []AttackPath   `json:"before"`
	After        []AttackPath   `json:"after"`
	BeforeRisk   RiskSimulation `json:"before_risk"`
	AfterRisk    RiskSimulation `json:"after_risk"`
}

// RiskReduction is the drop in P(any crown jewel compromised) the cuts achieve. Both
// runs share their trials, and a cut only takes edges away, so it is never negative.
//
// It saturates: while any one jewel is compromised in every trial - one open to anyone -
// P(any) stays at 1 whatever else is fixed, and this reads 0 for a cut that closed every
// route to another jewel. ExpectedReduction does not.
func (r WhatIfResult) RiskReduction() float64 {
	return r.BeforeRisk.AnyCompromiseProbability - r.AfterRisk.AnyCompromiseProbability
}

// ExpectedReduction is the drop in the expected number of crown jewels compromised: the
// per-jewel reductions added up. It moves for every jewel a cut protects, so it is the
// measure a fix is proven on.
func (r WhatIfResult) ExpectedReduction() float64 {
	return r.BeforeRisk.ExpectedCompromised - r.AfterRisk.ExpectedCompromised
}

// WhatIf recomputes critical paths and quantified risk with the given edges
// removed. Both risk runs use the same `seed`, and so the same trials: every edge that
// survives the cut meets the same fate in each trial as before it (common random
// numbers, see montecarlo.go). The difference between the two runs is therefore the
// cut's own effect - never negative, and exactly zero for an edge no route to a jewel
// crosses - rather than the difference between two independent samples.
// It runs TWO full simulations - before and after - so it costs twice what a plain
// risk simulation does, and an abandoned request must stop both.
func WhatIf(ctx context.Context, snap graph.Snapshot, cuts []EdgeCut, iterations int, seed uint64) (WhatIfResult, error) {
	before, err := SimulateRisk(ctx, snap, iterations, seed)
	if err != nil {
		return WhatIfResult{}, err
	}
	return WhatIfFrom(ctx, snap, before, cuts, iterations, seed)
}

// WhatIfFrom is WhatIf with the uncut simulation already in hand: before must be
// SimulateRisk(ctx, snap, iterations, seed). A caller proving several cuts over one
// graph - every fix in a plan - runs that simulation once instead of once per cut, which
// is half the work: the simulation is nearly all of a what-if's cost (9 s of 18 on a
// 4,000-node graph, against 78 ms for the path searches).
func WhatIfFrom(ctx context.Context, snap graph.Snapshot, before RiskSimulation, cuts []EdgeCut, iterations int, seed uint64) (WhatIfResult, error) {
	return WhatIfFromWith(ctx, snap, before, cuts, iterations, seed, RiskOptions{})
}

// WhatIfFromWith is WhatIfFrom with a choice of what the cut simulation computes. A
// fix's verification reads only the point estimates, so it passes PointOnly - for before
// as well - and skips the credible band and the mixture, most of each simulation's cost.
func WhatIfFromWith(ctx context.Context, snap graph.Snapshot, before RiskSimulation, cuts []EdgeCut, iterations int, seed uint64, opt RiskOptions) (WhatIfResult, error) {
	reduced := Without(snap, cuts)
	after, err := SimulateRiskWith(ctx, reduced, iterations, seed, opt)
	if err != nil {
		return WhatIfResult{}, err
	}
	res := WhatIfResult{
		RemovedEdges: len(snap.Edges) - len(reduced.Edges),
		Before:       Listed(ctx, snap, opt.Decided),
		After:        Listed(ctx, reduced, opt.Decided),
		BeforeRisk:   before,
		AfterRisk:    after,
	}
	// Out of time, a list is short and does not say so: the missing routes would count as closed.
	if err := ctx.Err(); err != nil {
		return WhatIfResult{}, err
	}
	return res, nil
}

// Without is the graph after a change: without the edges of cuts, and with the assets of closed
// no longer open to anyone. That last access has no edge that stands for it, a bucket anyone may
// read is open as it is.
func Without(snap graph.Snapshot, cuts []EdgeCut, closed ...string) graph.Snapshot {
	keys := routeKeysOf(snap.NodeByID())
	matches := func(e ontology.Edge) bool {
		for _, c := range cuts {
			if keys.of(c.From) == keys.of(e.From) && keys.of(c.To) == keys.of(e.To) && (c.Type == "" || c.Type == e.Type) {
				return true
			}
		}
		return false
	}
	edges := make([]ontology.Edge, 0, len(snap.Edges))
	for _, e := range snap.Edges {
		if !matches(e) {
			edges = append(edges, e)
		}
	}
	nodes := snap.Nodes
	if len(closed) > 0 {
		nodes = slices.Clone(nodes)
		for i, n := range nodes {
			if slices.Contains(closed, n.ID) {
				props := map[string]any{} // the graph's own are shared, and read only
				maps.Copy(props, n.Properties)
				props[ontology.PropPublicAccess], props[ontology.PropNetworkExposed] = false, false
				nodes[i].Properties = props
			}
		}
	}
	return graph.Snapshot{Nodes: nodes, Edges: edges}
}

// ── helpers ─────────────────────────────────────────────────────────

func equalPrefix(path, prefix []string) bool {
	if len(path) < len(prefix) {
		return false
	}
	for i := range prefix {
		if path[i] != prefix[i] {
			return false
		}
	}
	return true
}

func pathKey(seq []string) string { return strings.Join(seq, ">") }

// shortHash is a tiny stable hash of a path, to disambiguate IDs of multiple
// paths sharing the same endpoints.
func shortHash(s string) string {
	const fnvOffset, fnvPrime = uint32(2166136261), uint32(16777619)
	h := fnvOffset
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= fnvPrime
	}
	return fmt.Sprintf("%08x", h)
}
