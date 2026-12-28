package analyzer

import (
	"cmp"
	"context"
	"math"
	"slices"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Route is the best way from an entry to a sensitive asset, scored as an AttackPath is.
type Route struct {
	Source, Target string
	Score          float64
	Steps          []Step
}

// NewRoutes are the routes of after that before did not have, or had less likely by more
// than tolerance, the likeliest first: what FindCriticalPaths on each and a comparison by
// entry and sensitive asset would tell. It looks only where after has something before had
// not - an edge, an entry, a sensitive asset - so a change to a large graph costs what it
// touches, and it gives of a route what tells it from another, not all that is reported of
// one.
//
// was gives the ids by which before may know an asset of after. A route is an old one where
// before joined any of those of its entry to any of those of its sensitive asset.
func NewRoutes(ctx context.Context, before, after graph.Snapshot, was func(id string) []string, tolerance float64) ([]Route, error) {
	old, now := searched(before), searched(after)
	d := now.since(old)

	perSeed := make([][]Route, len(d.seeds))
	eachOf(len(d.seeds), func(i int, sc *scratch) {
		if ctx.Err() == nil {
			perSeed[i] = now.newFrom(d.seeds[i], d.jewels, old, was, tolerance, sc)
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := slices.Concat(perSeed...)
	held := func(n ontology.Node) bool { return n.Bool(ontology.PropCrownJewel) && n.HeldByAttacker() }
	for id, n := range now.nodes {
		if held(n) && !slices.ContainsFunc(was(id), func(id string) bool { return held(old.nodes[id]) }) {
			out = append(out, Route{Source: id, Target: id, Score: 1}) // as directAccessPath
		}
	}
	slices.SortFunc(out, func(a, b Route) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Target, b.Target))
	})
	return out, nil
}

// searchable is a graph as the path search reads it.
type searchable struct {
	nodes    map[string]ontology.Node
	adj      map[string][]outEdge
	keys     routeKeys
	reported reported
}

func searched(snap graph.Snapshot) searchable {
	nodes := snap.NodeByID()
	return searchable{nodes, buildAdjacency(snap.Edges, nodes), routeKeysOf(nodes), reportedOver(snap.Edges, nodes)}
}

// difference is where a graph may have a route another has not: the entries and the
// sensitive assets such a route joins.
type difference struct{ seeds, jewels []string }

// since is the difference from an older graph. A route none of whose hops is new or likelier,
// between an entry and a sensitive asset that already were, is in the older graph too. So a
// new one starts at a new entry or at one that leads to something new, and ends at a new
// sensitive asset or at one that something new leads to.
func (g searchable) since(old searchable) difference {
	type hop struct{ from, to, cause string }
	had := map[hop]float64{}
	for from, edges := range old.adj {
		for _, e := range edges {
			k := hop{from, e.to, e.cause}
			had[k] = math.Max(had[k], e.prob)
		}
	}
	into := map[string][]string{}
	var tails, heads []string // the ends of what is new
	for from, edges := range g.adj {
		for _, e := range edges {
			into[e.to] = append(into[e.to], from)
			if e.prob > had[hop{from, e.to, e.cause}] {
				tails, heads = append(tails, from), append(heads, e.to)
			}
		}
	}
	isSeed := func(g searchable, id string) bool { return g.nodes[id].IsSeed() }
	isJewel := func(g searchable, id string) bool { return g.nodes[id].Bool(ontology.PropCrownJewel) }
	for id := range g.nodes {
		if isSeed(g, id) && !isSeed(old, id) {
			heads = append(heads, id)
		}
		if isJewel(g, id) && !isJewel(old, id) {
			tails = append(tails, id)
		}
	}
	before := closure(tails, func(id string, visit func(string)) {
		for _, from := range into[id] {
			visit(from)
		}
	})
	after := closure(heads, func(id string, visit func(string)) {
		for _, e := range g.adj[id] {
			visit(e.to)
		}
	})
	var d difference
	for id := range g.nodes {
		if isSeed(g, id) && (before[id] || !isSeed(old, id)) {
			d.seeds = append(d.seeds, id)
		}
		if isJewel(g, id) && (after[id] || !isJewel(old, id)) {
			d.jewels = append(d.jewels, id)
		}
	}
	slices.Sort(d.seeds)
	slices.Sort(d.jewels)
	return d
}

// closure is what is reached from some nodes, themselves included.
func closure(from []string, next func(id string, visit func(string))) map[string]bool {
	seen := map[string]bool{}
	var stack []string
	visit := func(id string) {
		if !seen[id] {
			seen[id] = true
			stack = append(stack, id)
		}
	}
	for _, id := range from {
		visit(id)
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		next(id, visit)
	}
	return seen
}

// newFrom are the new routes from one entry to the sensitive assets given.
func (g searchable) newFrom(seed string, jewels []string, old searchable, was func(string) []string, tolerance float64, sc *scratch) []Route {
	dist, prev := dijkstra(seed, g, sc)
	var steps []Step
	var probs []float64
	score := func(seed, jewel string, prev map[string]Step) float64 {
		steps, probs = stepsTo(steps[:0], seed, jewel, prev), probs[:0]
		for _, st := range steps {
			probs = append(probs, st.Probability)
		}
		return chainProbability(steps, probs)
	}
	var out []Route
	for _, jewel := range jewels {
		if _, ok := dist[jewel]; ok && jewel != seed {
			out = append(out, Route{Source: seed, Target: jewel, Score: score(seed, jewel, prev)})
		}
	}
	if len(out) == 0 {
		return nil
	}
	then := getScratch() // the search of before beside that of after
	defer putScratch(then)
	for _, id := range was(seed) {
		if len(out) == 0 {
			return nil // the next replica of the entry has nothing left to explain
		}
		if !old.nodes[id].IsSeed() {
			continue
		}
		dist, prev := dijkstra(id, old, then)
		out = slices.DeleteFunc(out, func(r Route) bool {
			return slices.ContainsFunc(was(r.Target), func(jewel string) bool {
				_, reached := dist[jewel]
				return reached && jewel != id && old.nodes[jewel].Bool(ontology.PropCrownJewel) && r.Score <= score(id, jewel, prev)+tolerance
			})
		})
	}
	for i := range out {
		out[i].Steps = stepsTo(nil, seed, out[i].Target, prev)
	}
	return out
}
