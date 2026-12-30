package analyzer

import (
	"strconv"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The legs of a route are what it is open by: its entry, its asset and each of its hops, each
// hashed to 64 bits. The pass lists one route between two assets, the likeliest, so a route
// that leaves the list may be closed or only overtaken; its legs, looked for in the graph, say
// which. They are of the assets' route keys (ontology.RouteKey), as its id is, so a roll-out
// takes none of them away.
//
// The hop leaves out the type of the relationship, as the id does: a route is the assets it
// goes through, and is open as long as anything joins them.

func entryLeg(key string) uint64    { return fnv64("entry", key) }
func hopLeg(from, to string) uint64 { return fnv64("hop", from, to) }
func assetLeg(key string) uint64    { return fnv64("asset", key) }
func heldLeg(key string) uint64     { return fnv64("held", key) } // open to anyone: DirectAccess

// legsOf writes a route's legs as the history keeps them: the entry, the asset, then the hops
// in their order.
func legsOf(p AttackPath) string {
	keys := make([]string, len(p.Nodes))
	for i, n := range p.Nodes {
		keys[i] = ontology.RouteKey(n)
	}
	legs := []uint64{entryLeg(keys[0]), assetLeg(keys[len(keys)-1])}
	if p.DirectAccess {
		legs[0] = heldLeg(keys[0])
	}
	for i := range len(keys) - 1 {
		legs = append(legs, hopLeg(keys[i], keys[i+1]))
	}
	words := make([]string, len(legs))
	for i, leg := range legs {
		words[i] = strconv.FormatUint(leg, 16)
	}
	return strings.Join(words, " ")
}

// readLegs is legsOf read back, nil for what it did not write.
func readLegs(s string) []uint64 {
	words := strings.Fields(s)
	legs := make([]uint64, len(words))
	for i, word := range words {
		leg, err := strconv.ParseUint(word, 16, 64)
		if err != nil {
			return nil
		}
		legs[i] = leg
	}
	if len(legs) < 2 {
		return nil
	}
	return legs
}

// openIn gives the routes, of those given by id with their legs, that are open in snap: the
// legs are all there and make one way, from the entry to the asset. (Of two replicas one can
// have the way in and the other the way on.) A route whose legs nobody kept is not.
func openIn(snap graph.Snapshot, routes map[string]string) map[string]bool {
	type hop struct{ from, to string }
	asked := map[string][]uint64{}
	hops, ends := map[uint64][]hop{}, map[uint64]map[string]bool{}
	for id, s := range routes {
		if legs := readLegs(s); legs != nil {
			asked[id] = legs
			ends[legs[0]], ends[legs[1]] = map[string]bool{}, map[string]bool{}
			for _, leg := range legs[2:] {
				hops[leg] = nil
			}
		}
	}
	open := map[string]bool{}
	if len(asked) == 0 {
		return open // the graph is read only when there is something to look for
	}

	nodes := snap.NodeByID()
	keys := routeKeysOf(nodes)
	for id, n := range nodes {
		see := func(leg uint64) {
			if at, ok := ends[leg]; ok {
				at[id] = true
			}
		}
		if n.IsSeed() {
			see(entryLeg(keys.of(id)))
		}
		if n.HeldByAttacker() {
			see(heldLeg(keys.of(id)))
		}
		if n.Bool(ontology.PropCrownJewel) {
			see(assetLeg(keys.of(id)))
		}
	}
	for _, e := range snap.Edges {
		if !e.Type.Walkable() {
			continue
		}
		leg := hopLeg(keys.of(e.From), keys.of(e.To))
		if there, ok := hops[leg]; ok {
			hops[leg] = append(there, hop{e.From, e.To})
		}
	}

	for id, legs := range asked {
		at := ends[legs[0]]
		for _, leg := range legs[2:] {
			next := map[string]bool{}
			for _, h := range hops[leg] {
				if at[h.from] {
					next[h.to] = true
				}
			}
			at = next
		}
		for asset := range at {
			if ends[legs[1]][asset] {
				open[id] = true
			}
		}
	}
	return open
}
