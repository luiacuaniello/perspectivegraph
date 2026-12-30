// Package policy evaluates architectural invariants over the graph - the
// "policy as a graph" idea. An invariant is a forbidden shape: either a node
// that must not exist (e.g. a public data store) or a path that must not
// connect two kinds of node (e.g. anything internet-exposed reaching a crown
// jewel). The engine reports each match as a Violation, which the pipeline can
// surface to architects or fail a CI gate on.
package policy

import (
	"maps"
	"slices"
	"strings"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NodeMatch is a predicate over a graph node.
type NodeMatch func(ontology.Node) bool

// Invariant is a forbidden graph shape.
//
//   - Path invariant (Source != nil): no path may run from a Source node to another
//     that is a Target node (optionally restricted to the edge types in Via). It is
//     reported once per target, by the shortest such path: one per source named the target
//     nearest to it, and said nothing of the others.
//   - Node invariant (Source == nil): no node may match Target.
type Invariant struct {
	ID          string
	Description string
	Severity    string // CRITICAL | HIGH | MEDIUM | LOW
	Source      NodeMatch
	Target      NodeMatch
	Via         map[ontology.EdgeType]bool // nil = any edge type
}

// Violation is a concrete breach of an invariant, with the offending node(s).
type Violation struct {
	InvariantID string          `json:"invariant_id"`
	Description string          `json:"description"`
	Severity    string          `json:"severity"`
	Nodes       []ontology.Node `json:"nodes"` // the offending path (or single node)
}

// Engine evaluates a set of invariants against graph snapshots.
type Engine struct {
	invariants []Invariant
}

func NewEngine(inv ...Invariant) *Engine { return &Engine{invariants: inv} }

// Evaluate returns every violation found in the snapshot: each target once per invariant, in
// the order of the targets' ids.
func (e *Engine) Evaluate(snap graph.Snapshot) []Violation {
	index := snap.NodeByID()
	ids := slices.Sorted(maps.Keys(index))
	adj := buildAdjacency(snap.Edges)

	var out []Violation
	for _, inv := range e.invariants {
		var ways map[string][]*way
		if inv.Source != nil {
			ways = waysIn(inv, ids, index, adj)
		}
		for _, id := range ids {
			if !inv.Target(index[id]) {
				continue
			}
			nodes := []ontology.Node{index[id]}
			if inv.Source != nil {
				nodes = nodesOf(ways[id], index)
			}
			if nodes != nil {
				out = append(out, Violation{
					InvariantID: inv.ID, Description: inv.Description, Severity: inv.Severity,
					Nodes: nodes,
				})
			}
		}
	}
	return out
}

type edge struct {
	to  string
	typ ontology.EdgeType
}

// buildAdjacency lists the edges out of each node, by where they lead: a store returns them in
// any order, and among ways of one length the same is to be reported on every pass.
func buildAdjacency(edges []ontology.Edge) map[string][]edge {
	adj := make(map[string][]edge)
	for _, e := range edges {
		if e.Type.Walkable() {
			adj[e.From] = append(adj[e.From], edge{to: e.To, typ: e.Type})
		}
	}
	for _, out := range adj {
		slices.SortFunc(out, func(a, b edge) int { return strings.Compare(a.to, b.to) })
	}
	return adj
}

// way is a shortest way from a source to a node: its last step, and the way before that.
type way struct {
	source, node string
	before       *way // nil at the source
}

// waysIn is one breadth-first search from all of an invariant's sources together, along the
// edges it allows. It gives each node the ways from the two sources nearest to it: the
// nearest to a node that is a source is the node itself, which breaks no rule.
func waysIn(inv Invariant, ids []string, index map[string]ontology.Node, adj map[string][]edge) map[string][]*way {
	ways := map[string][]*way{}
	var queue []*way
	reach := func(w *way) {
		if to := ways[w.node]; len(to) == 0 || len(to) == 1 && to[0].source != w.source {
			ways[w.node] = append(to, w)
			queue = append(queue, w)
		}
	}
	for _, id := range ids {
		if inv.Source(index[id]) {
			reach(&way{source: id, node: id})
		}
	}
	for i := 0; i < len(queue); i++ {
		w := queue[i]
		for _, e := range adj[w.node] {
			if inv.Via == nil || inv.Via[e.typ] {
				reach(&way{source: w.source, node: e.to, before: w})
			}
		}
	}
	return ways
}

// nodesOf is the first of the ways to a node that starts at another one, or nil.
func nodesOf(ways []*way, index map[string]ontology.Node) []ontology.Node {
	for _, w := range ways {
		if w.source == w.node {
			continue
		}
		var nodes []ontology.Node
		for ; w != nil; w = w.before {
			nodes = append(nodes, index[w.node])
		}
		slices.Reverse(nodes)
		return nodes
	}
	return nil
}
