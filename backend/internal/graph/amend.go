package graph

import (
	"context"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NodeReader is an OPTIONAL Store capability: the stored nodes of one label with these
// ids. An id that is not in the graph is left out.
type NodeReader interface {
	NodesByID(ctx context.Context, label ontology.Label, ids []string) ([]ontology.Node, error)
}

// Amender is an OPTIONAL Store capability: correct what the graph says of elements it
// already holds. What the world knows of a CVE changes while nobody scans anything, and
// writing that as an event would do more than correct it: the asset would count as seen
// again, and never go stale; and one that left the graph in the meantime would be back,
// asserted by nobody, for no snapshot to remove.
//
// Amend lays the given properties over the stored ones - a nil removes the key - and gives
// an edge the given probability. A node or an edge that is not there is skipped, no origin
// is recorded, and last_seen, which the given properties leave out, stays as it is. It
// reports how many elements it changed. When it changed one, the graph's version moves, and
// so does its removal epoch: a delta is read by last_seen and would not show the change.
type Amender interface {
	Amend(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error)
}

// Amend delegates to the wrapped store's Amender and bumps the write version when it
// changed anything. A store that is not an Amender changes nothing.
func (v *VersionedStore) Amend(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	a, ok := v.Store.(Amender)
	if !ok {
		return 0, nil
	}
	changed, err := a.Amend(ctx, nodes, edges)
	if err == nil && changed > 0 {
		v.version.Add(1)
	}
	return changed, err
}
