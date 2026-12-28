package memory

import (
	"context"
	"maps"
	"reflect"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NodesByID implements graph.NodeReader.
func (s *Store) NodesByID(_ context.Context, label ontology.Label, ids []string) ([]ontology.Node, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []ontology.Node
	for _, id := range ids {
		if n, ok := s.nodes[id]; ok && n.Label == label {
			out = append(out, n)
		}
	}
	return out, nil
}

// Amend implements graph.Amender.
func (s *Store) Amend(_ context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := 0
	for _, n := range nodes {
		stored, ok := s.nodes[n.ID]
		if !ok || stored.Label != n.Label {
			continue
		}
		if props, differ := amended(stored.Properties, n.Properties); differ {
			stored.Properties = props
			s.nodes[n.ID] = stored
			changed++
		}
	}
	for _, e := range edges {
		k := edgeKey{e.Type, e.From, e.To}
		stored, ok := s.edges[k]
		if !ok {
			continue
		}
		if props, differ := amended(stored.Properties, e.Properties); differ || stored.ExploitProbability != e.ExploitProbability {
			stored.Properties, stored.ExploitProbability = props, e.ExploitProbability
			s.edges[k] = stored
			changed++
		}
	}
	if changed > 0 {
		s.removals++
	}
	return changed, nil
}

// amended lays b over a in a new map - a snapshot may hold the stored one - and reports
// whether that is another map than a.
func amended(a, b map[string]any) (map[string]any, bool) {
	out := graph.MergeProps(a, b)
	for k, v := range b {
		if v == nil {
			delete(out, k)
		}
	}
	return out, !maps.EqualFunc(a, out, func(x, y any) bool { return reflect.DeepEqual(x, y) })
}

var (
	_ graph.NodeReader = (*Store)(nil)
	_ graph.Amender    = (*Store)(nil)
)
