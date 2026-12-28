package age

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NodesByID implements graph.NodeReader.
func (s *Store) NodesByID(ctx context.Context, label ontology.Label, ids []string) ([]ontology.Node, error) {
	if err := s.prepareAmend(ctx, map[ontology.Label]bool{label: true}, nil); err != nil {
		return nil, err
	}
	var out []ontology.Node
	err := s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := findByIndex(ctx, tx); err != nil {
			return err
		}
		found, err := s.findVertices(ctx, tx, label, ids)
		if err != nil {
			return err
		}
		for i, rows := range found {
			for _, r := range rows {
				name, _ := unmarshalProps(r.raw)["name"].(string)
				out = append(out, ontology.Node{ID: ids[i], Label: label, Name: name, Properties: nativeProps(r.raw)})
			}
		}
		return nil
	})
	return out, err
}

// Amend implements graph.Amender: each row is found through an index, as a write finds it,
// compared with what it would become (classify), and written only if that differs.
func (s *Store) Amend(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	labels := map[ontology.Label]bool{}
	byLabel := map[ontology.Label][]vertexWrite{}
	for _, n := range nodes {
		p, err := renderProps(n.Properties)
		if err != nil {
			return 0, err
		}
		labels[n.Label] = true
		byLabel[n.Label] = append(byLabel[n.Label], vertexWrite{id: n.ID, props: p})
	}
	types := map[ontology.EdgeType]bool{}
	byType := map[ontology.EdgeType][]heldEdge{}
	var ends []string
	for _, e := range edges {
		h, err := prepareEdge(e, nil)
		if err != nil {
			return 0, err
		}
		types[e.Type] = true
		byType[e.Type] = append(byType[e.Type], h)
		ends = append(ends, e.From, e.To)
	}
	if err := s.prepareAmend(ctx, labels, types); err != nil {
		return 0, err
	}
	if err := s.prepareVersion(ctx); err != nil {
		return 0, err
	}
	if err := s.prepareProvenance(ctx); err != nil { // for the removal epoch
		return 0, err
	}

	changed := 0
	err := s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := s.lockForWrite(ctx, tx); err != nil {
			return err
		}
		if err := findByIndex(ctx, tx); err != nil {
			return err
		}
		for label, writes := range byLabel {
			ids := make([]string, len(writes))
			for i, w := range writes {
				ids[i] = w.id
			}
			found, err := s.findVertices(ctx, tx, label, ids)
			if err != nil {
				return err
			}
			var u rowUpdates
			for i, rows := range found {
				for _, r := range rows {
					u.add(r.gid, r.raw, writes[i].props)
				}
			}
			if err := u.write(ctx, tx, s.labelRef(string(label))); err != nil {
				return fmt.Errorf("amend %s vertices: %w", label, err)
			}
			changed += len(u.gids)
		}
		at, err := s.vertexIDs(ctx, tx, ends)
		if err != nil {
			return fmt.Errorf("find edge endpoints: %w", err)
		}
		for typ, held := range byType {
			var pairs []endsKey
			for _, h := range held {
				pairs = append(pairs, endPairs(at, h.edge)...)
			}
			stored, err := s.findEdges(ctx, tx, s.labelRef(string(typ)), typ, pairs)
			if err != nil {
				return err
			}
			var u rowUpdates
			for _, h := range held {
				for _, k := range endPairs(at, h.edge) {
					for _, r := range stored[k] {
						u.add(r.gid, r.raw, h.props)
					}
				}
			}
			if err := u.write(ctx, tx, s.labelRef(string(typ))); err != nil {
				return fmt.Errorf("amend %s edges: %w", typ, err)
			}
			changed += len(u.gids)
		}
		if changed == 0 {
			return nil
		}
		if err := s.bumpRemovals(ctx, tx); err != nil {
			return err
		}
		return s.bumpVersion(ctx, tx)
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// prepareAmend makes sure the tables of these labels and edge types are there, so that
// reading one nothing was ever written to finds nothing rather than failing.
func (s *Store) prepareAmend(ctx context.Context, labels map[ontology.Label]bool, types map[ontology.EdgeType]bool) error {
	for label := range labels {
		if !ontology.IsValidLabel(label) {
			return fmt.Errorf("age: unknown label %q", label)
		}
	}
	if err := s.prepareLabels(ctx, labels); err != nil {
		return err
	}
	return s.prepareEdgeTypes(ctx, types)
}

// findByIndex makes the statements of tx find their rows through an index, always the right
// plan for a list of keys, whatever the planner makes of the table (see upsertBatch).
func findByIndex(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{`SET LOCAL enable_mergejoin = off`, `SET LOCAL enable_hashjoin = off`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// vertexRow is one stored vertex.
type vertexRow struct{ gid, raw string }

// findVertices reads the stored vertices of one label with these ids, in the ids' order.
func (s *Store) findVertices(ctx context.Context, tx *sql.Tx, label ontology.Label, ids []string) ([][]vertexRow, error) {
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = jsonString(id)
	}
	// #nosec G201 G202 -- the table is two quoted identifiers: a validated graph name and an ontology label
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT u.i, t.id::text, t.properties::text
		FROM unnest($1::text[]) WITH ORDINALITY AS u(id, i)
		JOIN %s t ON agtype_access_operator(t.properties, '"id"'::agtype) = u.id::agtype`, s.labelRef(string(label))), pq.Array(quoted))
	if err != nil {
		return nil, fmt.Errorf("find %s vertices: %w", label, err)
	}
	defer rows.Close()
	found := make([][]vertexRow, len(ids))
	for rows.Next() {
		var i int
		var r vertexRow
		if err := rows.Scan(&i, &r.gid, &r.raw); err != nil {
			return nil, err
		}
		found[i-1] = append(found[i-1], r)
	}
	return found, rows.Err()
}

// rowUpdates are the rows of one table an amendment changes.
type rowUpdates struct{ gids, removes, sets []string }

func (u *rowUpdates) add(gid, raw string, p props) {
	if classify(raw, p, nil, 0) == modified {
		u.gids, u.removes, u.sets = append(u.gids, gid), append(u.removes, removeText(p.remove)), append(u.sets, p.mapText())
	}
}

func (u *rowUpdates) write(ctx context.Context, tx *sql.Tx, table string) error {
	if len(u.gids) == 0 {
		return nil
	}
	return updateRows(ctx, tx, table, u.gids, u.removes, u.sets)
}

var (
	_ graph.NodeReader = (*Store)(nil)
	_ graph.Amender    = (*Store)(nil)
)
