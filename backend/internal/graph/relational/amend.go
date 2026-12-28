package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// NodesByID implements graph.NodeReader.
func (s *Store) NodesByID(ctx context.Context, label ontology.Label, ids []string) ([]ontology.Node, error) {
	var out []ontology.Node
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		out, err = s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes
			WHERE id = ANY($1) AND label = $2`, pq.Array(ids), string(label))
		return err
	})
	return out, err
}

// Amend implements graph.Amender.
func (s *Store) Amend(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	changed := 0
	err := s.write(ctx, func(ctx context.Context, tx *sql.Tx) (err error) {
		if changed, err = s.amend(ctx, tx, nodes, edges); err != nil || changed == 0 {
			return err
		}
		return s.bump(ctx, tx, true)
	})
	if err != nil {
		return 0, err
	}
	return changed, nil
}

// amend writes these properties over the stored ones, inside the caller's transaction, and
// returns how many rows it changed. As in a write, the database decides which rows differ
// from what they would become, and only those are written.
func (s *Store) amend(ctx context.Context, tx *sql.Tx, nodes []ontology.Node, edges []ontology.Edge) (int, error) {
	type amendment struct {
		ID    string  `json:"id"` // of a node
		Label string  `json:"label"`
		Src   string  `json:"src"` // of an edge
		Type  string  `json:"type"`
		Dst   string  `json:"dst"`
		P     float64 `json:"p"`
		bag
	}
	var ns, es []amendment
	for _, n := range nodes {
		b := newBag()
		b.add(n.Properties)
		b.seal()
		ns = append(ns, amendment{ID: n.ID, Label: string(n.Label), bag: b})
	}
	for _, e := range edges {
		b := newBag()
		b.add(e.Properties)
		b.seal()
		es = append(es, amendment{Src: e.From, Type: string(e.Type), Dst: e.To, P: graph.ClampProbability(e.ExploitProbability), bag: b})
	}
	changed := 0
	for _, u := range []struct {
		rows []amendment
		sql  string
	}{
		{ns, `UPDATE {g}.nodes n SET props = (n.props || i.props) - i.removes
			FROM jsonb_to_recordset($1::jsonb) AS i(id text, label text, props jsonb, removes text[])
			WHERE n.id = i.id AND n.label = i.label AND (n.props || i.props) - i.removes <> n.props`},
		{es, `UPDATE {g}.edges e SET p = i.p, props = (e.props || i.props) - i.removes
			FROM jsonb_to_recordset($1::jsonb) AS i(src text, type text, dst text, p float8, props jsonb, removes text[])
			WHERE e.src = i.src AND e.type = i.type AND e.dst = i.dst
				AND (e.p <> i.p OR (e.props || i.props) - i.removes <> e.props)`},
	} {
		if len(u.rows) == 0 {
			continue
		}
		rows, err := json.Marshal(u.rows)
		if err != nil {
			return 0, fmt.Errorf("relational: a property to amend: %w", err)
		}
		res, err := tx.ExecContext(ctx, s.sql(u.sql), string(rows))
		if err != nil {
			return 0, fmt.Errorf("amend: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("amend: %w", err)
		}
		changed += int(n)
	}
	return changed, nil
}

var (
	_ graph.NodeReader = (*Store)(nil)
	_ graph.Amender    = (*Store)(nil)
)
