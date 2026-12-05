package age

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Holds reports whether the graph named name has a vertex: whether there is a graph there
// to lose. It reads the table every vertex label inherits from, so it needs neither the
// extension loaded nor the graph to be there: a graph that is not there holds nothing.
func Holds(ctx context.Context, db *sql.DB, name string) (bool, error) {
	if !graphNameRe.MatchString(name) {
		return false, fmt.Errorf("invalid graph name %q", name)
	}
	ref := pq.QuoteIdentifier(name) + "._ag_label_vertex"
	var table sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, ref).Scan(&table); err != nil {
		return false, err
	}
	if !table.Valid {
		return false, nil
	}
	var found bool
	// #nosec G202 -- ref is a validated graph name, quoted, and AGE's own table name
	err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+ref+`)`).Scan(&found)
	return found, err
}

// Dump reads the whole graph - nodes, edges, parked edges, provenance, version and removal
// epoch - in one transaction that holds the graph's write lock, and hands it to fn before
// that transaction ends. No write lands between the read and whatever fn does with it: a
// writer waits for the lock, so a graph in use can be dumped, and its writes resume after.
//
// It writes nothing, not even the tables a graph's first write creates: a table that is
// not there reads as empty.
func (s *Store) Dump(ctx context.Context, fn func(graph.Dump) error) error {
	return s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := s.lockForWrite(ctx, tx); err != nil {
			return err
		}
		snap, err := s.readGraph(ctx, tx)
		if err != nil {
			return err
		}
		d := graph.Dump{Nodes: snap.Nodes, Edges: snap.Edges}
		if d.Parked, err = s.dumpParked(ctx, tx); err != nil {
			return err
		}
		if d.Origins, d.Provenance, err = s.dumpOrigins(ctx, tx); err != nil {
			return err
		}
		if d.Version, err = s.dumpCounter(ctx, tx, s.versionRef(), "version"); err != nil {
			return err
		}
		if d.RemovalEpoch, err = s.dumpCounter(ctx, tx, s.removalsRef(), "epoch"); err != nil {
			return err
		}
		return fn(d)
	})
}

// exists reports whether a table of the graph's schema is there.
func exists(ctx context.Context, tx *sql.Tx, ref string) (bool, error) {
	var name sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, ref).Scan(&name); err != nil {
		return false, err
	}
	return name.Valid, nil
}

func (s *Store) dumpParked(ctx context.Context, tx *sql.Tx) ([]graph.ParkedEdge, error) {
	t := s.pendingRef()
	if ok, err := exists(ctx, tx, t); err != nil || !ok {
		return nil, err
	}
	// #nosec G202 -- t is two quoted identifiers built from a validated graph name
	rows, err := tx.QueryContext(ctx, `SELECT edge_type, from_id, to_id, p, props, parked_at FROM `+t+`
		ORDER BY parked_at, from_id, to_id, edge_type`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []graph.ParkedEdge
	for rows.Next() {
		var pe graph.ParkedEdge
		var typ, props string
		if err := rows.Scan(&typ, &pe.Edge.From, &pe.Edge.To, &pe.Edge.ExploitProbability, &props, &pe.ParkedAt); err != nil {
			return nil, err
		}
		pe.Edge.Type = ontology.EdgeType(typ)
		pe.Edge.Properties = decodeParkedProps(props)
		out = append(out, pe)
	}
	return out, rows.Err()
}

// dumpOrigins reads the provenance table, and reports whether the graph has one at all.
func (s *Store) dumpOrigins(ctx context.Context, tx *sql.Tx) ([]graph.OriginRecord, bool, error) {
	t := s.provRef()
	ok, err := exists(ctx, tx, t)
	if err != nil || !ok {
		return nil, false, err
	}
	// #nosec G202 -- t is two quoted identifiers built from a validated graph name
	rows, err := tx.QueryContext(ctx, `SELECT kind, a, b, c, source, scope, seen_at FROM `+t)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []graph.OriginRecord
	for rows.Next() {
		var o graph.OriginRecord
		if err := rows.Scan(&o.Kind, &o.A, &o.B, &o.C, &o.Source, &o.Scope, &o.Seen); err != nil {
			return nil, false, err
		}
		out = append(out, o)
	}
	return out, true, rows.Err()
}

// dumpCounter reads a one-row counter table - the version, the removal epoch - or 0 when
// the graph has none yet. col is a column name of this package's, never input.
func (s *Store) dumpCounter(ctx context.Context, tx *sql.Tx, ref, col string) (int64, error) {
	if ok, err := exists(ctx, tx, ref); err != nil || !ok {
		return 0, err
	}
	var v int64
	// #nosec G202 -- ref is two quoted identifiers built from a validated graph name, col a constant
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(max(`+col+`), 0) FROM `+ref).Scan(&v)
	return v, err
}
