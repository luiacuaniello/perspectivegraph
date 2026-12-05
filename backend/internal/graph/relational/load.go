package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Holds reports whether the graph kept in schema has a node: whether there is a graph there
// to lose. A schema that is not there, or that has no graph's tables, holds nothing.
func Holds(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	s, err := New(db, schema)
	if err != nil {
		return false, err
	}
	var table sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, s.schema+".nodes").Scan(&table); err != nil {
		return false, err
	}
	if !table.Valid {
		return false, nil
	}
	var found bool
	err = db.QueryRowContext(ctx, s.sql(`SELECT EXISTS (SELECT 1 FROM {g}.nodes)`)).Scan(&found)
	return found, err
}

// errNotCommitted ends a Load that was asked to check and not to keep: the transaction
// rolls back.
var errNotCommitted = errors.New("not committed")

// loadChunk is how many rows one statement of a Load writes.
const loadChunk = 5000

// Load writes a whole graph - another store's Dump - into this one, which must hold
// nothing yet, in one transaction under the graph's write lock: the tables are created in
// it if they are not there, and every row goes in as it was dumped, merging nothing. Before
// the transaction commits, what it wrote is read back and handed to check. An error from
// check, or commit false, rolls everything back - the tables too - so a Load leaves the
// whole graph or nothing at all.
//
// The version and the removal epoch are set past both the dump's and this graph's own, so
// that whoever read either graph before sees a different one now.
func (s *Store) Load(ctx context.Context, d graph.Dump, check func(graph.Dump) error, commit bool) error {
	err := s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := s.create(ctx, tx); err != nil {
			return err
		}
		var rows, version, epoch int64
		if err := tx.QueryRowContext(ctx, s.sql(`SELECT
				(SELECT count(*) FROM {g}.nodes) + (SELECT count(*) FROM {g}.edges)
				+ (SELECT count(*) FROM {g}.pending_edges) + (SELECT count(*) FROM {g}.origins),
				version, removal_epoch FROM {g}.state`)).Scan(&rows, &version, &epoch); err != nil {
			return err
		}
		if rows > 0 {
			return fmt.Errorf("relational: %s already holds a graph (%d rows): a copy goes into an empty one only", s.name, rows)
		}
		if err := s.loadNodes(ctx, tx, d.Nodes); err != nil {
			return err
		}
		if err := s.loadEdges(ctx, tx, d.Edges); err != nil {
			return err
		}
		if err := s.loadParked(ctx, tx, d.Parked); err != nil {
			return err
		}
		if err := s.loadOrigins(ctx, tx, d.Origins); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.sql(`UPDATE {g}.state SET version = $1, removal_epoch = $2`),
			max(version, d.Version)+1, max(epoch, d.RemovalEpoch)+1); err != nil {
			return fmt.Errorf("graph version: %w", err)
		}
		back, err := s.dump(ctx, tx)
		if err != nil {
			return err
		}
		if err := check(back); err != nil {
			return err
		}
		if !commit {
			return errNotCommitted
		}
		return nil
	})
	if errors.Is(err, errNotCommitted) {
		return nil
	}
	return err
}

// splitStamp takes last_seen out of a property map - the tables keep it in a column - and
// returns the rest, never nil: the column is NOT NULL. A last_seen that is not a number
// stays among the properties, where it was read from.
func splitStamp(props map[string]any) (map[string]any, *int64) {
	out := make(map[string]any, len(props))
	var stamp *int64
	for k, v := range props {
		if k == ontology.PropLastSeen {
			if ls, ok := stampOf(v); ok {
				stamp = &ls
				continue
			}
		}
		out[k] = v
	}
	return out, stamp
}

// insert writes rows, loadChunk at a time, with a statement that reads them from $1 as a
// JSON array.
func insert[T any](ctx context.Context, tx *sql.Tx, q string, rows []T) error {
	for start := 0; start < len(rows); start += loadChunk {
		raw, err := json.Marshal(rows[start:min(start+loadChunk, len(rows))])
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, q, string(raw)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) loadNodes(ctx context.Context, tx *sql.Tx, nodes []ontology.Node) error {
	type row struct {
		ID       string         `json:"id"`
		Label    string         `json:"label"`
		Name     string         `json:"name"`
		Props    map[string]any `json:"props"`
		LastSeen *int64         `json:"last_seen"`
	}
	rows := make([]row, len(nodes))
	for i, n := range nodes {
		props, stamp := splitStamp(n.Properties)
		rows[i] = row{ID: n.ID, Label: string(n.Label), Name: n.Name, Props: props, LastSeen: stamp}
	}
	if err := insert(ctx, tx, s.sql(`INSERT INTO {g}.nodes (id, label, name, props, last_seen)
		SELECT id, label, name, props, last_seen
		FROM jsonb_to_recordset($1::jsonb) AS i(id text, label text, name text, props jsonb, last_seen bigint)`), rows); err != nil {
		return fmt.Errorf("load nodes: %w", err)
	}
	return nil
}

func (s *Store) loadEdges(ctx context.Context, tx *sql.Tx, edges []ontology.Edge) error {
	type row struct {
		Src      string         `json:"src"`
		Type     string         `json:"type"`
		Dst      string         `json:"dst"`
		P        float64        `json:"p"`
		Props    map[string]any `json:"props"`
		LastSeen *int64         `json:"last_seen"`
	}
	rows := make([]row, len(edges))
	for i, e := range edges {
		props, stamp := splitStamp(e.Properties)
		rows[i] = row{Src: e.From, Type: string(e.Type), Dst: e.To, P: e.ExploitProbability, Props: props, LastSeen: stamp}
	}
	if err := insert(ctx, tx, s.sql(`INSERT INTO {g}.edges (src, type, dst, p, props, last_seen)
		SELECT src, type, dst, p, props, last_seen
		FROM jsonb_to_recordset($1::jsonb) AS i(src text, type text, dst text, p float8, props jsonb, last_seen bigint)`), rows); err != nil {
		return fmt.Errorf("load edges: %w", err)
	}
	return nil
}

// loadParked writes the parked edges with every property they were parked with, last_seen
// included, as park does.
func (s *Store) loadParked(ctx context.Context, tx *sql.Tx, parked []graph.ParkedEdge) error {
	type row struct {
		Src      string         `json:"src"`
		Type     string         `json:"type"`
		Dst      string         `json:"dst"`
		P        float64        `json:"p"`
		Props    map[string]any `json:"props"`
		ParkedAt time.Time      `json:"parked_at"`
	}
	rows := make([]row, len(parked))
	for i, pe := range parked {
		props := pe.Edge.Properties
		if props == nil {
			props = map[string]any{}
		}
		rows[i] = row{Src: pe.Edge.From, Type: string(pe.Edge.Type), Dst: pe.Edge.To, P: pe.Edge.ExploitProbability, Props: props, ParkedAt: pe.ParkedAt}
	}
	if err := insert(ctx, tx, s.sql(`INSERT INTO {g}.pending_edges (src, type, dst, p, props, parked_at)
		SELECT src, type, dst, p, props, parked_at
		FROM jsonb_to_recordset($1::jsonb) AS i(src text, type text, dst text, p float8, props jsonb, parked_at timestamptz)`), rows); err != nil {
		return fmt.Errorf("load parked edges: %w", err)
	}
	return nil
}

func (s *Store) loadOrigins(ctx context.Context, tx *sql.Tx, origins []graph.OriginRecord) error {
	type row struct {
		Kind   string    `json:"kind"`
		A      string    `json:"a"`
		B      string    `json:"b"`
		C      string    `json:"c"`
		Source string    `json:"source"`
		Scope  string    `json:"scope"`
		Seen   time.Time `json:"seen_at"`
	}
	rows := make([]row, len(origins))
	for i, o := range origins {
		rows[i] = row{Kind: o.Kind, A: o.A, B: o.B, C: o.C, Source: o.Source, Scope: o.Scope, Seen: o.Seen}
	}
	if err := insert(ctx, tx, s.sql(`INSERT INTO {g}.origins (kind, a, b, c, source, scope, seen_at)
		SELECT kind, a, b, c, source, scope, seen_at
		FROM jsonb_to_recordset($1::jsonb) AS i(kind text, a text, b text, c text, source text, scope text, seen_at timestamptz)`), rows); err != nil {
		return fmt.Errorf("load origins: %w", err)
	}
	return nil
}

// dump reads the whole graph back, in the caller's transaction.
func (s *Store) dump(ctx context.Context, tx *sql.Tx) (graph.Dump, error) {
	d := graph.Dump{Provenance: true}
	var err error
	if d.Nodes, err = s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes`); err != nil {
		return d, err
	}
	if d.Edges, err = s.edges(ctx, tx, `SELECT src, type, dst, p, props, last_seen FROM {g}.edges`); err != nil {
		return d, err
	}
	rows, err := tx.QueryContext(ctx, s.sql(`SELECT src, type, dst, p, props, parked_at FROM {g}.pending_edges`))
	if err != nil {
		return d, err
	}
	for rows.Next() {
		var pe graph.ParkedEdge
		var raw []byte
		if err := rows.Scan(&pe.Edge.From, &pe.Edge.Type, &pe.Edge.To, &pe.Edge.ExploitProbability, &raw, &pe.ParkedAt); err != nil {
			rows.Close()
			return d, err
		}
		pe.Edge.Properties = parkedProps(raw)
		d.Parked = append(d.Parked, pe)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return d, err
	}
	orows, err := tx.QueryContext(ctx, s.sql(`SELECT kind, a, b, c, source, scope, seen_at FROM {g}.origins`))
	if err != nil {
		return d, err
	}
	for orows.Next() {
		var o graph.OriginRecord
		if err := orows.Scan(&o.Kind, &o.A, &o.B, &o.C, &o.Source, &o.Scope, &o.Seen); err != nil {
			orows.Close()
			return d, err
		}
		d.Origins = append(d.Origins, o)
	}
	orows.Close()
	if err := orows.Err(); err != nil {
		return d, err
	}
	err = tx.QueryRowContext(ctx, s.sql(`SELECT version, removal_epoch FROM {g}.state`)).Scan(&d.Version, &d.RemovalEpoch)
	return d, err
}
