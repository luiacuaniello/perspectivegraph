// Package relational is a graph.Store on plain PostgreSQL tables: a row per node and a row
// per edge, keyed by the ids the ontology gives them. None of Apache AGE's machinery is
// needed - no extension, no agtype, no table per label, no Cypher - so it runs on any
// PostgreSQL, a managed one included.
//
// It is the store GRAPH_STORE=tables runs on (docs/adr/0001-graph-storage.md), and auto
// unless Apache AGE holds the install's graphs. It passes the same contract tests as the AGE store
// and runs the same benchmark (make bench-storage), and `perspectivegraph copy-graph` fills
// it from an AGE graph (Load). It does not find paths in the database (graph.PathStore,
// ANALYZER_DB_PATHS): the in-process path finder, the default, is the one that runs.
//
// A graph is a schema: its nodes, its edges, the edges parked until an endpoint arrives,
// who asserted what (graph.Sweeper), and a row holding the graph's version and removal
// epoch. Writers take the graph's write lock, as on AGE: without it, an edge one writer
// parks could miss the node another writes at the same moment. Readers take none: a
// snapshot reads both tables in one REPEATABLE READ transaction, so it never sees half a
// write.
//
// What it stores is what it was given. A list or a map property comes back as a list or a
// map - AGE gives it back as the JSON text it stored - and a node written again under
// another label changes label, where AGE keeps one vertex per label. Numbers come back as
// float64, as from AGE, and last_seen as the int64 it was written as.
package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// lockClass namespaces a graph's write lock in the two-key advisory lock space, which
// PostgreSQL keeps apart from the one-bigint keys. It is outside the range the leader
// leases derive their classes from, and it is not the AGE store's class, so a relational
// graph and an AGE graph of the same name never wait on each other. It spells "PGRL".
const lockClass = 0x5047524C

// schemaRe is what a graph's schema name must match before it is written into a statement.
var schemaRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Store is one graph: the tables of one schema.
type Store struct {
	db     *sql.DB
	name   string // the schema, as given: the write lock's key
	schema string // the schema, quoted: what statements are written with

	// stampRefresh is how stale a stored last_seen may be before a write that changes
	// nothing else rewrites it (SetStampRefresh); 0 rewrites it on every write.
	stampRefresh atomic.Int64
}

// MaxSchemaLen is the longest name PostgreSQL keeps whole. A longer one it cuts short
// without an error, and two tenants whose names differ only past the cut would share one
// graph: New refuses it, so no graph of this store is ever kept under one.
const MaxSchemaLen = 63

// Open returns the graph kept in schema, and creates its tables if they are not there yet.
// The pool is the caller's: Close leaves it open.
func Open(ctx context.Context, db *sql.DB, schema string) (*Store, error) {
	s, err := New(db, schema)
	if err != nil {
		return nil, err
	}
	if err := s.write(ctx, s.create); err != nil {
		return nil, fmt.Errorf("relational: graph %s: %w", schema, err)
	}
	return s, nil
}

// New returns the graph kept in schema without touching the database: Load creates its
// tables in the transaction that fills them.
func New(db *sql.DB, schema string) (*Store, error) {
	if !schemaRe.MatchString(schema) {
		return nil, fmt.Errorf("relational: invalid schema name %q", schema)
	}
	if len(schema) > MaxSchemaLen {
		return nil, fmt.Errorf("relational: schema name %q is longer than PostgreSQL's %d characters", schema, MaxSchemaLen)
	}
	return &Store{db: db, name: schema, schema: pq.QuoteIdentifier(schema)}, nil
}

// Name is the schema the graph is kept in.
func (s *Store) Name() string { return s.name }

// sql writes the graph's schema into a statement, where it says {g}. The schema is the one
// identifier a statement here is built with: checked by schemaRe and quoted. Values are
// never written into a statement; they are bound.
func (s *Store) sql(q string) string { return strings.ReplaceAll(q, "{g}", s.schema) }

// create makes the graph's tables, under the write lock, so that replicas opening a new
// graph at the same moment do not race to create them.
func (s *Store) create(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE SCHEMA IF NOT EXISTS {g}`,
		`CREATE TABLE IF NOT EXISTS {g}.nodes (
			id        text PRIMARY KEY,
			label     text NOT NULL,
			name      text NOT NULL DEFAULT '',
			props     jsonb NOT NULL DEFAULT '{}',
			last_seen bigint)`,
		`CREATE INDEX IF NOT EXISTS nodes_last_seen ON {g}.nodes (last_seen)`,
		// The key leads with the source end, so the edges leaving a node are found through
		// it; the edges reaching one have an index of their own. The ends are not foreign
		// keys: measured, checking them halved the edge write rate (25k edges/s against 58k
		// on the 25k-node benchmark graph), and the write lock already holds what they would
		// - an edge is written only once both its ends were found under it, and a node
		// removed only with its edges.
		`CREATE TABLE IF NOT EXISTS {g}.edges (
			src       text NOT NULL,
			type      text NOT NULL,
			dst       text NOT NULL,
			p         double precision NOT NULL,
			props     jsonb NOT NULL DEFAULT '{}',
			last_seen bigint,
			PRIMARY KEY (src, type, dst))`,
		`CREATE INDEX IF NOT EXISTS edges_dst ON {g}.edges (dst)`,
		`CREATE INDEX IF NOT EXISTS edges_last_seen ON {g}.edges (last_seen)`,
		// An edge waiting for an endpoint, with every property it was written with,
		// last_seen included.
		`CREATE TABLE IF NOT EXISTS {g}.pending_edges (
			src       text NOT NULL,
			type      text NOT NULL,
			dst       text NOT NULL,
			p         double precision NOT NULL,
			props     jsonb NOT NULL DEFAULT '{}',
			parked_at timestamptz NOT NULL DEFAULT now(),
			PRIMARY KEY (src, type, dst))`,
		`CREATE INDEX IF NOT EXISTS pending_edges_dst ON {g}.pending_edges (dst)`,
		`CREATE INDEX IF NOT EXISTS pending_edges_parked_at ON {g}.pending_edges (parked_at)`,
		// Who asserted each element: a node is (n, id), an edge (e, type, from, to) - the
		// AGE store's provenance table, column for column, so it can be copied across. And
		// when the last snapshot applied to a scope was taken: (s) and the scope alone.
		`CREATE TABLE IF NOT EXISTS {g}.origins (
			kind    text NOT NULL,
			a       text NOT NULL,
			b       text NOT NULL DEFAULT '',
			c       text NOT NULL DEFAULT '',
			source  text NOT NULL,
			scope   text NOT NULL DEFAULT '',
			seen_at timestamptz NOT NULL,
			PRIMARY KEY (kind, a, b, c, source, scope))`,
		`CREATE INDEX IF NOT EXISTS origins_scope ON {g}.origins (source, scope, seen_at)`,
		`CREATE INDEX IF NOT EXISTS origins_seen ON {g}.origins (seen_at)`,
		`CREATE TABLE IF NOT EXISTS {g}.state (
			one           boolean PRIMARY KEY DEFAULT true CHECK (one),
			version       bigint NOT NULL DEFAULT 0,
			removal_epoch bigint NOT NULL DEFAULT 0)`,
		`INSERT INTO {g}.state DEFAULT VALUES ON CONFLICT DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, s.sql(q)); err != nil {
			return err
		}
	}
	return nil
}

// write runs fn in a transaction that holds the graph's write lock.
func (s *Store) write(ctx context.Context, fn func(context.Context, *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// Every statement a write runs joins a list of keys to a table through its key, so a
	// nested loop over the index is always the right plan, and the planner does not see it:
	// with a few thousand keys against a large table it reads the whole table instead. On
	// the 100k-node graph that was 75 ms for each batch of 3,000 edges, and the cost of an
	// edge grew with the graph. The AGE store's writes have the same two settings.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2)),
		set_config('enable_mergejoin', 'off', true), set_config('enable_hashjoin', 'off', true)`, lockClass, s.name); err != nil {
		return fmt.Errorf("graph write lock: %w", err)
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// read runs fn in a read-only transaction over one snapshot of the database.
func (s *Store) read(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Ping reports whether the graph's tables can be read.
func (s *Store) Ping(ctx context.Context) error {
	var v int64
	return s.db.QueryRowContext(ctx, s.sql(`SELECT version FROM {g}.state`)).Scan(&v)
}

// Close does nothing: the pool is the caller's.
func (s *Store) Close() error { return nil }

// SetStampRefresh sets how stale a stored last_seen may be before an otherwise unchanged
// write rewrites it, as the AGE store's does (age.StampRefresh).
func (s *Store) SetStampRefresh(d time.Duration) {
	s.stampRefresh.Store(int64(max(d, 0)))
}

func (s *Store) refreshSeconds() int64 {
	return int64(time.Duration(s.stampRefresh.Load()) / time.Second)
}

// GraphVersion implements graph.SharedVersioner.
func (s *Store) GraphVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, s.sql(`SELECT version FROM {g}.state`)).Scan(&v)
	return v, err
}

// RemovalEpoch implements graph.RemovalEpocher.
func (s *Store) RemovalEpoch(ctx context.Context) (int64, error) {
	var v int64
	err := s.db.QueryRowContext(ctx, s.sql(`SELECT removal_epoch FROM {g}.state`)).Scan(&v)
	return v, err
}

// Snapshot returns the whole graph.
func (s *Store) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	var snap graph.Snapshot
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		if snap.Nodes, err = s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes`); err != nil {
			return err
		}
		graph.Settle(snap.Nodes)
		snap.Edges, err = s.edges(ctx, tx, `SELECT src, type, dst, p, props, last_seen FROM {g}.edges`)
		return err
	})
	return snap, err
}

// SnapshotSince implements graph.DeltaStore: the nodes and edges last seen at or after
// since, found through the last_seen indexes. Elements never stamped are left out, as
// they are by the other stores.
func (s *Store) SnapshotSince(ctx context.Context, since int64) (graph.Delta, error) {
	var d graph.Delta
	err := s.read(ctx, func(tx *sql.Tx) error {
		var err error
		if d.Nodes, err = s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes
			WHERE last_seen >= $1`, since); err != nil {
			return err
		}
		graph.Settle(d.Nodes)
		d.Edges, err = s.edges(ctx, tx, `SELECT src, type, dst, p, props, last_seen FROM {g}.edges
			WHERE last_seen >= $1`, since)
		return err
	})
	return d, err
}

func (s *Store) nodes(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]ontology.Node, error) {
	rows, err := tx.QueryContext(ctx, s.sql(q), args...)
	if err != nil {
		return nil, fmt.Errorf("read nodes: %w", err)
	}
	defer rows.Close()
	var out []ontology.Node
	for rows.Next() {
		var n ontology.Node
		var raw []byte
		var seen sql.NullInt64
		if err := rows.Scan(&n.ID, &n.Label, &n.Name, &raw, &seen); err != nil {
			return nil, err
		}
		n.Properties = readProps(raw, seen)
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) edges(ctx context.Context, tx *sql.Tx, q string, args ...any) ([]ontology.Edge, error) {
	rows, err := tx.QueryContext(ctx, s.sql(q), args...)
	if err != nil {
		return nil, fmt.Errorf("read edges: %w", err)
	}
	defer rows.Close()
	var out []ontology.Edge
	for rows.Next() {
		var e ontology.Edge
		var raw []byte
		var seen sql.NullInt64
		if err := rows.Scan(&e.From, &e.Type, &e.To, &e.ExploitProbability, &raw, &seen); err != nil {
			return nil, err
		}
		e.Properties = readProps(raw, seen)
		out = append(out, e)
	}
	return out, rows.Err()
}

// readProps reads a stored property map, with last_seen put back among the properties,
// where the rest of the engine reads it. Numbers are float64, as AGE gives them back; one
// too large for a float64 is kept as the json.Number it was written as, rather than taking
// the whole read down with it.
func readProps(raw []byte, seen sql.NullInt64) map[string]any {
	m := map[string]any{}
	if len(raw) > len("{}") {
		if err := json.Unmarshal(raw, &m); err != nil {
			m = map[string]any{}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			_ = dec.Decode(&m) // jsonb is valid JSON: with UseNumber it always decodes
		}
	}
	if seen.Valid {
		m[ontology.PropLastSeen] = seen.Int64
	}
	return m
}

// PendingEdges implements graph.EdgeParker: the edges still waiting for an endpoint,
// oldest first, and how many there are in all. A negative limit returns every one.
func (s *Store) PendingEdges(ctx context.Context, limit int) ([]ontology.Edge, int, error) {
	var out []ontology.Edge
	var total int
	err := s.read(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, s.sql(`SELECT count(*) FROM {g}.pending_edges`)).Scan(&total); err != nil {
			return err
		}
		if limit < 0 {
			limit = total
		}
		rows, err := tx.QueryContext(ctx, s.sql(`SELECT src, type, dst, p, props FROM {g}.pending_edges
			ORDER BY parked_at, src, dst, type LIMIT $1`), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e ontology.Edge
			var raw []byte
			if err := rows.Scan(&e.From, &e.Type, &e.To, &e.ExploitProbability, &raw); err != nil {
				return err
			}
			e.Properties = parkedProps(raw)
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, total, err
}

// parkedProps reads a parked edge's properties as it was written: numbers kept as written,
// so that landing it later writes what the feed sent.
func parkedProps(raw []byte) map[string]any {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || len(m) == 0 {
		return nil
	}
	return m
}

// bump moves the graph's version, and with removed its removal epoch too, in the
// transaction that changed the graph.
func (s *Store) bump(ctx context.Context, tx *sql.Tx, removed bool) error {
	q := `UPDATE {g}.state SET version = version + 1`
	if removed {
		q = `UPDATE {g}.state SET version = version + 1, removal_epoch = removal_epoch + 1`
	}
	if _, err := tx.ExecContext(ctx, s.sql(q)); err != nil {
		return fmt.Errorf("graph version: %w", err)
	}
	return nil
}

var (
	_ graph.Store           = (*Store)(nil)
	_ graph.BatchWriter     = (*Store)(nil)
	_ graph.OriginWriter    = (*Store)(nil)
	_ graph.EdgeParker      = (*Store)(nil)
	_ graph.DeltaStore      = (*Store)(nil)
	_ graph.Pruner          = (*Store)(nil)
	_ graph.Sweeper         = (*Store)(nil)
	_ graph.RemovalEpocher  = (*Store)(nil)
	_ graph.SharedVersioner = (*Store)(nil)
)
