package age

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// provenanceTable records who asserted each element of the graph (graph.OriginWriter):
// one row per element, source and scope, with when the source last asserted it. It lives
// in the graph's schema beside the parked edges, for the same reasons: drop_graph takes
// it with the graph, and creating it needs no privilege on `public`.
//
// An element is a node (kind 'n', a = id) or an edge (kind 'e', a = type, b = from,
// c = to). Nodes and edges are keyed apart rather than by one encoded string, because an
// id arriving through /ingest/events may contain any character a separator would use.
const provenanceTable = "_pg_provenance"

// removalsTable holds the graph's removal epoch (graph.RemovalEpocher): one row, moved by
// every prune and sweep that took something out, whichever replica ran it.
const removalsTable = "_pg_removals"

// legacySource names the origin every element present when provenance began is given:
// someone asserted it, nobody recorded who. Its scope is empty, so no sweep retracts it -
// only staleness pruning can take such an element.
const legacySource = ""

type elemKey struct{ kind, a, b, c string }

func nodeKey(id string) elemKey { return elemKey{kind: "n", a: id} }

func edgeKey(e ontology.Edge) elemKey {
	return elemKey{kind: "e", a: string(e.Type), b: e.From, c: e.To}
}

func (s *Store) provRef() string {
	return pq.QuoteIdentifier(s.graph) + "." + pq.QuoteIdentifier(provenanceTable)
}

func (s *Store) removalsRef() string {
	return pq.QuoteIdentifier(s.graph) + "." + pq.QuoteIdentifier(removalsTable)
}

// prepareProvenance creates the provenance and removal-epoch tables once per process,
// under the graph's write lock so replicas starting together do not race.
//
// The first time the provenance table is created in a graph, every element already there
// is given the legacy origin. Without it, an element written before provenance existed
// and asserted again afterwards by one complete source would look owned by that source
// alone, and a later snapshot of it would remove something another feed - one that has
// not been back since the upgrade - still reports.
func (s *Store) prepareProvenance(ctx context.Context) error {
	s.provMu.Lock()
	defer s.provMu.Unlock()
	if s.provReady {
		return nil
	}
	if err := s.preparePending(ctx); err != nil { // the backfill reads it
		return err
	}
	t, r, prefix := s.provRef(), s.removalsRef(), sanitizeIdent(s.graph+"_prov")
	nodeQ, err := s.cypherSQL(`MATCH (n) RETURN n.id`, `id agtype`, nil)
	if err != nil {
		return err
	}
	edgeQ, err := s.cypherSQL(`MATCH (a)-[e]->(b) RETURN type(e), a.id, b.id`, `etype agtype, src agtype, dst agtype`, nil)
	if err != nil {
		return err
	}
	err = s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := s.lockForWrite(ctx, tx); err != nil {
			return err
		}
		var existed sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, t).Scan(&existed); err != nil {
			return err
		}
		for _, q := range []string{
			`CREATE TABLE IF NOT EXISTS ` + t + ` (
				kind    text NOT NULL,
				a       text NOT NULL,
				b       text NOT NULL DEFAULT '',
				c       text NOT NULL DEFAULT '',
				source  text NOT NULL,
				scope   text NOT NULL DEFAULT '',
				seen_at timestamptz NOT NULL,
				PRIMARY KEY (kind, a, b, c, source, scope))`,
			`CREATE INDEX IF NOT EXISTS ` + pq.QuoteIdentifier(prefix+"_scope") + ` ON ` + t + ` (source, scope, seen_at)`,
			`CREATE INDEX IF NOT EXISTS ` + pq.QuoteIdentifier(prefix+"_seen") + ` ON ` + t + ` (seen_at)`,
			`CREATE TABLE IF NOT EXISTS ` + r + ` (epoch bigint NOT NULL)`,
			// #nosec G202 -- r is two quoted identifiers built from a validated graph name
			`INSERT INTO ` + r + ` (epoch) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM ` + r + `)`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("provenance table: %w", err)
			}
		}
		if existed.Valid {
			return nil
		}
		// First time in this graph: everything already here predates provenance.
		var legacy []elemKey
		rows, err := tx.QueryContext(ctx, nodeQ.sql, nodeQ.args()...)
		if err != nil {
			return fmt.Errorf("provenance backfill: %w", err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			legacy = append(legacy, nodeKey(agString(id)))
		}
		rows.Close()
		erows, err := tx.QueryContext(ctx, edgeQ.sql, edgeQ.args()...)
		if err != nil {
			return fmt.Errorf("provenance backfill: %w", err)
		}
		for erows.Next() {
			var typ, from, to string
			if err := erows.Scan(&typ, &from, &to); err != nil {
				erows.Close()
				return err
			}
			legacy = append(legacy, elemKey{kind: "e", a: agString(typ), b: agString(from), c: agString(to)})
		}
		erows.Close()
		// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
		prows, err := tx.QueryContext(ctx, `SELECT edge_type, from_id, to_id FROM `+s.pendingRef())
		if err != nil {
			return fmt.Errorf("provenance backfill: %w", err)
		}
		for prows.Next() {
			k := elemKey{kind: "e"}
			if err := prows.Scan(&k.a, &k.b, &k.c); err != nil {
				prows.Close()
				return err
			}
			legacy = append(legacy, k)
		}
		prows.Close()
		return s.insertOrigins(ctx, tx, legacy, graph.Origin{Source: legacySource, Seen: time.Now()})
	})
	if err == nil {
		s.provReady = true
	}
	return err
}

// recordOrigins records o on every node and edge of a write.
func (s *Store) recordOrigins(ctx context.Context, tx *sql.Tx, o graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	keys := make([]elemKey, 0, len(nodes)+len(edges))
	for _, n := range nodes {
		keys = append(keys, nodeKey(n.ID))
	}
	for _, e := range edges {
		keys = append(keys, edgeKey(e))
	}
	return s.insertOrigins(ctx, tx, keys, o)
}

// insertOrigins writes one provenance row per key, keeping the latest time on conflict.
// Keys are deduplicated first: ON CONFLICT DO UPDATE refuses to touch one row twice in a
// statement, and an event may list the same node twice.
func (s *Store) insertOrigins(ctx context.Context, tx *sql.Tx, keys []elemKey, o graph.Origin) error {
	if len(keys) == 0 {
		return nil
	}
	seen := make(map[elemKey]bool, len(keys))
	var kinds, as, bs, cs []string
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		kinds, as, bs, cs = append(kinds, k.kind), append(as, k.a), append(bs, k.b), append(cs, k.c)
	}
	t := s.provRef()
	// #nosec G202 -- t is two quoted identifiers built from a validated graph name
	_, err := tx.ExecContext(ctx, `INSERT INTO `+t+` (kind, a, b, c, source, scope, seen_at)
		SELECT u.kind, u.a, u.b, u.c, $5, $6, $7
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS u(kind, a, b, c)
		ON CONFLICT (kind, a, b, c, source, scope) DO UPDATE
		SET seen_at = GREATEST(`+t+`.seen_at, EXCLUDED.seen_at)`,
		pq.Array(kinds), pq.Array(as), pq.Array(bs), pq.Array(cs), o.Source, o.Scope, o.Seen)
	if err != nil {
		return fmt.Errorf("record origins: %w", err)
	}
	return nil
}

// forgetOrigins drops every provenance row of these elements - they left the graph by
// another way than a sweep. A no-op before the provenance table exists.
func (s *Store) forgetOrigins(ctx context.Context, tx *sql.Tx, keys []elemKey) error {
	if len(keys) == 0 {
		return nil
	}
	var exists sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, s.provRef()).Scan(&exists); err != nil || !exists.Valid {
		return err
	}
	var kinds, as, bs, cs []string
	for _, k := range keys {
		kinds, as, bs, cs = append(kinds, k.kind), append(as, k.a), append(bs, k.b), append(cs, k.c)
	}
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	_, err := tx.ExecContext(ctx, `DELETE FROM `+s.provRef()+` p
		USING unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS u(kind, a, b, c)
		WHERE p.kind = u.kind AND p.a = u.a AND p.b = u.b AND p.c = u.c`,
		pq.Array(kinds), pq.Array(as), pq.Array(bs), pq.Array(cs))
	return err
}

// bumpRemovals moves the removal epoch, in the transaction that removed something.
func (s *Store) bumpRemovals(ctx context.Context, tx *sql.Tx) error {
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	if _, err := tx.ExecContext(ctx, `UPDATE `+s.removalsRef()+` SET epoch = epoch + 1`); err != nil {
		return fmt.Errorf("removal epoch: %w", err)
	}
	return nil
}

// RemovalEpoch implements graph.RemovalEpocher. A graph nothing was ever removed from,
// or that predates the epoch, reads 0.
func (s *Store) RemovalEpoch(ctx context.Context) (int64, error) {
	var exists sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, s.removalsRef()).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists.Valid {
		return 0, nil
	}
	var epoch int64
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(max(epoch), 0) FROM `+s.removalsRef()).Scan(&epoch)
	return epoch, err
}

// Sweep implements graph.Sweeper, in one transaction under the graph's write lock: the
// origin is withdrawn, the elements it leaves unasserted are removed, and the edges other
// sources still assert that joined a removed node are parked.
func (s *Store) Sweep(ctx context.Context, source, scope string, taken time.Time) (graph.SweepStats, error) {
	if scope == "" {
		return graph.SweepStats{}, graph.ErrEmptyScope
	}
	if err := s.prepareProvenance(ctx); err != nil {
		return graph.SweepStats{}, err
	}
	if err := s.prepareVersion(ctx); err != nil {
		return graph.SweepStats{}, err
	}
	var stats graph.SweepStats
	err := s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := s.lockForWrite(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SET LOCAL enable_mergejoin = off`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `SET LOCAL enable_hashjoin = off`); err != nil {
			return err
		}
		t := s.provRef()
		// #nosec G202 -- t is two quoted identifiers built from a validated graph name
		rows, err := tx.QueryContext(ctx, `DELETE FROM `+t+` p
			WHERE p.source = $1 AND p.scope = $2 AND p.seen_at < $3
			AND NOT EXISTS (SELECT 1 FROM `+t+` o WHERE o.kind = p.kind AND o.a = p.a AND o.b = p.b AND o.c = p.c
				AND NOT (o.source = $1 AND o.scope = $2))
			RETURNING p.kind, p.a, p.b, p.c`, source, scope, taken)
		if err != nil {
			return fmt.Errorf("sweep: %w", err)
		}
		var nodes, edges []elemKey
		for rows.Next() {
			var k elemKey
			if err := rows.Scan(&k.kind, &k.a, &k.b, &k.c); err != nil {
				rows.Close()
				return err
			}
			if k.kind == "n" {
				nodes = append(nodes, k)
			} else {
				edges = append(edges, k)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// Rows of elements someone else still asserts: only this origin's claim goes.
		// #nosec G202 -- t is two quoted identifiers built from a validated graph name
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE source = $1 AND scope = $2 AND seen_at < $3`,
			source, scope, taken); err != nil {
			return fmt.Errorf("sweep: %w", err)
		}

		gone := make(map[elemKey]bool, len(edges))
		for _, k := range edges {
			gone[k] = true
		}
		n, err := s.removeEdges(ctx, tx, edges)
		if err != nil {
			return err
		}
		stats.Edges += n
		if err := s.removeNodes(ctx, tx, nodes, gone, &stats); err != nil {
			return err
		}
		if !stats.Removed() {
			return nil
		}
		if err := s.bumpRemovals(ctx, tx); err != nil {
			return err
		}
		return s.bumpVersion(ctx, tx)
	})
	if err != nil {
		return graph.SweepStats{}, err
	}
	return stats, nil
}

// The removals below are SQL, for the reason Prune's are: a Cypher DELETE scans the label
// table of every row it removes.

// edgeTypes lists the edge types this graph has a table for.
func (s *Store) edgeTypes(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT l.name FROM ag_catalog.ag_label l
		JOIN ag_catalog.ag_graph g ON l.graph = g.graphid WHERE g.name = $1 AND l.kind = 'e'`, s.graph)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[name] = true
	}
	return out, rows.Err()
}

// removeEdges deletes these edges, from the graph and from the parked edges, and reports
// how many copies it removed: one for each edge it found in the graph, one for each it
// found parked.
func (s *Store) removeEdges(ctx context.Context, tx *sql.Tx, keys []elemKey) (int, error) {
	var valid []elemKey
	var ids []string
	for _, k := range keys {
		if ontology.IsValidEdgeType(ontology.EdgeType(k.a)) { // only valid edges are ever written
			valid = append(valid, k)
			ids = append(ids, k.b, k.c)
		}
	}
	if len(valid) == 0 {
		return 0, nil
	}
	tables, err := s.edgeTypes(ctx, tx)
	if err != nil {
		return 0, fmt.Errorf("sweep edges: %w", err)
	}
	ends, err := s.vertexIDs(ctx, tx, ids)
	if err != nil {
		return 0, fmt.Errorf("sweep edges: %w", err)
	}
	byType := map[string][]int{}
	var order []string
	for i, k := range valid {
		if _, seen := byType[k.a]; !seen {
			order = append(order, k.a)
		}
		byType[k.a] = append(byType[k.a], i)
	}
	removed := 0
	for _, typ := range order {
		if !tables[typ] {
			continue // no edge of this type was ever written
		}
		var from, to []string
		var which []int // the key each pair is for
		for _, i := range byType[typ] {
			for _, a := range ends[valid[i].b] {
				for _, b := range ends[valid[i].c] {
					from, to, which = append(from, a), append(to, b), append(which, i)
				}
			}
		}
		if len(from) == 0 {
			continue
		}
		// #nosec G201 G202 -- the table is two quoted identifiers: a validated graph name and an ontology edge type
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`DELETE FROM %s t
			USING unnest($1::text[], $2::text[]) WITH ORDINALITY AS u(s, e, i)
			WHERE t.start_id = u.s::graphid AND t.end_id = u.e::graphid RETURNING u.i`, s.labelRef(typ)),
			pq.Array(from), pq.Array(to))
		if err != nil {
			return 0, fmt.Errorf("sweep edges: %w", err)
		}
		found := map[int]bool{}
		for rows.Next() {
			var i int
			if err := rows.Scan(&i); err != nil {
				rows.Close()
				return 0, err
			}
			found[which[i-1]] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		removed += len(found)
	}
	types, froms, tos := make([]string, len(valid)), make([]string, len(valid)), make([]string, len(valid))
	for i, k := range valid {
		types[i], froms[i], tos[i] = k.a, k.b, k.c
	}
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	res, err := tx.ExecContext(ctx, `DELETE FROM `+s.pendingRef()+` p
		USING unnest($1::text[], $2::text[], $3::text[]) AS u(t, f, o)
		WHERE p.edge_type = u.t AND p.from_id = u.f AND p.to_id = u.o`,
		pq.Array(types), pq.Array(froms), pq.Array(tos))
	if err != nil {
		return 0, fmt.Errorf("sweep parked edges: %w", err)
	}
	parked, _ := res.RowsAffected() // one row per edge at most: the table's key
	return removed + int(parked), nil
}

// removeNodes deletes these nodes. Their edges go with them; each one another origin
// still asserts is parked instead, to land again if the node comes back.
func (s *Store) removeNodes(ctx context.Context, tx *sql.Tx, keys []elemKey, gone map[elemKey]bool, stats *graph.SweepStats) error {
	if len(keys) == 0 {
		return nil
	}
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.a
	}
	found, err := s.vertexIDs(ctx, tx, ids)
	if err != nil {
		return fmt.Errorf("sweep nodes: %w", err)
	}
	var gids []string
	for _, id := range ids {
		if g := found[id]; len(g) > 0 {
			stats.Nodes++
			gids = append(gids, g...)
		}
	}
	if len(gids) == 0 {
		return nil
	}
	vertices, edges := s.labelRef("_ag_label_vertex"), s.labelRef("_ag_label_edge")
	touching := `e.start_id = ANY($1::text[]::graphid[]) OR e.end_id = ANY($1::text[]::graphid[])`
	// #nosec G202 -- the table references are quoted identifiers built from a validated graph name
	rows, err := tx.QueryContext(ctx, `SELECT l.name::text,
			agtype_access_operator(x.properties, '"id"'::agtype)::text,
			agtype_access_operator(y.properties, '"id"'::agtype)::text, e.properties::text
		FROM `+edges+` e
		JOIN ag_catalog.ag_label l ON l.relation = e.tableoid::regclass
		JOIN `+vertices+` x ON x.id = e.start_id
		JOIN `+vertices+` y ON y.id = e.end_id
		WHERE `+touching, pq.Array(gids))
	if err != nil {
		return fmt.Errorf("sweep node edges: %w", err)
	}
	var incident []ontology.Edge
	for rows.Next() {
		var typ, from, to, props string
		if err := rows.Scan(&typ, &from, &to, &props); err != nil {
			rows.Close()
			return err
		}
		p, rest := edgeProps(props)
		incident = append(incident, ontology.Edge{Type: ontology.EdgeType(typ),
			From: agString(from), To: agString(to), ExploitProbability: p, Properties: rest})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	sort.Slice(incident, func(i, j int) bool {
		a, b := incident[i], incident[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.From != b.From {
			return a.From < b.From
		}
		return a.To < b.To
	})
	for _, e := range incident {
		k := edgeKey(e)
		if gone[k] {
			continue
		}
		gone[k] = true
		var asserted bool
		// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+s.provRef()+`
			WHERE kind = 'e' AND a = $1 AND b = $2 AND c = $3)`, k.a, k.b, k.c).Scan(&asserted); err != nil {
			return err
		}
		if !asserted {
			stats.Edges++
			continue
		}
		if err := s.parkEdge(ctx, tx, e, nil); err != nil {
			return err
		}
		stats.Parked++
	}
	// #nosec G202 -- as above
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+edges+` e WHERE `+touching, pq.Array(gids)); err != nil {
		return fmt.Errorf("sweep node edges: %w", err)
	}
	// #nosec G202 -- as above
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+vertices+` v WHERE v.id = ANY($1::text[]::graphid[])`, pq.Array(gids)); err != nil {
		return fmt.Errorf("sweep nodes: %w", err)
	}
	return nil
}
