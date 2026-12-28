package relational

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Prune implements graph.Pruner: it removes the nodes and edges last seen before the cutoff,
// and the edges of a node it removes, under the graph's write lock - a prune never
// interleaves with a write that lands an edge on a node it is removing. Elements never
// stamped are kept. Every edge removed is counted, as the memory store counts them.
func (s *Store) Prune(ctx context.Context, before time.Time) (graph.PruneStats, error) {
	var stats graph.PruneStats
	err := s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		// An assertion nobody repeated within the TTL is as stale as the element it named.
		claims, err := s.unclaimed(ctx, tx, `p.seen_at < $1`, `o.seen_at < $1`, before)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.sql(`DELETE FROM {g}.origins WHERE seen_at < $1`), before); err != nil {
			return fmt.Errorf("prune origins: %w", err)
		}
		cutoff := before.Unix()
		rows, err := tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.edges e
			WHERE e.last_seen < $1
				OR e.src IN (SELECT id FROM {g}.nodes WHERE last_seen < $1)
				OR e.dst IN (SELECT id FROM {g}.nodes WHERE last_seen < $1)
			RETURNING e.type, e.src, e.dst`), cutoff)
		if err != nil {
			return fmt.Errorf("prune edges: %w", err)
		}
		gone, err := scanKeys(rows, "e")
		if err != nil {
			return err
		}
		stats.Edges = len(gone)
		rows, err = tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.nodes WHERE last_seen < $1 RETURNING id`), cutoff)
		if err != nil {
			return fmt.Errorf("prune nodes: %w", err)
		}
		nodes, err := scanKeys(rows, "n")
		if err != nil {
			return err
		}
		stats.Nodes = len(nodes)
		if err := s.forgetOrigins(ctx, tx, append(gone, nodes...)); err != nil {
			return err
		}
		if stats.Claims, err = s.withdraw(ctx, tx, claims); err != nil || !stats.Removed() {
			return err
		}
		return s.bump(ctx, tx, true)
	})
	if err != nil {
		return graph.PruneStats{}, err
	}
	return stats, nil
}

// scanKeys reads the elements a DELETE returned: (type, src, dst) for edges, (id) for nodes.
func scanKeys(rows *sql.Rows, kind string) ([]elemKey, error) {
	defer rows.Close()
	var out []elemKey
	for rows.Next() {
		k := elemKey{kind: kind}
		var err error
		if kind == "n" {
			err = rows.Scan(&k.a)
		} else {
			err = rows.Scan(&k.a, &k.b, &k.c)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Sweep implements graph.Sweeper, in one transaction under the graph's write lock: the
// origin is withdrawn, the elements nobody asserts any more are removed, and the edges
// another source still asserts that joined a removed node are parked until it comes back.
func (s *Store) Sweep(ctx context.Context, source, scope string, taken time.Time) (graph.SweepStats, error) {
	if scope == "" {
		return graph.SweepStats{}, graph.ErrEmptyScope
	}
	var stats graph.SweepStats
	scopes := pq.Array(graph.SweptScopes(scope))
	err := s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		claims, err := s.unclaimed(ctx, tx, `p.source = $1 AND p.scope = ANY($2) AND p.seen_at < $3`,
			`o.source = $1 AND o.scope = ANY($2) AND o.seen_at < $3`, source, scopes, taken)
		if err != nil {
			return err
		}
		// The elements this origin alone asserted, and asserted before the snapshot was
		// taken: the snapshot left them out. One the scope's partial reads asserted too is
		// listed twice, which the removals below do not mind.
		rows, err := tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.origins p
			WHERE p.source = $1 AND p.scope = ANY($2) AND p.seen_at < $3 AND p.kind IN ('n', 'e')
			AND NOT EXISTS (SELECT 1 FROM {g}.origins o WHERE o.kind = p.kind AND o.a = p.a AND o.b = p.b AND o.c = p.c
				AND NOT (o.source = $1 AND o.scope = ANY($2) AND o.seen_at < $3))
			RETURNING p.kind, p.a, p.b, p.c`), source, scopes, taken)
		if err != nil {
			return fmt.Errorf("sweep: %w", err)
		}
		var nodes, edges []string // node ids; edge keys as type, src, dst triples
		for rows.Next() {
			var k elemKey
			if err := rows.Scan(&k.kind, &k.a, &k.b, &k.c); err != nil {
				rows.Close()
				return err
			}
			if k.kind == "n" {
				nodes = append(nodes, k.a)
			} else {
				edges = append(edges, k.a, k.b, k.c)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// The elements someone else still asserts lose this origin's claim, and stay.
		if _, err := tx.ExecContext(ctx, s.sql(`DELETE FROM {g}.origins WHERE source = $1 AND scope = ANY($2) AND seen_at < $3`),
			source, scopes, taken); err != nil {
			return fmt.Errorf("sweep: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.sql(`INSERT INTO {g}.origins (kind, a, source, scope, seen_at) VALUES ($1, '', $2, $3, $4)
			ON CONFLICT (kind, a, b, c, source, scope) DO UPDATE SET seen_at = GREATEST({g}.origins.seen_at, EXCLUDED.seen_at)`),
			sweptKind, source, scope, taken); err != nil {
			return fmt.Errorf("sweep: %w", err)
		}

		n, err := s.removeEdges(ctx, tx, edges)
		if err != nil {
			return err
		}
		stats.Edges += n
		if err := s.removeNodes(ctx, tx, nodes, &stats); err != nil {
			return err
		}
		if stats.Claims, err = s.withdraw(ctx, tx, claims); err != nil || !stats.Removed() {
			return err
		}
		return s.bump(ctx, tx, true)
	})
	if err != nil {
		return graph.SweepStats{}, err
	}
	return stats, nil
}

// unclaimed lists the claims (graph.ClaimKeys) that no origin upholds any more once the ones
// that match are gone, by node id: p are the origins that go, o the same condition on any other.
func (s *Store) unclaimed(ctx context.Context, tx *sql.Tx, p, o string, args ...any) (map[string][]string, error) {
	rows, err := tx.QueryContext(ctx, s.sql(`SELECT DISTINCT p.a, p.b FROM {g}.origins p WHERE p.kind = 'c' AND `+p+`
		AND NOT EXISTS (SELECT 1 FROM {g}.origins o WHERE o.kind = 'c' AND o.a = p.a AND o.b = p.b AND NOT (`+o+`))`), args...)
	if err != nil {
		return nil, fmt.Errorf("read claims: %w", err)
	}
	defer rows.Close()
	claims := map[string][]string{}
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		claims[id] = append(claims[id], key)
	}
	return claims, rows.Err()
}

// withdraw takes claims off the nodes that are still there, by node id, and returns how many it
// took. Their origins are gone already.
func (s *Store) withdraw(ctx context.Context, tx *sql.Tx, claims map[string][]string) (int, error) {
	if len(claims) == 0 {
		return 0, nil
	}
	nodes, err := s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes WHERE id = ANY($1)`,
		pq.Array(slices.Collect(maps.Keys(claims))))
	if err != nil {
		return 0, err
	}
	taken := 0
	for i, n := range nodes {
		changes, of := graph.Withdraw(n.Properties, claims[n.ID])
		nodes[i].Properties = changes
		taken += of
	}
	_, err = s.amend(ctx, tx, nodes, nil)
	return taken, err
}

// removeEdges removes these edges - flattened (type, src, dst) triples - from the graph and
// from the parking lot, and returns how many it removed.
func (s *Store) removeEdges(ctx context.Context, tx *sql.Tx, triples []string) (int, error) {
	if len(triples) == 0 {
		return 0, nil
	}
	types, srcs, dsts := make([]string, 0, len(triples)/3), make([]string, 0, len(triples)/3), make([]string, 0, len(triples)/3)
	for i := 0; i+2 < len(triples); i += 3 {
		types, srcs, dsts = append(types, triples[i]), append(srcs, triples[i+1]), append(dsts, triples[i+2])
	}
	removed := 0
	for _, q := range []string{
		`DELETE FROM {g}.edges e USING unnest($1::text[], $2::text[], $3::text[]) AS u(type, src, dst)
			WHERE e.src = u.src AND e.type = u.type AND e.dst = u.dst`,
		`DELETE FROM {g}.pending_edges e USING unnest($1::text[], $2::text[], $3::text[]) AS u(type, src, dst)
			WHERE e.src = u.src AND e.type = u.type AND e.dst = u.dst`,
	} {
		res, err := tx.ExecContext(ctx, s.sql(q), pq.Array(types), pq.Array(srcs), pq.Array(dsts))
		if err != nil {
			return 0, fmt.Errorf("sweep edges: %w", err)
		}
		n, _ := res.RowsAffected() // one row per edge at most: the tables' key
		removed += int(n)
	}
	return removed, nil
}

// removeNodes removes these nodes with their edges. An edge another origin still asserts is
// parked rather than lost: it lands again if the node comes back.
func (s *Store) removeNodes(ctx context.Context, tx *sql.Tx, ids []string, stats *graph.SweepStats) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.edges e WHERE e.src = ANY($1) OR e.dst = ANY($1)
		RETURNING e.src, e.type, e.dst, e.p, e.props, e.last_seen,
			EXISTS (SELECT 1 FROM {g}.origins o WHERE o.kind = 'e' AND o.a = e.type AND o.b = e.src AND o.c = e.dst)`),
		pq.Array(ids))
	if err != nil {
		return fmt.Errorf("sweep node edges: %w", err)
	}
	var waiting []edgeCopy
	for rows.Next() {
		var e ontology.Edge
		var raw []byte
		var seen sql.NullInt64
		var asserted bool
		if err := rows.Scan(&e.From, &e.Type, &e.To, &e.ExploitProbability, &raw, &seen, &asserted); err != nil {
			rows.Close()
			return err
		}
		if !asserted {
			stats.Edges++
			continue
		}
		e.Properties = map[string]any{}
		if err := json.Unmarshal(raw, &e.Properties); err != nil {
			rows.Close()
			return fmt.Errorf("sweep node edges: %w", err)
		}
		if seen.Valid {
			e.Properties[ontology.PropLastSeen] = seen.Int64
		}
		waiting = append(waiting, edgeCopy{edge: e})
		stats.Parked++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := s.park(ctx, tx, waiting); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, s.sql(`DELETE FROM {g}.nodes WHERE id = ANY($1)`), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("sweep nodes: %w", err)
	}
	n, _ := res.RowsAffected()
	stats.Nodes += int(n)
	return nil
}
