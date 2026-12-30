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

// The write path, one transaction per batch under the graph's write lock: every node in one
// statement, then the edges - those parked for these nodes first, then the batch's own - in
// two, then the ones still waiting for an endpoint parked, in one.
//
// A row is written only if the write changes it. Whether it does is decided by the database,
// which compares the stored properties with what the write would leave there - jsonb
// compares numbers by value, 443 and 443.0 alike - so no stored value is ever read into Go
// and written back. As on AGE, a write that changes nothing but last_seen rewrites it only
// once the stored one is older than the stamp refresh, and leaves the graph's version where
// it was.

// UpsertNode writes one node. It does not land the edges parked for it: UpsertBatch does.
func (s *Store) UpsertNode(ctx context.Context, n ontology.Node) error {
	return s.upsertBatch(ctx, []ontology.Node{n}, nil, false, nil)
}

// UpsertEdge writes one edge, or returns an error wrapping graph.ErrEndpointsMissing when
// an end is not in the graph yet. It parks nothing.
func (s *Store) UpsertEdge(ctx context.Context, e ontology.Edge) error {
	return s.upsertBatch(ctx, nil, []ontology.Edge{e}, false, nil)
}

// UpsertBatch implements graph.BatchWriter and graph.EdgeParker: an edge whose end is not
// in the graph yet is parked, and the edges parked for the nodes written land.
func (s *Store) UpsertBatch(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) error {
	return s.upsertBatch(ctx, nodes, edges, true, nil)
}

// UpsertBatchFrom implements graph.OriginWriter.
func (s *Store) UpsertBatchFrom(ctx context.Context, o graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	return s.upsertBatch(ctx, nodes, edges, true, &o)
}

func (s *Store) upsertBatch(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge, park bool, origin *graph.Origin) error {
	writes, err := nodeWrites(nodes)
	if err != nil {
		return err
	}
	held := make([]edgeCopy, 0, len(edges))
	for _, e := range edges {
		c, err := copyOf(e, time.Time{})
		if err != nil {
			return err
		}
		held = append(held, c)
	}

	var waiting []ontology.Edge
	err = s.write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if origin != nil {
			late, swept, err := s.late(ctx, tx, *origin, nodes, edges)
			if err != nil || swept {
				return err
			}
			if writes, err = s.fill(ctx, tx, late, nodes, writes); err != nil {
				return err
			}
			held = slices.DeleteFunc(held, func(c edgeCopy) bool { return late[elemOf(c.edge)] })
		}
		changed, err := s.writeNodes(ctx, tx, writes)
		if err != nil {
			return err
		}
		all := held
		if park {
			// Edges parked for a node written above get their try first, so that this
			// batch's own copy of the same edge, being newer, is the one that stays.
			ids := make([]string, len(writes))
			for i, w := range writes {
				ids[i] = w.ID
			}
			parked, err := s.takeParked(ctx, tx, ids)
			if err != nil {
				return err
			}
			all = append(parked, held...)
		}
		left, edgesChanged, err := s.writeEdges(ctx, tx, all)
		if err != nil {
			return err
		}
		if park {
			if err := s.park(ctx, tx, left); err != nil {
				return err
			}
		} else {
			for _, c := range left {
				waiting = append(waiting, c.edge)
			}
		}
		if origin != nil {
			if err := s.recordOrigins(ctx, tx, *origin, nodes, edges); err != nil {
				return err
			}
		}
		if changed || edgesChanged {
			return s.bump(ctx, tx, false)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return graph.EndpointsMissing(waiting)
}

// bag is what one write does to an element's properties: the keys it sets, the keys it
// removes - the ones it sets to null, as Cypher's SET did - and last_seen, which is kept in
// a column of its own. A key is never both set and removed.
type bag struct {
	Props    map[string]any `json:"props"`
	Removes  []string       `json:"removes"`
	LastSeen *int64         `json:"last_seen"`
	removed  map[string]bool
}

func newBag() bag { return bag{Props: map[string]any{}, removed: map[string]bool{}} }

// add applies a write's properties over the bag: its keys win, a null removes one.
func (b *bag) add(props map[string]any) {
	for k, v := range props {
		if k == ontology.PropLastSeen {
			if ls, ok := stampOf(v); ok {
				b.LastSeen = &ls
				continue
			}
		}
		if v == nil {
			b.remove(k)
			continue
		}
		b.Props[k] = v
		delete(b.removed, k)
	}
}

func (b *bag) remove(k string) {
	delete(b.Props, k)
	b.removed[k] = true
}

// over applies another bag over this one, as a second write after the first.
func (b *bag) over(o bag) {
	for k, v := range o.Props {
		b.Props[k] = v
		delete(b.removed, k)
	}
	for k := range o.removed {
		b.remove(k)
	}
	if o.LastSeen != nil {
		b.LastSeen = o.LastSeen
	}
}

// seal lists the removed keys for the statement, in order - an empty list, never null:
// `props - NULL` is NULL.
func (b *bag) seal() { b.Removes = append([]string{}, slices.Sorted(maps.Keys(b.removed))...) }

// stampOf reads a last_seen value as graph.LastSeen does, and as the json.Number a parked
// edge's properties come back with.
func stampOf(v any) (int64, bool) {
	if n, ok := v.(json.Number); ok {
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		f, err := n.Float64()
		return int64(f), err == nil
	}
	return graph.LastSeen(map[string]any{ontology.PropLastSeen: v})
}

// ── nodes ────────────────────────────────────────────────────────────

// nodeWrite is one node of a batch, its copies merged in order: a later copy wins key by
// key, its label wins, and a name or a last_seen it leaves out is kept.
type nodeWrite struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Name  string `json:"name"`
	bag
}

func nodeWrites(nodes []ontology.Node) ([]*nodeWrite, error) {
	byID := make(map[string]*nodeWrite, len(nodes))
	var out []*nodeWrite
	for _, n := range nodes {
		if !ontology.IsValidLabel(n.Label) {
			return nil, fmt.Errorf("relational: refusing node %q with unknown label %q", n.ID, ontology.Truncate(string(n.Label)))
		}
		w := byID[n.ID]
		if w == nil {
			w = &nodeWrite{ID: n.ID, bag: newBag()}
			byID[n.ID] = w
			out = append(out, w)
		}
		w.Label = string(n.Label)
		if n.Name != "" {
			w.Name = n.Name
		}
		w.add(n.Properties)
	}
	for _, w := range out {
		w.seal()
	}
	return out, nil
}

// writeNodes writes the nodes that change and reports whether one changed what an analysis
// reads - anything but last_seen.
func (s *Store) writeNodes(ctx context.Context, tx *sql.Tx, writes []*nodeWrite) (bool, error) {
	if len(writes) == 0 {
		return false, nil
	}
	rows, err := json.Marshal(writes)
	if err != nil {
		return false, fmt.Errorf("relational: a node's properties: %w", err)
	}
	var modified int
	err = tx.QueryRowContext(ctx, s.sql(`WITH i AS (
			SELECT * FROM jsonb_to_recordset($1::jsonb)
				AS i(id text, label text, name text, props jsonb, removes text[], last_seen bigint)
		), c AS (
			SELECT i.id, i.label,
				CASE WHEN i.name <> '' THEN i.name ELSE coalesce(n.name, '') END AS name,
				(coalesce(n.props, '{}') || i.props) - i.removes AS props,
				coalesce(i.last_seen, n.last_seen) AS last_seen,
				n.id IS NULL OR n.label <> i.label OR (i.name <> '' AND i.name <> n.name)
					OR (n.props || i.props) - i.removes <> n.props AS modified,
				`+stampChanged("i", "n")+` AS stamp
			FROM i LEFT JOIN LATERAL (SELECT * FROM {g}.nodes x WHERE x.id = i.id) n ON true
		), w AS (
			INSERT INTO {g}.nodes (id, label, name, props, last_seen)
			SELECT id, label, name, props, last_seen FROM c WHERE modified OR stamp
			ON CONFLICT (id) DO UPDATE SET label = EXCLUDED.label, name = EXCLUDED.name,
				props = EXCLUDED.props, last_seen = EXCLUDED.last_seen
		)
		SELECT count(*) FILTER (WHERE modified) FROM c`), string(rows), s.refreshSeconds()).Scan(&modified)
	if err != nil {
		return false, fmt.Errorf("write nodes: %w", err)
	}
	return modified > 0, nil
}

// stampChanged is the condition under which a write that changes nothing else rewrites a
// stored last_seen: the write has one and the row has none, or the write's differs and the
// stored one is older than the stamp refresh ($2, in seconds; 0 rewrites any).
func stampChanged(in, row string) string {
	return in + `.last_seen IS NOT NULL AND ` + row + `.last_seen IS DISTINCT FROM ` + in + `.last_seen
		AND (` + row + `.last_seen IS NULL OR $2::bigint <= 0 OR ` + in + `.last_seen - ` + row + `.last_seen >= $2::bigint)`
}

// ── edges ────────────────────────────────────────────────────────────

// guessKeys are the properties an inferred edge carries and a stated one must not
// (graph.Inferred): a fact written over a guess removes them.
var guessKeys = []string{ontology.PropResolutionMethod, ontology.PropResolutionConfidence}

// edgeCopy is one edge to land: one of the batch's, or one taken off the parking lot.
type edgeCopy struct {
	edge     ontology.Edge
	parkedAt time.Time // zero for an edge of the batch
	p        float64   // clamped, as the AGE store keeps it
	bag      bag
	inferred bool
}

func copyOf(e ontology.Edge, parkedAt time.Time) (edgeCopy, error) {
	if !ontology.IsValidEdgeType(e.Type) {
		return edgeCopy{}, fmt.Errorf("relational: refusing edge with unknown type %q", ontology.Truncate(string(e.Type)))
	}
	b := newBag()
	b.add(e.Properties)
	return edgeCopy{edge: e, parkedAt: parkedAt, p: graph.ClampProbability(e.ExploitProbability), bag: b, inferred: graph.Inferred(e)}, nil
}

type edgeKey struct{ src, typ, dst string }

func keyOf(e ontology.Edge) edgeKey { return edgeKey{e.From, string(e.Type), e.To} }

// edgeWrite is what a batch does to one edge: its copies applied in order over the stored
// row, as the AGE store applies them (applyEdge there).
type edgeWrite struct {
	Src  string   `json:"src"`
	Type string   `json:"type"`
	Dst  string   `json:"dst"`
	P    *float64 `json:"p"` // nil when only last_seen moves: the stored one stays
	bag
	Row string `json:"row,omitempty"` // the stored row's ctid: found again without its key

	stored bool // in the table before this batch
	exists bool // a row is there: stored, or made by an earlier copy
	stated bool // and it is a fact: it carries no resolution method
}

func (w *edgeWrite) apply(c edgeCopy) {
	if c.inferred && w.exists && w.stated {
		// A guess never replaces a fact (graph.Supersedes): it only says when the edge was
		// last seen.
		if c.bag.LastSeen != nil {
			w.LastSeen = c.bag.LastSeen
		}
		return
	}
	if !c.inferred {
		for _, k := range guessKeys {
			w.remove(k) // a fact drops what a guess left
		}
	}
	w.over(c.bag)
	p := c.p
	w.P = &p
	w.exists, w.stated = true, !c.inferred
}

// writeEdges lands every copy whose two ends are in the graph, in order, and returns the
// ones still waiting for an end. It reports whether it changed anything an analysis reads.
func (s *Store) writeEdges(ctx context.Context, tx *sql.Tx, copies []edgeCopy) ([]edgeCopy, bool, error) {
	if len(copies) == 0 {
		return nil, false, nil
	}
	ends := make([]string, 0, 2*len(copies))
	for _, c := range copies {
		ends = append(ends, c.edge.From, c.edge.To)
	}
	there, err := s.present(ctx, tx, ends)
	if err != nil {
		return nil, false, err
	}

	var waiting []edgeCopy
	byKey := map[edgeKey]*edgeWrite{}
	var writes []*edgeWrite
	for _, c := range copies {
		if !there[c.edge.From] || !there[c.edge.To] {
			waiting = append(waiting, c)
			continue
		}
		k := keyOf(c.edge)
		if byKey[k] == nil {
			byKey[k] = &edgeWrite{Src: k.src, Type: k.typ, Dst: k.dst, bag: newBag()}
			writes = append(writes, byKey[k])
		}
	}
	if len(writes) == 0 {
		return waiting, false, nil
	}
	if err := s.stored(ctx, tx, writes); err != nil {
		return nil, false, err
	}
	for _, c := range copies {
		if w := byKey[keyOf(c.edge)]; w != nil { // a key is there only for the copies that land
			w.apply(c)
		}
	}
	for _, w := range writes {
		w.seal()
	}

	var fresh, old []*edgeWrite
	for _, w := range writes {
		if w.stored {
			old = append(old, w)
		} else {
			fresh = append(fresh, w)
		}
	}
	if err := s.insertEdges(ctx, tx, fresh); err != nil {
		return nil, false, err
	}
	changed, err := s.updateEdges(ctx, tx, old)
	if err != nil {
		return nil, false, err
	}
	return waiting, changed || len(fresh) > 0, nil
}

// insertEdges inserts the edges the graph does not have yet. Nothing else writes to the
// graph while the write lock is held, so they need no conflict clause.
func (s *Store) insertEdges(ctx context.Context, tx *sql.Tx, writes []*edgeWrite) error {
	if len(writes) == 0 {
		return nil
	}
	rows, err := json.Marshal(writes)
	if err != nil {
		return fmt.Errorf("relational: an edge's properties: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.sql(`INSERT INTO {g}.edges (src, type, dst, p, props, last_seen)
		SELECT src, type, dst, p, props, last_seen
		FROM jsonb_to_recordset($1::jsonb) AS i(src text, type text, dst text, p float8, props jsonb, last_seen bigint)`),
		string(rows)); err != nil {
		return fmt.Errorf("insert edges: %w", err)
	}
	return nil
}

// updateEdges writes over the stored edges the ones the batch changes, each found again by
// the row stored read it from, and reports whether one changed what an analysis reads.
func (s *Store) updateEdges(ctx context.Context, tx *sql.Tx, writes []*edgeWrite) (bool, error) {
	if len(writes) == 0 {
		return false, nil
	}
	rows, err := json.Marshal(writes)
	if err != nil {
		return false, fmt.Errorf("relational: an edge's properties: %w", err)
	}
	var modified int
	err = tx.QueryRowContext(ctx, s.sql(`WITH i AS (
			SELECT * FROM jsonb_to_recordset($1::jsonb)
				AS i("row" tid, p float8, props jsonb, removes text[], last_seen bigint)
		), c AS (
			SELECT i."row", coalesce(i.p, e.p) AS p,
				(e.props || i.props) - i.removes AS props,
				coalesce(i.last_seen, e.last_seen) AS last_seen,
				coalesce(i.p, e.p) <> e.p OR (e.props || i.props) - i.removes <> e.props AS modified,
				`+stampChanged("i", "e")+` AS stamp
			FROM i JOIN LATERAL (SELECT * FROM {g}.edges x WHERE x.ctid = i."row") e ON true
		), u AS (
			UPDATE {g}.edges e SET p = c.p, props = c.props, last_seen = c.last_seen
			FROM c WHERE (c.modified OR c.stamp) AND e.ctid = c."row"
		)
		SELECT count(*) FILTER (WHERE modified) FROM c`), string(rows), s.refreshSeconds()).Scan(&modified)
	if err != nil {
		return false, fmt.Errorf("update edges: %w", err)
	}
	return modified > 0, nil
}

// present reports which of these node ids are in the graph.
func (s *Store) present(ctx context.Context, tx *sql.Tx, ids []string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, s.sql(`SELECT id FROM {g}.nodes WHERE id = ANY($1)`), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("find edge ends: %w", err)
	}
	defer rows.Close()
	there := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		there[id] = true
	}
	return there, rows.Err()
}

// stored marks the writes whose edge is already in the graph: where its row is, and whether
// it is a fact - all a copy needs to know to apply over it. The row is found again by its
// ctid, which no other transaction can move while the write lock is held.
func (s *Store) stored(ctx context.Context, tx *sql.Tx, writes []*edgeWrite) error {
	srcs, types, dsts := make([]string, len(writes)), make([]string, len(writes)), make([]string, len(writes))
	for i, w := range writes {
		srcs[i], types[i], dsts[i] = w.Src, w.Type, w.Dst
	}
	rows, err := tx.QueryContext(ctx, s.sql(`SELECT k.n, e.ctid::text, NOT (e.props ? $4)
		FROM unnest($1::text[], $2::text[], $3::text[]) WITH ORDINALITY AS k(src, type, dst, n)
		JOIN LATERAL (SELECT ctid, props FROM {g}.edges x WHERE x.src = k.src AND x.type = k.type AND x.dst = k.dst) e ON true`),
		pq.Array(srcs), pq.Array(types), pq.Array(dsts), ontology.PropResolutionMethod)
	if err != nil {
		return fmt.Errorf("read stored edges: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var n int
		var row string
		var stated bool
		if err := rows.Scan(&n, &row, &stated); err != nil {
			return err
		}
		w := writes[n-1]
		w.Row, w.stored, w.exists, w.stated = row, true, true, stated
	}
	return rows.Err()
}

// ── parked edges ─────────────────────────────────────────────────────

// takeParked takes off the parking lot the edges naming any of these nodes, for the write
// to try again, and drops the ones parked longer than graph.PendingEdgeTTL, with the record
// of who sent them. Each keeps its parking time: one that still cannot land is parked again
// with it, so an unrelated node arriving does not keep it alive.
func (s *Store) takeParked(ctx context.Context, tx *sql.Tx, ids []string) ([]edgeCopy, error) {
	rows, err := tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.pending_edges
		WHERE parked_at < now() - make_interval(secs => $1) RETURNING src, type, dst`), graph.PendingEdgeTTL.Seconds())
	if err != nil {
		return nil, fmt.Errorf("expire parked edges: %w", err)
	}
	var expired []elemKey
	for rows.Next() {
		k := elemKey{kind: "e"}
		if err := rows.Scan(&k.b, &k.a, &k.c); err != nil {
			rows.Close()
			return nil, err
		}
		expired = append(expired, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.forgetOrigins(ctx, tx, expired); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}

	rows, err = tx.QueryContext(ctx, s.sql(`DELETE FROM {g}.pending_edges WHERE src = ANY($1) OR dst = ANY($1)
		RETURNING src, type, dst, p, props, parked_at`), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("take parked edges: %w", err)
	}
	defer rows.Close()
	var out []edgeCopy
	for rows.Next() {
		var e ontology.Edge
		var raw []byte
		var at time.Time
		if err := rows.Scan(&e.From, &e.Type, &e.To, &e.ExploitProbability, &raw, &at); err != nil {
			return nil, err
		}
		e.Properties = parkedProps(raw)
		c, err := copyOf(e, at)
		if err != nil {
			continue // only valid edges are ever parked
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// park parks the edges still waiting for an end. An edge parked twice keeps its last copy.
func (s *Store) park(ctx context.Context, tx *sql.Tx, waiting []edgeCopy) error {
	if len(waiting) == 0 {
		return nil
	}
	type parked struct {
		Src      string         `json:"src"`
		Type     string         `json:"type"`
		Dst      string         `json:"dst"`
		P        float64        `json:"p"`
		Props    map[string]any `json:"props"`
		ParkedAt *time.Time     `json:"parked_at"`
	}
	last := map[edgeKey]int{}
	var rows []parked
	for _, c := range waiting {
		p := parked{Src: c.edge.From, Type: string(c.edge.Type), Dst: c.edge.To, P: c.edge.ExploitProbability, Props: c.edge.Properties}
		if p.Props == nil {
			p.Props = map[string]any{}
		}
		if !c.parkedAt.IsZero() {
			at := c.parkedAt
			p.ParkedAt = &at
		}
		if i, ok := last[keyOf(c.edge)]; ok {
			rows[i] = p
			continue
		}
		last[keyOf(c.edge)] = len(rows)
		rows = append(rows, p)
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("relational: a parked edge's properties: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.sql(`INSERT INTO {g}.pending_edges (src, type, dst, p, props, parked_at)
		SELECT src, type, dst, p, props, coalesce(parked_at, now())
		FROM jsonb_to_recordset($1::jsonb) AS i(src text, type text, dst text, p float8, props jsonb, parked_at timestamptz)
		ON CONFLICT (src, type, dst) DO UPDATE SET p = EXCLUDED.p, props = EXCLUDED.props, parked_at = EXCLUDED.parked_at`),
		string(raw)); err != nil {
		return fmt.Errorf("park edges: %w", err)
	}
	return nil
}

// ── provenance ───────────────────────────────────────────────────────

// elemKey names an element in the origins table: (n, id), (e, type, from, to), or for a claim
// (graph.ClaimKeys) of a node (c, id, property).
type elemKey struct{ kind, a, b, c string }

func claimOf(id, key string) elemKey { return elemKey{kind: "c", a: id, b: key} }

func elemOf(e ontology.Edge) elemKey {
	return elemKey{kind: "e", a: string(e.Type), b: e.From, c: e.To}
}

// sweptKind is the kind of the row that is no element's: when the last snapshot applied to
// a scope was taken.
const sweptKind = "s"

// late reports which elements of a write o's source has asserted since o, and whether a
// newer snapshot of o's scope has been swept: what graph.OriginWriter asks of a write that
// comes late. One that does not costs a look at the latest origins.
func (s *Store) late(ctx context.Context, tx *sql.Tx, o graph.Origin, nodes []ontology.Node, edges []ontology.Edge) (map[elemKey]bool, bool, error) {
	newest := time.Now().Add(graph.ClockSlack)
	var some, swept bool
	if err := tx.QueryRowContext(ctx, s.sql(`SELECT
			EXISTS (SELECT 1 FROM {g}.origins WHERE source = $1 AND seen_at > $2 AND seen_at <= $3),
			EXISTS (SELECT 1 FROM {g}.origins WHERE kind = $4 AND a = '' AND source = $1 AND scope = $5
				AND seen_at > $2 AND seen_at <= $3)`),
		o.Source, o.Seen, newest, sweptKind, graph.WholeScope(o.Scope)).Scan(&some, &swept); err != nil {
		return nil, false, fmt.Errorf("read origins: %w", err)
	}
	if !some || swept {
		return nil, swept, nil
	}
	var kinds, as, bs, cs []string
	add := func(k elemKey) {
		kinds, as, bs, cs = append(kinds, k.kind), append(as, k.a), append(bs, k.b), append(cs, k.c)
	}
	for _, n := range nodes {
		add(elemKey{kind: "n", a: n.ID})
		for key := range n.Properties {
			if graph.IsClaim(key) {
				add(claimOf(n.ID, key))
			}
		}
	}
	for _, e := range edges {
		add(elemOf(e))
	}
	rows, err := tx.QueryContext(ctx, s.sql(`SELECT o.kind, o.a, o.b, o.c
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS u(kind, a, b, c)
		JOIN {g}.origins o ON o.kind = u.kind AND o.a = u.a AND o.b = u.b AND o.c = u.c
		WHERE o.source = $5 AND o.seen_at > $6 AND o.seen_at <= $7`),
		pq.Array(kinds), pq.Array(as), pq.Array(bs), pq.Array(cs), o.Source, o.Seen, newest)
	if err != nil {
		return nil, false, fmt.Errorf("read origins: %w", err)
	}
	defer rows.Close()
	late := map[elemKey]bool{}
	for rows.Next() {
		var k elemKey
		if err := rows.Scan(&k.kind, &k.a, &k.b, &k.c); err != nil {
			return nil, false, err
		}
		late[k] = true
	}
	return late, false, rows.Err()
}

// fill is what is left of a batch's writes when some of its nodes came late, or have to be seen
// beside what is stored (graph.Fill). The others cost nothing here.
func (s *Store) fill(ctx context.Context, tx *sql.Tx, late map[elemKey]bool, nodes []ontology.Node, writes []*nodeWrite) ([]*nodeWrite, error) {
	var ids []string
	for _, n := range nodes {
		if late[elemKey{kind: "n", a: n.ID}] || graph.NeedsStored(n.Properties) {
			ids = append(ids, n.ID)
		}
	}
	if len(ids) == 0 {
		return writes, nil
	}
	stored, err := s.nodes(ctx, tx, `SELECT id, label, name, props, last_seen FROM {g}.nodes WHERE id = ANY($1)`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	byID := graph.Snapshot{Nodes: stored}.NodeByID()
	left := slices.Clone(nodes)
	for i, n := range left {
		if st, ok := byID[n.ID]; ok {
			left[i] = graph.Fill(st, n, late[elemKey{kind: "n", a: n.ID}], func(key string) bool { return late[claimOf(n.ID, key)] })
		}
	}
	return nodeWrites(left)
}

// recordOrigins records o on every node and edge of a write, keeping the latest time on
// conflict. Keys are deduplicated first: ON CONFLICT DO UPDATE refuses to touch a row twice
// in one statement, and an event may list the same node twice.
func (s *Store) recordOrigins(ctx context.Context, tx *sql.Tx, o graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	seen := map[elemKey]int{}
	var kinds, as, bs, cs []string
	var noes []bool // recorded only where the source has an origin already (graph.ClaimKeys)
	put := func(k elemKey, no bool) {
		if i, ok := seen[k]; ok {
			noes[i] = noes[i] && no
			return
		}
		seen[k] = len(kinds)
		kinds, as, bs, cs, noes = append(kinds, k.kind), append(as, k.a), append(bs, k.b), append(cs, k.c), append(noes, no)
	}
	add := func(k elemKey) { put(k, false) }
	for _, n := range nodes {
		add(elemKey{kind: "n", a: n.ID})
		claims, no := graph.ClaimKeys(n.Properties)
		for _, key := range claims {
			add(claimOf(n.ID, key))
		}
		for _, key := range no {
			put(claimOf(n.ID, key), true)
		}
	}
	for _, e := range edges {
		add(elemOf(e))
	}
	if len(kinds) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, s.sql(`INSERT INTO {g}.origins (kind, a, b, c, source, scope, seen_at)
		SELECT u.kind, u.a, u.b, u.c, $5, $6, $7
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $8::bool[]) AS u(kind, a, b, c, is_no)
		WHERE NOT u.is_no OR EXISTS (SELECT 1 FROM {g}.origins o
			WHERE o.kind = u.kind AND o.a = u.a AND o.b = u.b AND o.c = u.c AND o.source = $5)
		ON CONFLICT (kind, a, b, c, source, scope) DO UPDATE
		SET seen_at = GREATEST({g}.origins.seen_at, EXCLUDED.seen_at)`),
		pq.Array(kinds), pq.Array(as), pq.Array(bs), pq.Array(cs), o.Source, o.Scope, o.Seen, pq.Array(noes)); err != nil {
		return fmt.Errorf("record origins: %w", err)
	}
	return nil
}

// forgetOrigins drops every record of who asserted these elements, and of who answered for these
// nodes: they left the graph by another way than a sweep.
func (s *Store) forgetOrigins(ctx context.Context, tx *sql.Tx, keys []elemKey) error {
	if len(keys) == 0 {
		return nil
	}
	kinds, as, bs, cs := make([]string, len(keys)), make([]string, len(keys)), make([]string, len(keys)), make([]string, len(keys))
	for i, k := range keys {
		kinds[i], as[i], bs[i], cs[i] = k.kind, k.a, k.b, k.c
	}
	if _, err := tx.ExecContext(ctx, s.sql(`DELETE FROM {g}.origins o
		USING unnest($1::text[], $2::text[], $3::text[], $4::text[]) AS u(kind, a, b, c)
		WHERE o.kind = u.kind AND o.a = u.a AND o.b = u.b AND o.c = u.c`),
		pq.Array(kinds), pq.Array(as), pq.Array(bs), pq.Array(cs)); err != nil {
		return fmt.Errorf("forget origins: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.sql(`DELETE FROM {g}.origins o
		USING unnest($1::text[], $2::text[]) AS u(kind, a) WHERE u.kind = 'n' AND o.kind = 'c' AND o.a = u.a`),
		pq.Array(kinds), pq.Array(as)); err != nil {
		return fmt.Errorf("forget claims: %w", err)
	}
	return nil
}
