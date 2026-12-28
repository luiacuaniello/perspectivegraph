package age

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The write path: a batch's vertices and edges go into the label tables with a few
// set-based SQL statements per label, never with Cypher's SET.
//
// Each element used to be one Cypher statement - MATCH the vertex, SET n += {…}; MATCH
// both ends, MERGE the edge, SET e += {…} - and AGE finds the row a SET (or a DELETE)
// changes with a sequential scan of the label table (cypher_set.c, table_beginscan with
// a key on the id), whatever indexes the table has. Every edge written cost a pass over
// every edge already stored: measured on the layered benchmark graph, 0.77 ms per edge
// for the first fifth of a 45k-edge load and 2.4 ms for the last, 5.3 ms at 112k edges,
// so a 450k-edge estate took well over an hour to load and as long to resync.
//
// Here every row is found through an index - a vertex by its id property, an edge by
// its two ends, an update by the row's graphid - and the per-key merge `SET += {…}` did
// is done by AGE itself, `properties || {…}`, so no value this store did not write is
// ever rendered again in Go. What Cypher's SET did that `||` does not is spelled out:
// a key set to null is removed, as `SET n += {k: null}` removes it, and a fact written
// over a guess drops the guess's labels, as the REMOVE after the SET did.
//
// A row whose stored properties already hold what the write would put there is not
// written at all. A connector resyncing an estate that did not change used to rewrite
// every row of it; now it writes the rows whose last_seen is older than
// Store.stampRefresh, and a write that moves nothing an analysis reads - last_seen
// included - leaves the graph's version (GraphVersion) where it was.

// stampRefresh is how stale a stored last_seen may be before a write that changes
// nothing else rewrites it. 0 rewrites it on every write.
//
// It is set from GRAPH_TTL (StampRefresh): the pruner removes what has not been seen for
// a TTL, so a stamp may lag reality by a fraction of one, never by most of it.
const maxStampRefresh = time.Hour

// StampRefresh returns the stamp refresh for a staleness TTL: a quarter of it, at most an
// hour, and an hour when pruning is off - last_seen still feeds the analyzer's
// incremental reads, which need it only when something changed.
func StampRefresh(ttl time.Duration) time.Duration {
	if ttl <= 0 || ttl/4 > maxStampRefresh {
		return maxStampRefresh
	}
	return ttl / 4
}

// SetStampRefresh sets how stale a stored last_seen may be before an otherwise unchanged
// write rewrites it (see StampRefresh). It is meant to be called once, before the store
// is written to.
func (s *Store) SetStampRefresh(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.stampRefresh.Store(int64(d))
}

func (s *Store) refresh() time.Duration { return time.Duration(s.stampRefresh.Load()) }

// guessKeys are the properties an inferred edge carries and a stated one must not
// (graph.Inferred): a fact written over a guess removes them.
var guessKeys = []string{ontology.PropResolutionMethod, ontology.PropResolutionConfidence}

// change is what writing a set of properties over a stored row would do.
type change int

const (
	unchanged change = iota // the row already holds it: nothing to write
	stampOnly               // only last_seen moves: written, but no analysis reads it
	modified                // something an analysis reads changes
)

// props is one element's write, rendered before the transaction opens so a value the
// store refuses fails the event before anything is written.
type props struct {
	set    map[string]string // key -> agtype text, for the keys the write sets
	remove []string          // keys the write removes: the ones it sets to null
	values map[string]any    // the set values read back from their agtype text, for classify
}

// renderProps renders a property bag the way the Cypher path bound it (agtypeValue), so
// a value keeps the agtype type it always had. A nil value is a removal.
func renderProps(m map[string]any) (props, error) {
	p := props{set: make(map[string]string, len(m)), values: make(map[string]any, len(m))}
	for k, v := range m {
		if v == nil {
			p.remove = append(p.remove, k)
			continue
		}
		text, err := agtypeValue(v)
		if err != nil {
			return props{}, fmt.Errorf("age: property %q: %w", k, err)
		}
		p.set[k] = text
		read, err := decodeValue(text)
		if err != nil {
			return props{}, fmt.Errorf("age: property %q: %w", k, err)
		}
		p.values[k] = read
	}
	sort.Strings(p.remove)
	return p, nil
}

// mapText writes the set keys as one agtype map, keys sorted.
func (p props) mapText() string {
	keys := make([]string, 0, len(p.set))
	for k := range p.set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(jsonString(k))
		sb.WriteString(": ")
		sb.WriteString(p.set[k])
	}
	sb.WriteByte('}')
	return sb.String()
}

// removeText writes the removed keys as the agtype list `-` takes.
func removeText(keys []string) string {
	b, _ := json.Marshal(keys) // strings always marshal
	if keys == nil {
		return "[]"
	}
	return string(b)
}

// overlay applies q over p, as a second SET += after the first: q's keys win, and a key
// q removes is removed whatever p set.
func (p props) overlay(q props) props {
	// Sized for p, and q's keys grow the maps: a sum of the two lengths is what CodeQL's
	// go/allocation-size-overflow reports, however small the maps.
	out := props{set: make(map[string]string, len(p.set)), values: make(map[string]any, len(p.values))}
	removed := map[string]bool{}
	for _, k := range p.remove {
		removed[k] = true
	}
	for k, v := range p.set {
		out.set[k], out.values[k] = v, p.values[k]
	}
	for _, k := range q.remove {
		delete(out.set, k)
		delete(out.values, k)
		removed[k] = true
	}
	for k, v := range q.set {
		out.set[k], out.values[k] = v, q.values[k]
		delete(removed, k)
	}
	for k := range removed {
		out.remove = append(out.remove, k)
	}
	sort.Strings(out.remove)
	return out
}

// without returns p with keys neither set nor removed: for a stated edge's guess keys,
// which the write removes from the stored row itself.
func (p props) without(keys []string) props {
	out := props{set: make(map[string]string, len(p.set)), values: make(map[string]any, len(p.values))}
	drop := map[string]bool{}
	for _, k := range keys {
		drop[k] = true
	}
	for k, v := range p.set {
		if !drop[k] {
			out.set[k], out.values[k] = v, p.values[k]
		}
	}
	for _, k := range p.remove {
		if !drop[k] {
			out.remove = append(out.remove, k)
		}
	}
	return out
}

// fill returns what p has left to say to a row storing raw (graph.Fit). Of a row that cannot be
// read nothing is known to be missing, and a late write leaves it as it is.
func (p props) fill(raw string, late bool, lateClaim func(key string) bool) (props, error) {
	old, ok := decodeStored(raw)
	switch {
	case !ok && late:
		return props{}, nil
	case !ok:
		return p, nil
	}
	written := maps.Clone(p.values)
	for _, k := range p.remove {
		written[k] = nil
	}
	skip, add := graph.Fit(old, written, late, lateClaim)
	more, err := renderProps(add)
	if err != nil {
		return props{}, err
	}
	return p.without(skip).overlay(more), nil
}

// decodeValue reads one agtype value written as JSON, numbers kept as written.
func decodeValue(text string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// decodeStored reads a stored properties map. It fails on what JSON cannot say - an
// agtype annotation, NaN - and classify then takes the row as changed: a write the store
// did not need to make, never one it skipped wrongly.
func decodeStored(raw string) (map[string]any, bool) {
	v, err := decodeValue(raw)
	if err != nil {
		return nil, false
	}
	m, ok := v.(map[string]any)
	return m, ok
}

// classify reports what writing p over a row that stores raw would change, given that
// the write also removes the keys in drop.
func classify(raw string, p props, drop []string, refresh time.Duration) change {
	old, ok := decodeStored(raw)
	if !ok {
		return modified
	}
	for _, k := range p.remove {
		if _, has := old[k]; has {
			return modified
		}
	}
	for _, k := range drop {
		if _, has := old[k]; has {
			return modified
		}
	}
	for k, v := range p.values {
		if k == ontology.PropLastSeen {
			continue
		}
		if ov, has := old[k]; !has || !sameValue(ov, v) {
			return modified
		}
	}
	seen, ok := p.values[ontology.PropLastSeen]
	if !ok {
		return unchanged
	}
	stored, has := old[ontology.PropLastSeen]
	switch {
	case !has:
		return stampOnly // a row without a stamp is never pruned: it gets one
	case sameValue(stored, seen):
		return unchanged
	case refresh <= 0:
		return stampOnly
	}
	n, nok := asInt(seen)
	o, ook := asInt(stored)
	if !nok || !ook || n-o >= int64(refresh/time.Second) {
		return stampOnly
	}
	return unchanged
}

// sameValue compares two decoded agtype values, numbers by value: AGE prints the float
// 1.7e+09 as 1700000000.0, and 443 equals 443.0 to it as well.
func sameValue(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		return ok && sameNumber(x, y)
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case nil:
		return b == nil
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !sameValue(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			if w, has := y[k]; !has || !sameValue(v, w) {
				return false
			}
		}
		return true
	}
	return false
}

func sameNumber(a, b json.Number) bool {
	if a == b {
		return true
	}
	ai, aerr := strconv.ParseInt(string(a), 10, 64)
	bi, berr := strconv.ParseInt(string(b), 10, 64)
	if aerr == nil && berr == nil {
		return ai == bi
	}
	af, aerr := strconv.ParseFloat(string(a), 64)
	bf, berr := strconv.ParseFloat(string(b), 64)
	return aerr == nil && berr == nil && af == bf
}

func asInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
		return i, true
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		return 0, false
	}
	return int64(f), true
}

// ── vertices ─────────────────────────────────────────────────────────

// vertexWrite is one vertex of a batch, its repeats merged in order.
type vertexWrite struct {
	id    string
	props props
	late  bool             // its source has asserted it since: it only fills in what the row lacks
	since map[elemKey]bool // what else of the batch its source has asserted since, claims too
}

// labelWrite is a batch's vertices of one label, in first-seen order.
type labelWrite struct {
	label    ontology.Label
	vertices []*vertexWrite
}

// prepareVertices groups a batch's vertices by label and renders their properties. A
// vertex listed twice is merged as two SET += in a row would merge it.
func prepareVertices(nodes []ontology.Node) ([]labelWrite, error) {
	var out []labelWrite
	at := map[ontology.Label]int{}
	byID := map[ontology.Label]map[string]*vertexWrite{}
	for _, n := range nodes {
		if !ontology.IsValidLabel(n.Label) {
			return nil, fmt.Errorf("refusing to upsert node with unknown label %q", n.Label)
		}
		m := make(map[string]any, len(n.Properties)+1)
		for k, v := range n.Properties {
			m[k] = v
		}
		if n.Name != "" {
			m["name"] = n.Name // omitted when empty: a stub upsert never erases the stored name
		}
		p, err := renderProps(m)
		if err != nil {
			return nil, err
		}
		i, seen := at[n.Label]
		if !seen {
			i = len(out)
			at[n.Label] = i
			out = append(out, labelWrite{label: n.Label})
			byID[n.Label] = map[string]*vertexWrite{}
		}
		if v := byID[n.Label][n.ID]; v != nil {
			v.props = v.props.overlay(p)
			continue
		}
		v := &vertexWrite{id: n.ID, props: p}
		byID[n.Label][n.ID] = v
		out[i].vertices = append(out[i].vertices, v)
	}
	return out, nil
}

func (s *Store) labelRef(label string) string {
	return pq.QuoteIdentifier(s.graph) + "." + pq.QuoteIdentifier(label)
}

// writeVertices upserts every vertex of the batch: three statements per label at most -
// find the ones that exist, insert the others, update the ones the write changes. It
// reports whether it changed anything an analysis reads.
func (s *Store) writeVertices(ctx context.Context, tx *sql.Tx, labels []labelWrite) (bool, error) {
	changed := false
	refresh := s.refresh()
	for _, lw := range labels {
		table := s.labelRef(string(lw.label))
		ids := make([]string, len(lw.vertices))
		for i, v := range lw.vertices {
			ids[i] = jsonString(v.id)
		}
		// #nosec G201 G202 -- table is two quoted identifiers: a validated graph name and an ontology label
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT u.i, t.id::text, t.properties::text
			FROM unnest($1::text[]) WITH ORDINALITY AS u(id, i)
			JOIN %s t ON agtype_access_operator(t.properties, '"id"'::agtype) = u.id::agtype`, table), pq.Array(ids))
		if err != nil {
			return false, fmt.Errorf("find %s vertices: %w", lw.label, err)
		}
		type stored struct{ gid, raw string }
		found := make([][]stored, len(lw.vertices))
		for rows.Next() {
			var i int
			var r stored
			if err := rows.Scan(&i, &r.gid, &r.raw); err != nil {
				rows.Close()
				return false, err
			}
			found[i-1] = append(found[i-1], r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return false, err
		}

		var inserts, gids, removes, sets []string
		for i, v := range lw.vertices {
			if len(found[i]) == 0 {
				// CREATE (n:Label {id: …}) SET n += {…}: the id first, so a property named
				// id still wins as it did, and nothing removed is written.
				create := props{set: map[string]string{"id": jsonString(v.id)}}
				for k, t := range v.props.set {
					create.set[k] = t
				}
				inserts = append(inserts, create.mapText())
				continue
			}
			for _, r := range found[i] {
				p := v.props
				if v.late || graph.NeedsStored(p.values) {
					if p, err = p.fill(r.raw, v.late, func(key string) bool { return v.since[claimOf(v.id, key)] }); err != nil {
						return false, err
					}
				}
				c := classify(r.raw, p, nil, refresh)
				if c == unchanged {
					continue
				}
				changed = changed || c == modified
				gids = append(gids, r.gid)
				removes = append(removes, removeText(p.remove))
				sets = append(sets, p.mapText())
			}
		}
		if len(inserts) > 0 {
			changed = true
			// #nosec G201 G202 -- table is two quoted identifiers, as above
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s (properties)
				SELECT u.p::agtype FROM unnest($1::text[]) AS u(p)`, table), pq.Array(inserts)); err != nil {
				return false, fmt.Errorf("insert %s vertices: %w", lw.label, err)
			}
		}
		if len(gids) > 0 {
			if err := updateRows(ctx, tx, table, gids, removes, sets); err != nil {
				return false, fmt.Errorf("update %s vertices: %w", lw.label, err)
			}
		}
	}
	return changed, nil
}

// updateRows applies `(properties - removed) || set` to the rows with these graphids.
func updateRows(ctx context.Context, tx *sql.Tx, table string, gids, removes, sets []string) error {
	// #nosec G201 G202 -- table is two quoted identifiers built from validated names
	_, err := tx.ExecContext(ctx, fmt.Sprintf(`UPDATE %s t SET properties = (t.properties - u.rm::agtype) || u.p::agtype
		FROM unnest($1::text[], $2::text[], $3::text[]) AS u(gid, rm, p)
		WHERE t.id = u.gid::graphid`, table), pq.Array(gids), pq.Array(removes), pq.Array(sets))
	return err
}

// ── edges ────────────────────────────────────────────────────────────

// heldEdge is an edge on its way into the graph: one the batch carries (at nil), or one
// taken off the parked-edge table to try again (at its parking time, which it keeps if
// it has to wait on).
type heldEdge struct {
	edge ontology.Edge
	at   *time.Time
	// Rendered by prepareEdge.
	props    props
	inferred bool
	stamp    props // last_seen alone, for a guess that finds a fact already there
}

// prepareEdge renders one edge's write: its properties and `p`, the clamped probability.
func prepareEdge(e ontology.Edge, at *time.Time) (heldEdge, error) {
	if !ontology.IsValidEdgeType(e.Type) {
		return heldEdge{}, fmt.Errorf("refusing to upsert edge with unknown type %q", e.Type)
	}
	m := make(map[string]any, len(e.Properties)+1)
	for k, v := range e.Properties {
		m[k] = v
	}
	m["p"] = graph.ClampProbability(e.ExploitProbability)
	p, err := renderProps(m)
	if err != nil {
		return heldEdge{}, err
	}
	h := heldEdge{edge: e, at: at, props: p, inferred: graph.Inferred(e)}
	if h.inferred {
		if ls, ok := graph.LastSeen(e.Properties); ok {
			if h.stamp, err = renderProps(map[string]any{ontology.PropLastSeen: ls}); err != nil {
				return heldEdge{}, err
			}
		}
	}
	return h, nil
}

// edgeRow is one stored or new relationship, as the batch leaves it.
type edgeRow struct {
	gid    string // empty for one the batch creates
	raw    string // stored properties, as read
	stated bool   // a fact, not a guess: it carries no resolution method
	props  props  // what the batch writes over it
	clear  bool   // a fact was written over it: the guess keys go
	dirty  bool
}

type endsKey struct{ from, to string } // graphids

// writeEdges lands every held edge whose two ends are in the graph, in order, and returns
// the ones still waiting for an end. It reports whether it changed anything an analysis
// reads.
//
// Order matters only between copies of one edge - a parked one taken back, then the
// batch's own - and it is kept: each copy is applied over what the copies before it left,
// as the Cypher statements they replace were, one after another in one transaction.
func (s *Store) writeEdges(ctx context.Context, tx *sql.Tx, held []heldEdge) ([]heldEdge, bool, error) {
	if len(held) == 0 {
		return nil, false, nil
	}
	ends, err := s.resolveEnds(ctx, tx, held)
	if err != nil {
		return nil, false, err
	}

	var waiting []heldEdge
	var types []ontology.EdgeType
	byType := map[ontology.EdgeType][]heldEdge{} // the copies that land, in order
	for _, h := range held {
		if len(ends[h.edge.From]) == 0 || len(ends[h.edge.To]) == 0 {
			waiting = append(waiting, h)
			continue
		}
		if _, seen := byType[h.edge.Type]; !seen {
			types = append(types, h.edge.Type)
		}
		byType[h.edge.Type] = append(byType[h.edge.Type], h)
	}

	changed := false
	for _, typ := range types {
		c, err := s.writeEdgeType(ctx, tx, typ, byType[typ], ends)
		if err != nil {
			return nil, false, err
		}
		changed = changed || c
	}
	return waiting, changed, nil
}

// writeEdgeType writes the copies of one edge type: it reads the stored edges between
// their ends, applies each copy over them in turn, and writes the rows that changed.
func (s *Store) writeEdgeType(ctx context.Context, tx *sql.Tx, typ ontology.EdgeType, copies []heldEdge, ends map[string][]string) (bool, error) {
	if _, ready := s.edgeTables.Load(typ); !ready {
		// A parked edge taken back whose type no edge of this batch has: parked by a
		// version that never created its table, it may have none.
		if err := s.createEdgeType(ctx, tx, typ); err != nil {
			return false, fmt.Errorf("age: edge type %s: %w", typ, err)
		}
	}
	table := s.labelRef(string(typ))
	var pairs []endsKey
	seen := map[endsKey]bool{}
	for _, h := range copies {
		for _, k := range endPairs(ends, h.edge) {
			if !seen[k] {
				seen[k] = true
				pairs = append(pairs, k)
			}
		}
	}
	rows, err := s.findEdges(ctx, tx, table, typ, pairs)
	if err != nil {
		return false, err
	}
	for _, h := range copies {
		applyEdge(rows, endPairs(ends, h.edge), h)
	}

	changed := false
	refresh := s.refresh()
	var newFrom, newTo, newProps []string
	var gids, removes, sets []string
	for _, k := range pairs {
		for _, r := range rows[k] {
			if !r.dirty {
				continue
			}
			if r.gid == "" {
				newFrom, newTo = append(newFrom, k.from), append(newTo, k.to)
				newProps = append(newProps, r.props.mapText())
				continue
			}
			var drop []string
			if r.clear {
				drop = guessKeys
			}
			c := classify(r.raw, r.props, drop, refresh)
			if c == unchanged {
				continue
			}
			changed = changed || c == modified
			gids = append(gids, r.gid)
			removes = append(removes, removeText(append(append([]string(nil), r.props.remove...), drop...)))
			sets = append(sets, r.props.mapText())
		}
	}
	if len(newFrom) > 0 {
		changed = true
		// #nosec G201 G202 -- table is two quoted identifiers: a validated graph name and an ontology edge type
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %s (start_id, end_id, properties)
			SELECT u.s::graphid, u.e::graphid, u.p::agtype
			FROM unnest($1::text[], $2::text[], $3::text[]) AS u(s, e, p)`, table),
			pq.Array(newFrom), pq.Array(newTo), pq.Array(newProps)); err != nil {
			return false, fmt.Errorf("insert %s edges: %w", typ, err)
		}
	}
	if len(gids) > 0 {
		if err := updateRows(ctx, tx, table, gids, removes, sets); err != nil {
			return false, fmt.Errorf("update %s edges: %w", typ, err)
		}
	}
	return changed, nil
}

// endPairs is every pair of graphids an edge joins: MATCH (a), (b) matches each vertex
// with the id, so an id two labels share joins both.
func endPairs(ends map[string][]string, e ontology.Edge) []endsKey {
	var out []endsKey
	for _, a := range ends[e.From] {
		for _, b := range ends[e.To] {
			out = append(out, endsKey{a, b})
		}
	}
	return out
}

// applyEdge applies one copy of an edge over the rows between its ends, as MERGE and
// SET += did - and, for a fact, the REMOVE after them. A pair with no row gets a new one.
func applyEdge(rows map[endsKey][]*edgeRow, on []endsKey, h heldEdge) {
	if h.inferred {
		// A guess never replaces a fact (graph.Supersedes): where a stated edge is
		// already there, the guess only refreshes its stamp.
		kept := false
		for _, k := range on {
			for _, r := range rows[k] {
				if r.stated {
					kept = true
					if len(h.stamp.set) > 0 {
						r.props = r.props.overlay(h.stamp)
						r.dirty = true
					}
				}
			}
		}
		if kept {
			return
		}
	}
	for _, k := range on {
		if len(rows[k]) == 0 {
			rows[k] = []*edgeRow{{props: props{set: map[string]string{}, values: map[string]any{}}}}
		}
		for _, r := range rows[k] {
			if h.inferred {
				r.stated = false
			} else {
				// The REMOVE after the SET: a fact drops what a guess left.
				r.props = r.props.without(guessKeys)
				r.clear, r.stated = true, true
			}
			r.props = r.props.overlay(h.props)
			r.dirty = true
		}
	}
}

// resolveEnds maps every endpoint id the held edges name to the graphids of the vertices
// that carry it (vertexIDs).
func (s *Store) resolveEnds(ctx context.Context, tx *sql.Tx, held []heldEdge) (map[string][]string, error) {
	ids := make([]string, 0, 2*len(held))
	for _, h := range held {
		ids = append(ids, h.edge.From, h.edge.To)
	}
	out, err := s.vertexIDs(ctx, tx, ids)
	if err != nil {
		return nil, fmt.Errorf("find edge endpoints: %w", err)
	}
	return out, nil
}

// vertexIDs maps each of these ids to the graphids of the vertices that carry it, whatever
// their label: one indexed lookup per vertex label table, through the parent table every
// label inherits from. An id two labels share maps to both, as `MATCH (a) WHERE a.id = …`
// matches both.
func (s *Store) vertexIDs(ctx context.Context, tx *sql.Tx, ids []string) (map[string][]string, error) {
	var uniq, quoted []string
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
			quoted = append(quoted, jsonString(id))
		}
	}
	out := make(map[string][]string, len(uniq))
	if len(uniq) == 0 {
		return out, nil
	}
	// #nosec G201 G202 -- the table reference is two quoted identifiers built from a validated graph name
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT agtype_access_operator(v.properties, '"id"'::agtype)::text, v.id::text
		FROM %s v WHERE agtype_access_operator(v.properties, '"id"'::agtype) = ANY($1::text[]::agtype[])`,
		s.labelRef("_ag_label_vertex")), pq.Array(quoted))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw, gid string
		if err := rows.Scan(&raw, &gid); err != nil {
			return nil, err
		}
		id := agString(raw)
		out[id] = append(out[id], gid)
	}
	return out, rows.Err()
}

// findEdges reads the stored edges of one type between these pairs of vertices.
func (s *Store) findEdges(ctx context.Context, tx *sql.Tx, table string, typ ontology.EdgeType, pairs []endsKey) (map[endsKey][]*edgeRow, error) {
	from, to := make([]string, len(pairs)), make([]string, len(pairs))
	for i, k := range pairs {
		from[i], to[i] = k.from, k.to
	}
	// #nosec G201 G202 -- table is two quoted identifiers, as in writeEdges
	rows, err := tx.QueryContext(ctx, fmt.Sprintf(`SELECT u.i, t.id::text, t.properties::text
		FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS u(s, e, i)
		JOIN %s t ON t.start_id = u.s::graphid AND t.end_id = u.e::graphid`, table),
		pq.Array(from), pq.Array(to))
	if err != nil {
		return nil, fmt.Errorf("find %s edges: %w", typ, err)
	}
	defer rows.Close()
	out := map[endsKey][]*edgeRow{}
	for rows.Next() {
		var i int
		r := &edgeRow{props: props{set: map[string]string{}, values: map[string]any{}}}
		if err := rows.Scan(&i, &r.gid, &r.raw); err != nil {
			return nil, err
		}
		if old, ok := decodeStored(r.raw); ok {
			_, guessed := old[ontology.PropResolutionMethod]
			r.stated = !guessed
		} else {
			// What JSON cannot read (an agtype annotation) is read by the key's name.
			r.stated = !strings.Contains(r.raw, jsonString(ontology.PropResolutionMethod))
		}
		out[pairs[i-1]] = append(out[pairs[i-1]], r)
	}
	return out, rows.Err()
}

// ── the graph's version ──────────────────────────────────────────────

// versionTable holds the graph's write version (GraphVersion): one row, moved by every
// transaction that changed what an analysis reads - a write, a prune, a sweep - whichever
// replica ran it.
const versionTable = "_pg_version"

func (s *Store) versionRef() string {
	return pq.QuoteIdentifier(s.graph) + "." + pq.QuoteIdentifier(versionTable)
}

// prepareVersion creates the version table once per process, under the graph's write
// lock so replicas starting together do not race.
func (s *Store) prepareVersion(ctx context.Context) error {
	s.versionMu.Lock()
	defer s.versionMu.Unlock()
	if s.versionReady {
		return nil
	}
	t := s.versionRef()
	err := s.withAGE(ctx, func(tx *sql.Tx) error {
		if err := s.lockForWrite(ctx, tx); err != nil {
			return err
		}
		// #nosec G202 -- t is two quoted identifiers built from a validated graph name
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+t+` (version bigint NOT NULL)`); err != nil {
			return fmt.Errorf("version table: %w", err)
		}
		// #nosec G202 -- as above
		_, err := tx.ExecContext(ctx, `INSERT INTO `+t+` (version) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM `+t+`)`)
		return err
	})
	if err == nil {
		s.versionReady = true
	}
	return err
}

// bumpVersion moves the graph's version, in the transaction that changed the graph. The
// transaction holds the write lock, so bumps are serialized, and a reader sees the new
// version only once the change it counts is committed.
func (s *Store) bumpVersion(ctx context.Context, tx *sql.Tx) error {
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	if _, err := tx.ExecContext(ctx, `UPDATE `+s.versionRef()+` SET version = version + 1`); err != nil {
		return fmt.Errorf("graph version: %w", err)
	}
	return nil
}

var _ graph.SharedVersioner = (*Store)(nil)

// GraphVersion implements graph.SharedVersioner: the graph's write version, the same for
// every replica. It moves when a write, a prune or a sweep changes what an analysis
// reads - not when a write only refreshes last_seen, or rewrites what is already there.
// A graph no version-keeping write ever touched reads 0.
func (s *Store) GraphVersion(ctx context.Context) (int64, error) {
	var exists sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, s.versionRef()).Scan(&exists); err != nil {
		return 0, err
	}
	if !exists.Valid {
		return 0, nil
	}
	var v int64
	// #nosec G202 -- the table reference is two quoted identifiers built from a validated graph name
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(max(version), 0) FROM `+s.versionRef()).Scan(&v)
	return v, err
}
