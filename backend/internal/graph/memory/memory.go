// Package memory is an in-memory graph.Store. It lets the whole backend run
// (and be unit-tested) without a database, and serves as the reference
// implementation for the Store contract.
package memory

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type edgeKey struct {
	typ      ontology.EdgeType
	from, to string
}

// Store is a thread-safe in-memory graph.
type Store struct {
	mu    sync.RWMutex
	nodes map[string]ontology.Node
	edges map[edgeKey]ontology.Edge

	// Edges parked by UpsertBatch until their missing endpoint arrives (see
	// graph.EdgeParker), and an index from each endpoint id to the edges naming it.
	pending      map[edgeKey]parked
	pendingByID  map[string]map[edgeKey]struct{}
	pendingSwept time.Time
	now          func() time.Time

	// Who asserted each element (graph.OriginWriter), by source and scope, with when it
	// last did. An element absent from these maps was never given an origin and is never
	// swept. Parked edges are tracked here too, so a sweep can retract one that never
	// landed.
	nodeOrigins  map[string]origins
	edgeOrigins  map[edgeKey]origins
	claimOrigins map[claimKey]origins
	// swept is when the last snapshot applied to each scope was taken.
	swept map[originKey]time.Time
	// removals moves whenever anything leaves the graph (graph.RemovalEpocher).
	removals int64
}

type originKey struct{ source, scope string }

type origins map[originKey]time.Time

// from reports whether one of them is of source.
func (os origins) from(source string) bool {
	for k := range os {
		if k.source == source {
			return true
		}
	}
	return false
}

// claimKey names a claim: a property of a node (graph.ClaimKeys).
type claimKey struct{ node, key string }

type parked struct {
	edge ontology.Edge
	at   time.Time
}

// New returns an empty in-memory store.
func New() *Store {
	return &Store{
		nodes:        make(map[string]ontology.Node),
		edges:        make(map[edgeKey]ontology.Edge),
		pending:      make(map[edgeKey]parked),
		pendingByID:  make(map[string]map[edgeKey]struct{}),
		now:          time.Now,
		nodeOrigins:  make(map[string]origins),
		edgeOrigins:  make(map[edgeKey]origins),
		claimOrigins: make(map[claimKey]origins),
		swept:        make(map[originKey]time.Time),
	}
}

func (s *Store) UpsertNode(_ context.Context, n ontology.Node) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertNodeLocked(n)
	return nil
}

func (s *Store) upsertNodeLocked(n ontology.Node) {
	// Merge properties so observations from different collectors accumulate.
	existing := s.nodes[n.ID]
	n.Properties = graph.MergeProps(existing.Properties, n.Properties)
	if n.Name == "" {
		n.Name = existing.Name
	}
	s.nodes[n.ID] = n
}

// UpsertBatch writes nodes, then every edge that can land, and parks the rest until
// their endpoint arrives (graph.EdgeParker). Edges already parked for one of these nodes
// are tried again first, so this event's own copy of an edge, being newer, wins.
func (s *Store) UpsertBatch(_ context.Context, nodes []ontology.Node, edges []ontology.Edge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertBatchLocked(nodes, edges, nil)
	return nil
}

// UpsertBatchFrom is UpsertBatch that also records who asserted each element
// (graph.OriginWriter) - the edges it parks included.
func (s *Store) UpsertBatchFrom(_ context.Context, o graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upsertBatchLocked(nodes, edges, &o)
	return nil
}

func (s *Store) upsertBatchLocked(nodes []ontology.Node, edges []ontology.Edge, o *graph.Origin) {
	now := s.now()
	s.sweepPendingLocked(now)
	if o != nil && o.OvertakenBy(s.swept[originKey{o.Source, graph.WholeScope(o.Scope)}], now) {
		return
	}
	late := func(os origins) bool { // reports whether o's source has asserted the element since o
		for k, t := range os {
			if o != nil && k.source == o.Source && o.OvertakenBy(t, now) {
				return true
			}
		}
		return false
	}
	for _, n := range nodes {
		claims, noes := graph.ClaimKeys(n.Properties)
		if stored, ok := s.nodes[n.ID]; ok && o != nil {
			n = graph.Fill(stored, n, late(s.nodeOrigins[n.ID]), func(key string) bool {
				return late(s.claimOrigins[claimKey{n.ID, key}])
			})
		}
		s.upsertNodeLocked(n)
		if o != nil {
			note(s.nodeOrigins, n.ID, *o)
			for _, key := range noes {
				if s.claimOrigins[claimKey{n.ID, key}].from(o.Source) {
					claims = append(claims, key)
				}
			}
			for _, key := range claims {
				note(s.claimOrigins, claimKey{n.ID, key}, *o)
			}
		}
	}
	for _, p := range s.takePendingLocked(nodes) {
		if !s.landLocked(p.edge) {
			s.parkLocked(p.edge, p.at) // still waiting for its other end: keep its age
		}
	}
	for _, e := range edges {
		k := edgeKey{e.Type, e.From, e.To}
		if !late(s.edgeOrigins[k]) && !s.landLocked(e) {
			s.parkLocked(e, now)
		}
		if o != nil {
			note(s.edgeOrigins, k, *o)
		}
	}
}

// note records that o asserted the element k, keeping the latest time it did.
func note[K comparable](m map[K]origins, k K, o graph.Origin) {
	os := m[k]
	if os == nil {
		os = origins{}
		m[k] = os
	}
	key := originKey{o.Source, o.Scope}
	if o.Seen.After(os[key]) {
		os[key] = o.Seen
	}
}

// Sweep implements graph.Sweeper.
func (s *Store) Sweep(_ context.Context, source, scope string, taken time.Time) (graph.SweepStats, error) {
	if scope == "" {
		return graph.SweepStats{}, graph.ErrEmptyScope
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if key := (originKey{source, scope}); taken.After(s.swept[key]) {
		s.swept[key] = taken
	}
	withdraw := func(os origins) bool { // reports whether nothing asserts the element any more
		withdrawn := false
		for _, sc := range graph.SweptScopes(scope) {
			key := originKey{source, sc}
			if t, ok := os[key]; ok && t.Before(taken) {
				delete(os, key)
				withdrawn = true
			}
		}
		return withdrawn && len(os) == 0
	}

	var stats graph.SweepStats
	for k, os := range s.edgeOrigins {
		if !withdraw(os) {
			continue
		}
		delete(s.edgeOrigins, k)
		if _, ok := s.edges[k]; ok {
			delete(s.edges, k)
			stats.Edges++
		}
		if _, ok := s.pending[k]; ok {
			s.unparkLocked(k)
			stats.Edges++
		}
	}
	gone := map[string]bool{}
	for id, os := range s.nodeOrigins {
		if withdraw(os) {
			delete(s.nodeOrigins, id)
			if _, ok := s.nodes[id]; ok {
				delete(s.nodes, id)
				gone[id] = true
				stats.Nodes++
			}
		}
	}
	if len(gone) > 0 {
		now := s.now()
		for k, e := range s.edges {
			if !gone[k.from] && !gone[k.to] {
				continue
			}
			delete(s.edges, k)
			if len(s.edgeOrigins[k]) > 0 {
				// Still asserted by someone: it waits for the node to come back.
				s.parkLocked(e, now)
				stats.Parked++
			} else {
				stats.Edges++
			}
		}
	}
	unclaimed := map[string][]string{}
	for k, os := range s.claimOrigins {
		if withdraw(os) {
			delete(s.claimOrigins, k)
			unclaimed[k.node] = append(unclaimed[k.node], k.key)
		}
	}
	stats.Claims = s.withdrawLocked(unclaimed)
	if stats.Removed() {
		s.removals++
	}
	return stats, nil
}

// withdrawLocked takes claims that nobody stands by any more off the nodes that are still
// there, by node id, and returns how many it took.
func (s *Store) withdrawLocked(claims map[string][]string) int {
	taken := 0
	for id, keys := range claims {
		if n, ok := s.nodes[id]; ok {
			changes, of := graph.Withdraw(n.Properties, keys)
			n.Properties = graph.MergeProps(n.Properties, changes)
			s.nodes[id] = n
			taken += of
		}
	}
	return taken
}

// RemovalEpoch implements graph.RemovalEpocher.
func (s *Store) RemovalEpoch(context.Context) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.removals, nil
}

// PendingEdges implements graph.EdgeParker.
func (s *Store) PendingEdges(_ context.Context, limit int) ([]ontology.Edge, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := make([]parked, 0, len(s.pending))
	for _, p := range s.pending {
		all = append(all, p)
	}
	sort.Slice(all, func(i, j int) bool {
		if !all[i].at.Equal(all[j].at) {
			return all[i].at.Before(all[j].at)
		}
		a, b := all[i].edge, all[j].edge
		return a.From+"\x00"+a.To+"\x00"+string(a.Type) < b.From+"\x00"+b.To+"\x00"+string(b.Type)
	})
	if limit >= 0 && len(all) > limit {
		all = all[:limit]
	}
	out := make([]ontology.Edge, len(all))
	for i, p := range all {
		out[i] = p.edge
	}
	return out, len(s.pending), nil
}

func (s *Store) landLocked(e ontology.Edge) bool {
	_, fromOK := s.nodes[e.From]
	_, toOK := s.nodes[e.To]
	if !fromOK || !toOK {
		return false
	}
	s.putEdgeLocked(e)
	return true
}

// putEdgeLocked stores an edge whose endpoints are in the graph. A guess never replaces a
// fact (graph.Supersedes): an inferred edge landing on a stated one only refreshes when
// it was last seen.
func (s *Store) putEdgeLocked(e ontology.Edge) {
	k := edgeKey{e.Type, e.From, e.To}
	if old, ok := s.edges[k]; ok && !graph.Supersedes(e, old) {
		if ls, ok := graph.LastSeen(e.Properties); ok {
			old.Properties = graph.MergeProps(old.Properties, map[string]any{ontology.PropLastSeen: ls})
			s.edges[k] = old
		}
		return
	}
	s.edges[k] = e
}

func (s *Store) parkLocked(e ontology.Edge, at time.Time) {
	k := edgeKey{e.Type, e.From, e.To}
	s.pending[k] = parked{edge: e, at: at}
	for _, id := range []string{e.From, e.To} {
		if s.pendingByID[id] == nil {
			s.pendingByID[id] = map[edgeKey]struct{}{}
		}
		s.pendingByID[id][k] = struct{}{}
	}
}

func (s *Store) unparkLocked(k edgeKey) {
	delete(s.pending, k)
	for _, id := range []string{k.from, k.to} {
		delete(s.pendingByID[id], k)
		if len(s.pendingByID[id]) == 0 {
			delete(s.pendingByID, id)
		}
	}
}

// takePendingLocked removes and returns the parked edges naming any of these nodes.
func (s *Store) takePendingLocked(nodes []ontology.Node) []parked {
	var out []parked
	for _, n := range nodes {
		for k := range s.pendingByID[n.ID] {
			if p, ok := s.pending[k]; ok {
				out = append(out, p)
				s.unparkLocked(k)
			}
		}
	}
	return out
}

// sweepPendingLocked drops edges parked longer than graph.PendingEdgeTTL. It walks every
// parked edge, so it runs at most once a minute rather than on every write.
func (s *Store) sweepPendingLocked(now time.Time) {
	if now.Sub(s.pendingSwept) < time.Minute {
		return
	}
	s.pendingSwept = now
	for k, p := range s.pending {
		if now.Sub(p.at) > graph.PendingEdgeTTL {
			s.unparkLocked(k)
			delete(s.edgeOrigins, k) // it is gone for good; so is the record of who sent it
		}
	}
}

// UpsertEdge rejects edges whose endpoints are not in the graph yet - same
// contract as the AGE store: the broker redelivers the event with backoff, so
// the edge lands once its nodes arrive instead of dangling.
func (s *Store) UpsertEdge(_ context.Context, e ontology.Edge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, fromOK := s.nodes[e.From]
	_, toOK := s.nodes[e.To]
	if !fromOK || !toOK {
		return fmt.Errorf("upsert edge %s %s->%s: %w", e.Type, e.From, e.To, graph.ErrEndpointsMissing)
	}
	s.putEdgeLocked(e)
	return nil
}

func (s *Store) Snapshot(_ context.Context) (graph.Snapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := graph.Snapshot{
		Nodes: make([]ontology.Node, 0, len(s.nodes)),
		Edges: make([]ontology.Edge, 0, len(s.edges)),
	}
	for _, n := range s.nodes {
		snap.Nodes = append(snap.Nodes, graph.Settled(n))
	}
	for _, e := range s.edges {
		snap.Edges = append(snap.Edges, e)
	}
	return snap, nil
}

// SnapshotSince returns the nodes and edges observed at or after `since` (unix
// seconds) - the incremental delta the analyzer patches onto its cached snapshot
// instead of re-reading the whole graph. Elements without a last_seen stamp are
// omitted: they predate staleness tracking and are already in the consumer's
// initial full snapshot, so a delta never needs to re-ship them.
func (s *Store) SnapshotSince(_ context.Context, since int64) (graph.Delta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var d graph.Delta
	for _, n := range s.nodes {
		if ls, ok := graph.LastSeen(n.Properties); ok && ls >= since {
			d.Nodes = append(d.Nodes, graph.Settled(n))
		}
	}
	for _, e := range s.edges {
		if ls, ok := graph.LastSeen(e.Properties); ok && ls >= since {
			d.Edges = append(d.Edges, e)
		}
	}
	return d, nil
}

// Prune removes nodes and edges last observed before the cutoff (and any edge
// left dangling by a removed node). Elements with no last_seen stamp are kept -
// they predate staleness tracking and must not vanish silently.
func (s *Store) Prune(_ context.Context, before time.Time) (graph.PruneStats, error) {
	cutoff := before.Unix()
	s.mu.Lock()
	defer s.mu.Unlock()

	var stats graph.PruneStats
	removed := make(map[string]bool)
	for id, n := range s.nodes {
		if ls, ok := graph.LastSeen(n.Properties); ok && ls < cutoff {
			delete(s.nodes, id)
			delete(s.nodeOrigins, id)
			removed[id] = true
			stats.Nodes++
		}
	}
	for k, e := range s.edges {
		ls, ok := graph.LastSeen(e.Properties)
		stale := ok && ls < cutoff
		if stale || removed[e.From] || removed[e.To] {
			delete(s.edges, k)
			delete(s.edgeOrigins, k)
			stats.Edges++
		}
	}
	// An assertion nobody repeated within the TTL is as stale as the element it named.
	maps.DeleteFunc(s.claimOrigins, func(k claimKey, _ origins) bool { return removed[k.node] })
	pruneOrigins(s.nodeOrigins, before)
	pruneOrigins(s.edgeOrigins, before)
	unclaimed := map[string][]string{}
	for _, k := range pruneOrigins(s.claimOrigins, before) {
		unclaimed[k.node] = append(unclaimed[k.node], k.key)
	}
	stats.Claims = s.withdrawLocked(unclaimed)
	maps.DeleteFunc(s.swept, func(_ originKey, t time.Time) bool { return t.Before(before) })
	if stats.Removed() {
		s.removals++
	}
	return stats, nil
}

// pruneOrigins forgets the origins from before the cutoff, and returns what is left with none.
func pruneOrigins[K comparable](m map[K]origins, before time.Time) (none []K) {
	for k, os := range m {
		for o, t := range os {
			if t.Before(before) {
				delete(os, o)
			}
		}
		if len(os) == 0 {
			delete(m, k)
			none = append(none, k)
		}
	}
	return none
}

func (s *Store) Ping(context.Context) error { return nil }
func (s *Store) Close() error               { return nil }
