// Package graph defines the Store abstraction over the graph core and the
// data structures the rest of the system reasons about. Three implementations
// exist: plain PostgreSQL tables (the default), Apache AGE (deprecated) and an
// in-memory store (dev/tests, or a demo without a database).
package graph

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Snapshot is an in-memory view of the whole graph, used by the analyzer to run
// traversal without round-tripping the database per edge.
type Snapshot struct {
	Nodes []ontology.Node
	Edges []ontology.Edge
}

// NodeByID indexes the snapshot's nodes for O(1) lookup.
func (s Snapshot) NodeByID() map[string]ontology.Node {
	m := make(map[string]ontology.Node, len(s.Nodes))
	for _, n := range s.Nodes {
		m[n.ID] = n
	}
	return m
}

// RawPath is one ordered route through the graph: nodes[0]→…→nodes[n], with
// edges[i] joining nodes[i] and nodes[i+1]. It is the neutral shape a PathStore
// returns so the analyzer can score it into an attack path without the store
// depending on the analyzer package.
type RawPath struct {
	Nodes []ontology.Node
	Edges []ontology.Edge
}

// PruneStats reports how many graph elements a Prune call removed.
type PruneStats struct {
	Nodes int
	Edges int
	// Claims counts what somebody once said of an asset that stays, and nobody has repeated.
	Claims int
}

// Removed reports whether the prune changed the graph.
func (s PruneStats) Removed() bool { return s.Nodes+s.Edges+s.Claims > 0 }

// Pruner is an OPTIONAL Store capability: delete nodes and edges whose last
// observation predates a cutoff, so assets that have fallen out of the source
// feeds stop generating phantom attack paths. Elements without a last_seen stamp
// are never pruned (grandfathered). Stores that don't implement it simply never
// prune. Pruning a node also removes its incident edges.
type Pruner interface {
	Prune(ctx context.Context, before time.Time) (PruneStats, error)
}

// LastSeen reads the unix-seconds last-observation stamp from a property bag,
// tolerating the numeric types the two stores return (memory keeps the int64 it
// was written with; AGE agtype round-trips numbers as float64). Reports false
// when the stamp is absent - the caller treats that as "never prune".
func LastSeen(props map[string]any) (int64, bool) {
	if props == nil {
		return 0, false
	}
	switch v := props[ontology.PropLastSeen].(type) {
	case int64:
		return v, true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	}
	return 0, false
}

// Delta is the set of graph elements observed at or after a watermark: idempotent
// upserts a consumer can patch onto a cached snapshot. It carries no deletions: the
// removals - the TTL pruner and a Sweeper - move the store's RemovalEpoch, and a
// consumer that sees it move rebuilds from a full snapshot instead, so a delta only
// ever adds or updates. Both stores stamp last_seen on every write (see ApplyEvent),
// which is what makes the "since" filter possible.
type Delta struct {
	Nodes []ontology.Node
	Edges []ontology.Edge
}

// DeltaStore is an OPTIONAL Store capability: return just the elements observed at
// or after `since` (unix seconds), so a consumer holding a cached snapshot can
// patch it instead of re-reading the whole graph each pass - the scale win on a
// large, slowly-changing graph (it avoids the full DB round-trip + deserialization
// every analyzer pass). Stores that don't implement it fall back to full Snapshot.
type DeltaStore interface {
	SnapshotSince(ctx context.Context, since int64) (Delta, error)
}

// Origin is who asserted a graph element, and in what capacity.
type Origin struct {
	// Source is the collector that asserted it: the event's Source.
	Source string
	// Scope is set when the assertion is part of a complete snapshot of that scope
	// (ontology.Snapshot): only then can the source later retract the element by
	// leaving it out. Empty for a partial observation, which is never retracted by
	// omission - an element it asserted leaves the graph by staleness alone.
	Scope string
	// Seen is when the engine received the assertion. A snapshot retracts only what
	// was asserted before it was taken, so an older snapshot landing late cannot undo a
	// newer one - nor can any older report (see OriginWriter).
	Seen time.Time
}

// partialMark ends the scope recorded for what was read of a scope that could not be read
// in full (ontology.Event.PartialOf). A valid scope holds no space, so nobody can declare
// one that ends like this.
const partialMark = " (partial)"

// PartialScope is the scope recorded for a partial read of scope.
func PartialScope(scope string) string { return scope + partialMark }

// SweptScopes are the scopes a complete snapshot of scope retracts from: the scope itself,
// and what an earlier read of it that failed in part had recorded.
func SweptScopes(scope string) []string { return []string{scope, PartialScope(scope)} }

// WholeScope is the scope an origin belongs to, whether it was read in full or in part.
func WholeScope(scope string) string { return strings.TrimSuffix(scope, partialMark) }

// ClockSlack is how far ahead of this replica's clock a recorded time may be and still
// count as one. Beyond it some clock was wrong, and an element with such a time would take
// no report of its source before that moment came.
const ClockSlack = time.Minute

// OvertakenBy reports whether what the same source said at t is newer than this assertion,
// which then reached the store late.
func (o Origin) OvertakenBy(t, now time.Time) bool {
	return t.After(o.Seen) && !t.After(now.Add(ClockSlack))
}

// Fill is what an event has left to say of a node the store has: all but what is outdated
// (Outdated), and of a late event the name only if the node has none.
func Fill(stored, n ontology.Node, late bool, lateClaim func(key string) bool) ontology.Node {
	if late {
		n.Label = stored.Label
		if stored.Name != "" {
			n.Name = stored.Name
		}
	}
	if skip, add := Fit(stored.Properties, n.Properties, late, lateClaim); len(skip)+len(add) > 0 {
		n.Properties = maps.Clone(n.Properties)
		for _, k := range skip {
			delete(n.Properties, k)
		}
		maps.Copy(n.Properties, add)
	}
	return n
}

// Fit is how a write goes with what is stored: the keys to leave out, of which the node knows
// better (Outdated), and what changes besides (consequences).
func Fit(stored, written map[string]any, late bool, lateClaim func(key string) bool) (skip []string, add map[string]any) {
	skip = Outdated(stored, written, late, lateClaim)
	if len(skip) > 0 {
		written = maps.Clone(written)
		for _, k := range skip {
			delete(written, k)
		}
	}
	return skip, consequences(stored, written)
}

// OriginWriter is an OPTIONAL Store capability: a batch write (see BatchWriter) that
// also records the origin of every element it writes, parked edges included. That
// record is what a Sweeper retracts by; a store that keeps none never sweeps anything.
//
// It is also what keeps reports in order. A message the store could not take is tried
// again on a clock of its own, so a report can land after a newer one of the same source.
// Where o's source has asserted an element since o.Seen, a node takes from this write only
// what it lacks (Fill), and an edge stays as it is. A claim goes by the origin of that claim
// (IsClaim), and an alert by its own time. When a
// newer snapshot of o's scope has been swept, the write changes nothing: what it left out
// must not come back. What other sources said does not count, and equal times are not late:
// all the messages of one snapshot carry the same.
type OriginWriter interface {
	UpsertBatchFrom(ctx context.Context, o Origin, nodes []ontology.Node, edges []ontology.Edge) error
}

// SweepStats reports what a sweep took out of the graph.
type SweepStats struct {
	Nodes int // nodes no source asserts any more
	Edges int // edges no source asserts any more, or that went with a removed node
	// Parked counts edges another source still asserts that joined a removed node. They
	// wait for it (EdgeParker), and land again if it comes back.
	Parked int
	// Claims counts what the source had said of an asset that stays, and says no more
	// (claims.go).
	Claims int
}

// Removed reports whether the sweep changed the graph.
func (s SweepStats) Removed() bool { return s.Nodes+s.Edges+s.Parked+s.Claims > 0 }

// Sweeper is an OPTIONAL Store capability: apply the omissions of a complete snapshot.
//
// Sweep withdraws the (source, scope) origin from every element it was recorded on
// before taken - everything the source asserted in that scope and did not assert again
// in the snapshot taken then - and with it the origin of the scope's partial reads
// (PartialScope). An element left with no origin at all is removed: nobody
// says it exists any more. Removing a node removes its edges; one that another origin
// still asserts is parked rather than lost. The store remembers taken, for a report of the
// scope from before it that lands afterwards (OriginWriter).
//
// Two things are never swept. An element that was never given an origin - written
// before provenance existed, or through a path that records none - is not a candidate:
// nothing says who owned it, so only staleness pruning may take it. And an empty scope
// is refused: it is the partial observations' scope, which omission does not retract.
type Sweeper interface {
	Sweep(ctx context.Context, source, scope string, taken time.Time) (SweepStats, error)
}

// ErrEmptyScope is returned by a Sweep for the empty scope.
var ErrEmptyScope = errors.New("a sweep needs a scope: partial observations are never retracted by omission")

// RemovalEpocher is an OPTIONAL Store capability: a counter that moves whenever
// something is removed from the graph, by any replica. A consumer that patches a cached
// snapshot from deltas (which carry no deletions) watches it and rebuilds when it moves.
type RemovalEpocher interface {
	RemovalEpoch(ctx context.Context) (int64, error)
}

// SharedVersioner is an OPTIONAL Store capability: a write version kept in the store
// itself, so every replica reads the same one, and whichever replica wrote. It moves when a
// write, a prune or a sweep changes what an analysis reads - and, unlike VersionedStore's,
// not when a write puts back what was already there or only refreshes last_seen.
//
// A consumer that skips work while the graph is unchanged watches it rather than its own
// process's write count, which another replica's writes never move.
type SharedVersioner interface {
	GraphVersion(ctx context.Context) (int64, error)
}

// PathStore is an OPTIONAL Store capability: compute internet-exposed →
// crown-jewel routes inside the database (e.g. AGE's Cypher variable-length
// match over native node properties) instead of pulling the whole graph and
// running a client-side traversal. Stores that don't implement it fall back to
// Snapshot + the in-process traversal. `maxHops` bounds path length.
type PathStore interface {
	CriticalPaths(ctx context.Context, maxHops int) ([]RawPath, error)
}

// ErrEndpointsMissing is wrapped by a write that could not place an edge because one
// of its endpoints is not in the graph yet. It is worth a redelivery - the node it
// waits for may be in an event still on its way - and it never stops the rest of the
// event: every node and every other edge is written first.
var ErrEndpointsMissing = errors.New("edge endpoint(s) not in the graph yet")

// BatchWriter is an OPTIONAL Store capability: write an event's nodes, then its edges,
// as one unit. A store with a per-write cost - a transaction, a round trip - pays it
// once per event instead of once per element. An edge whose endpoint is missing is
// skipped and everything else is written; a store that is also an EdgeParker parks
// that edge and returns nil, any other returns an error wrapping ErrEndpointsMissing.
type BatchWriter interface {
	UpsertBatch(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) error
}

// PendingEdgeTTL is how long a parked edge waits for its missing endpoint before it is
// dropped. A week: past that, the node it names is not late, it is not coming, and the
// feed that sent the edge will send it again if it is still true.
const PendingEdgeTTL = 7 * 24 * time.Hour

// EdgeParker is an OPTIONAL Store capability: a batch write parks an edge whose endpoint
// is not in the graph yet, instead of refusing it, and writes it in the same write that
// brings the endpoint - whichever event, feed or replica that comes from.
//
// It replaces redelivery for this case. The broker used to hand the whole event back up
// to eight times over four minutes, rewriting everything else in it each time, and then
// dead-lettered it - so an edge whose node arrived five minutes later, from another feed
// or in another chunk of the same one, was lost. A parked edge waits PendingEdgeTTL, and
// costs nothing while it does.
//
// PendingEdges returns up to limit of the edges still waiting, oldest first, and how many
// there are in all.
type EdgeParker interface {
	PendingEdges(ctx context.Context, limit int) ([]ontology.Edge, int, error)
}

// Store is the persistence contract for the graph core. Writes are idempotent
// upserts keyed by node/edge identity so re-ingesting the same scan is safe.
type Store interface {
	// UpsertNode creates or updates a vertex by its ID, merging properties
	// with previous observations (see MergeProps).
	UpsertNode(ctx context.Context, n ontology.Node) error
	// UpsertEdge creates or updates a directed relationship between two nodes. A
	// write replaces the edge with the same type and endpoints, except that a guess
	// never replaces a fact (see Supersedes).
	// It returns an error wrapping ErrEndpointsMissing when either endpoint is not
	// in the graph yet: the broker redelivers the event with backoff, so the edge
	// lands once its nodes arrive (eventual consistency instead of dangling edges).
	UpsertEdge(ctx context.Context, e ontology.Edge) error
	// Snapshot returns the full graph for traversal/visualization, its flags settled (see
	// Settled), as every read that hands out nodes does.
	Snapshot(ctx context.Context) (Snapshot, error)
	// Ping verifies the backend is reachable.
	Ping(ctx context.Context) error
	// Close releases resources.
	Close() error
}

// ClampProbability keeps an edge probability in the (0,1] the scoring assumes: a missing
// or non-positive weight stays traversable but costly rather than making -ln(p)
// infinite, and anything above 1 is a bad input, not a certainty. The analyzer reads
// every probability through it, and a store that keeps the clamped value (AGE's `p`)
// clamps with it too, so either store gives the analyzer the same weights.
func ClampProbability(p float64) float64 {
	if p <= 0 {
		return 0.01
	}
	if p > 1 {
		return 1
	}
	return p
}

// Inferred reports whether an edge is a join a source guessed rather than one a tool
// stated: a guessed join records how it was resolved (ontology.PropResolutionMethod).
func Inferred(e ontology.Edge) bool {
	_, ok := e.Properties[ontology.PropResolutionMethod]
	return ok
}

// Supersedes is the Store contract's rule for two writes of the same edge: the later
// replaces the earlier, except that a guess never replaces a fact.
//
// Two sources can describe one step - Custodian and the network feed both draw
// instance --ASSUMES--> role - and when only one of them had to guess, letting the last
// write win made the step depend on arrival order: a guess at 0.45 overwrote a stated
// 0.9. An inferred edge that lands on a stated one only refreshes its last-seen stamp;
// a stated edge replaces an inferred one, and the labels that said it was a guess go
// with it. Every implementation must apply it wherever an edge lands.
func Supersedes(incoming, stored ontology.Edge) bool {
	return !Inferred(incoming) || Inferred(stored)
}

// MergeProps overlays b onto a without mutating either map. It is the Store
// contract's property-merge rule: upserting a node accumulates properties from
// successive observations (later writes win per key), so a stub re-upsert can
// never erase what another collector recorded; a nil value takes a property out. Every
// implementation must apply it in UpsertNode. What several sources say of one asset has a
// key for each (claims.go).
func MergeProps(a, b map[string]any) map[string]any {
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if v == nil {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

// VersionedStore wraps a Store with a monotonically increasing write version,
// letting consumers (the analyzer) skip work when nothing changed since their
// last read. It counts successful writes made through this process; writers
// outside the process are invisible to it - acceptable while normalization is
// the single writer.
type VersionedStore struct {
	Store
	version atomic.Int64
}

func NewVersionedStore(s Store) *VersionedStore { return &VersionedStore{Store: s} }

func (v *VersionedStore) UpsertNode(ctx context.Context, n ontology.Node) error {
	err := v.Store.UpsertNode(ctx, n)
	if err == nil {
		v.version.Add(1)
	}
	return err
}

func (v *VersionedStore) UpsertEdge(ctx context.Context, e ontology.Edge) error {
	err := v.Store.UpsertEdge(ctx, e)
	if err == nil {
		v.version.Add(1)
	}
	return err
}

// UpsertBatch writes through the wrapped store's BatchWriter when it has one, and
// element by element otherwise. The version moves whenever something was written -
// including a batch that landed everything but an edge still waiting for its endpoint.
func (v *VersionedStore) UpsertBatch(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) error {
	bw, ok := v.Store.(BatchWriter)
	if !ok {
		return upsertEach(ctx, v, nodes, edges) // through v, so each write counts
	}
	err := bw.UpsertBatch(ctx, nodes, edges)
	if (err == nil || errors.Is(err, ErrEndpointsMissing)) && len(nodes)+len(edges) > 0 {
		v.version.Add(1)
	}
	return err
}

// Version returns the current write counter.
func (v *VersionedStore) Version() int64 { return v.version.Load() }

// Prune delegates to the wrapped store's Pruner (when it has one) and bumps the
// write version when anything was removed, so the analyzer's change-detection
// recomputes and the dashboard refetches - a deletion is a graph change just like
// a write, even though it doesn't flow through UpsertNode/UpsertEdge.
func (v *VersionedStore) Prune(ctx context.Context, before time.Time) (PruneStats, error) {
	p, ok := v.Store.(Pruner)
	if !ok {
		return PruneStats{}, nil
	}
	stats, err := p.Prune(ctx, before)
	if err == nil && stats.Removed() {
		v.version.Add(1)
	}
	return stats, err
}

// UpsertBatchFrom writes through the wrapped store's OriginWriter, recording o on every
// element; a store without one gets a plain batch write and records nothing.
func (v *VersionedStore) UpsertBatchFrom(ctx context.Context, o Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	ow, ok := v.Store.(OriginWriter)
	if !ok {
		return v.UpsertBatch(ctx, nodes, edges)
	}
	err := ow.UpsertBatchFrom(ctx, o, nodes, edges)
	if (err == nil || errors.Is(err, ErrEndpointsMissing)) && len(nodes)+len(edges) > 0 {
		v.version.Add(1)
	}
	return err
}

// Sweep delegates to the wrapped store's Sweeper and bumps the write version when it
// removed anything. A store that is not a Sweeper sweeps nothing.
func (v *VersionedStore) Sweep(ctx context.Context, source, scope string, taken time.Time) (SweepStats, error) {
	sw, ok := v.Store.(Sweeper)
	if !ok {
		return SweepStats{}, nil
	}
	stats, err := sw.Sweep(ctx, source, scope, taken)
	if err == nil && stats.Removed() {
		v.version.Add(1)
	}
	return stats, err
}

// As reports whether s has the optional capability C - Pruner, DeltaStore, EdgeParker,
// PathStore, RemovalEpocher, SharedVersioner - and returns it if so. Capabilities are not
// promoted through the VersionedStore wrapper, so As looks through it to the store it
// wraps; one the wrapper implements itself (Pruner: its Prune moves the write version)
// is returned from the wrapper.
func As[C any](s Store) (C, bool) {
	for {
		if c, ok := s.(C); ok {
			return c, true
		}
		vs, ok := s.(*VersionedStore)
		if !ok {
			var none C
			return none, false
		}
		s = vs.Store
	}
}

// ApplyEvent upserts every node and edge carried by an event. Nodes are written
// before edges so edge endpoints always exist. Each element is stamped with the
// event's observation time (last_seen) so the staleness pruner can later tell a
// still-present asset from one that fell out of the feeds.
//
// A store that is a BatchWriter gets the whole event in one call. An edge whose
// endpoint is not in the graph yet no longer stops the event where it stands: the
// nodes and the other edges are written, and the error returned afterwards (wrapping
// ErrEndpointsMissing) earns the event a redelivery for the edges that are left. It
// used to return at the first such edge, so every edge listed after it waited on a
// node it had nothing to do with - and was lost with it if that node never came.
func ApplyEvent(ctx context.Context, s Store, ev ontology.Event) error {
	received := ev.Received
	if received.IsZero() {
		received = time.Now()
	}
	seen := ev.ObservedAt
	// Seen at a time still to come, an element would not go stale until then.
	if seen.IsZero() || seen.After(received.Add(ClockSlack)) {
		seen = received
	}
	ts := seen.Unix()

	// The ontology is a closed set and this is the single writer, so this is where the
	// contract holds for every backend. It was previously checked only by the Apache
	// AGE store, which left the in-memory default - what the demo runs - accepting any
	// string as a label or an edge type, while downstream code (the AI prompt renderer,
	// the Cypher builder) assumes the closed set.
	//
	// A value outside the vocabulary is DROPPED, not returned as an error: an error
	// Naks the event and the broker redelivers it, so one malformed node would loop
	// forever. The endpoint-missing error below stays an error precisely because that
	// one IS worth redelivering - the node it waits for is still arriving.
	dropped := map[string]bool{}
	proposal := ev.CarriesPRContext() && !ev.Merged
	number := "" // of the pull request, which not every node of its report carries
	for _, n := range ev.Nodes {
		number = cmp.Or(number, changeNumber(n.Properties))
	}
	nodes := make([]ontology.Node, 0, len(ev.Nodes))
	for _, n := range ev.Nodes {
		if !ontology.IsValidLabel(n.Label) {
			slog.Warn("dropping node outside the ontology",
				"id", n.ID, "label", ontology.Truncate(string(n.Label)), "source", ev.Source)
			dropped[n.ID] = true
			continue
		}
		n.Properties = withLastSeen(n.Properties, ts)
		claim(n.Properties, ev.Source, number, proposal, ev.Merged)
		dateAlert(n.Properties, received)
		nodes = append(nodes, n)
	}
	edges := make([]ontology.Edge, 0, len(ev.Edges))
	for _, e := range ev.Edges {
		// An edge to a node this event dropped can never land, so it is dropped with it
		// rather than left to fail the endpoint check and be redelivered forever.
		if !ontology.IsValidEdgeType(e.Type) || dropped[e.From] || dropped[e.To] {
			slog.Warn("dropping edge outside the ontology",
				"type", ontology.Truncate(string(e.Type)), "from", e.From, "to", e.To, "source", ev.Source)
			continue
		}
		e.Properties = withLastSeen(e.Properties, ts)
		edges = append(edges, e)
	}
	// Who says so. A snapshot's elements carry its scope and the time it was taken, so
	// the sweep that follows it can tell what it asserted from what it left out.
	origin := Origin{Source: ev.Source, Seen: received}
	if proposal {
		// What a change says and what runs are two stories, each with an order of its own.
		origin.Source += " (proposed)"
	}
	if sn := ev.Snapshot; sn != nil && sn.Scope != "" {
		origin.Scope = sn.Scope
		if !sn.Taken.IsZero() {
			origin.Seen = sn.Taken
		}
	} else if ev.PartialOf != "" {
		origin.Scope = PartialScope(ev.PartialOf)
	}
	if ow, ok := s.(OriginWriter); ok {
		return ow.UpsertBatchFrom(ctx, origin, nodes, edges)
	}
	if bw, ok := s.(BatchWriter); ok {
		return bw.UpsertBatch(ctx, nodes, edges)
	}
	return upsertEach(ctx, s, nodes, edges)
}

// upsertEach is the element-by-element write for a store that is not a BatchWriter,
// with the same contract: nodes, then every edge that can land, then an error wrapping
// ErrEndpointsMissing for the ones that could not.
func upsertEach(ctx context.Context, s Store, nodes []ontology.Node, edges []ontology.Edge) error {
	for _, n := range nodes {
		if err := s.UpsertNode(ctx, n); err != nil {
			return err
		}
	}
	var waiting []ontology.Edge
	for _, e := range edges {
		if err := s.UpsertEdge(ctx, e); err != nil {
			if errors.Is(err, ErrEndpointsMissing) {
				waiting = append(waiting, e)
				continue
			}
			return err
		}
	}
	return EndpointsMissing(waiting)
}

// EndpointsMissing reports the edges a write had to leave out, or nil if there were
// none. The first one is named, so the log line says what the event is waiting for.
func EndpointsMissing(waiting []ontology.Edge) error {
	if len(waiting) == 0 {
		return nil
	}
	e := waiting[0]
	return fmt.Errorf("%d edge(s) left for a redelivery, e.g. %s %s->%s: %w",
		len(waiting), e.Type, e.From, e.To, ErrEndpointsMissing)
}

// withLastSeen returns a copy of props with the last_seen stamp set, without
// mutating the caller's map (the event may be retained/redelivered).
func withLastSeen(props map[string]any, ts int64) map[string]any {
	out := make(map[string]any, len(props)+1)
	for k, v := range props {
		out[k] = v
	}
	out[ontology.PropLastSeen] = ts
	return out
}
