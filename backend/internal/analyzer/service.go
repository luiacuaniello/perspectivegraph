package analyzer

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/internal/outbound"
	"github.com/luiacuaniello/perspectivegraph/internal/policy"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Sink receives the critical paths found on each analysis pass of a tenant (e.g. the
// action layer that posts PR comments and commit statuses). It is optional, it runs on the
// replica that holds the tenant only (see Partition), and it is called on every pass that
// replica computes - with no paths too, which is how a commit status that was red learns
// that its route is gone.
type Sink interface {
	OnCriticalPaths(ctx context.Context, tenant string, paths []AttackPath)
}

// PassObserver sees every pass this replica computes, before the sink acts on it. It is for
// state built from the sequence of passes - which routes were there before a commit
// arrived - that must not start from nothing when another replica takes the tenant over:
// see PassRecorder and PassResumer.
type PassObserver interface {
	ObservePass(tenant string, snap graph.Snapshot, paths []AttackPath)
}

// PassRecorder is a PassObserver whose state outlives the process. The replica holding the
// tenant records it once a pass is observed, before it shares the pass and before the sink
// acts on it; a replica that starts, follows the tenant or takes it over resumes from what
// was recorded, rather than from nothing.
type PassRecorder interface {
	RecordPass(ctx context.Context, tenant string) error
}

// riskSeed fixes the Monte Carlo seed for the cached, per-pass risk simulation
// so the dashboard sees stable numbers between polls (and we don't recompute it
// on every request - only once per analyzer pass).
const riskSeed = 1

// DefaultMaxHops bounds the length of attack paths the DB-side finder enumerates.
// Real attack chains are short; this also keeps AGE's variable-length match cheap.
const DefaultMaxHops = 12

// forceRescanEvery bounds how long a replica can rely on its per-process write
// counter before recomputing anyway. The version counter only sees writes made
// *through this process*, so in a multi-replica deployment a replica that didn't
// ingest the change would otherwise serve a stale cache; forcing a periodic
// rescan re-reads the shared graph. At a 30s interval, 10 ⇒ ≤5 min staleness.
const forceRescanEvery = 10

// forceRescanShared is forceRescanEvery for a store that keeps its version itself
// (graph.SharedVersioner): every replica sees every write there, so the rescan is only a
// safety net - against a graph changed behind the store's back - and an hour at 30 s.
const forceRescanShared = 120

// lateTicks is how many intervals later than the forced rescan a pass may come before the
// analysis counts as stopped (Status.Stale). A round over the tenants takes its time too: see overdue.
const lateTicks = 10

// owedFor is how long, at least, a replica that led for all tenants keeps what it could not tell, in case
// it leads again soon (see expired). The server takes half a minute to free the lead of a session that is
// gone, and a pass that was cut runs again after 1, 2 and 4 ticks.
const owedFor = 5 * time.Minute

// A graph kept in memory is empty after a restart, and its feeds come back one at a time: a
// daily scan within a day. So a route that is missing from it is closed only refillTime after
// the start - or once it has not been listed for unseenTime, since an engine on a laptop may
// never run for a whole day.
const (
	refillTime = 24 * time.Hour
	unseenTime = 7 * 24 * time.Hour
)

// Leader reports whether this process should perform at-most-once external
// actions (drift webhooks, PR comments) when every replica analyses every tenant - the
// default, without a Partition. In a single-replica deploy it is always true; with
// replicas, a leader election makes exactly one process the actor.
type Leader interface {
	IsLeader(ctx context.Context) bool
}

type alwaysLeader struct{}

func (alwaysLeader) IsLeader(context.Context) bool { return true }

// tenantState caches one tenant's latest analysis.
type tenantState struct {
	// What the API serves: the latest complete pass. Its paths, violations and risk are
	// published together when its risk simulation is done, so a reader never gets one
	// pass's paths with another's risk.
	latest     []AttackPath
	risk       RiskSimulation
	violations []policy.Violation
	analyzedAt time.Time
	assets     int   // how many the published pass read (Status.Assets)
	version    int64 // the store version the published pass read
	shared     bool  // version is the store's own, the same on every replica
	passes     int64
	alertEnd   time.Time // when the first live alert the pass saw stops counting; change detection's too
	// How long that pass took, and when the ticks bring the next one if nobody writes and nothing
	// holds them up (see overdue).
	took  time.Duration
	dueBy time.Time

	// What the merge gate reads (see Pass): the latest pass's paths, published before its
	// simulation runs. Its commit index is replaced each pass, never mutated.
	gate Pass

	lastVersion int64 // the version the latest analysed pass read, for change detection
	skips       int   // consecutive version-unchanged ticks skipped
	hasRun      bool

	// The session that says that this replica holds the tenant can drop during a pass, or while a
	// message waits, and come back at the next tick. Another pass runs then (dropped).
	again bool      // since the last pass began, something that one found did not get out
	tries int       // the passes in a row that this happened to: the pause before the next doubles each time
	owed  time.Time // since when what the passes found is not told, nor in the history; zero: it is
	acts  bool      // this replica held the tenant when it was to tell the last pass

	decided          map[string]bool // the ids in latest that a decision covered: change detection's too
	decisions        map[string]bool // every id one covers, as last read (WithDecisions)
	decisionsFailing bool            // the last read failed, and decisions is the answer before it

	// The numbers of the passes gate and latest are, as shared (WithPassStore): saved by
	// this replica, or loaded from the one that holds the tenant. 0 when not shared.
	gateSeq int64
	apiSeq  int64

	// Staleness pruning bookkeeping.
	lastPrune    time.Time // when the pruner last ran for this tenant
	lastPrunedAt time.Time // when it last actually removed something
	prunedNodes  int       // lifetime stale nodes removed
	prunedEdges  int       // lifetime stale edges removed

	// Incremental-snapshot cache (only used when WithIncremental is on and the
	// store supports deltas). The analyzer goroutine is the single writer, like
	// the other non-locked fields above.
	cacheNodes      map[string]ontology.Node // resident graph, patched by deltas
	cacheEdges      map[edgeID]ontology.Edge
	cacheValid      bool  // a full snapshot has seeded the cache
	snapWatermark   int64 // unix seconds; next delta fetches last_seen >= this
	passesSinceFull int   // forces a periodic full re-read (drift safety net)
	removalEpoch    int64 // the store's removal epoch the cache was built at
}

// dropped has another pass run, though nobody writes, for something that did not get out: to the
// chat, a forge, the history or the other replicas. Caller holds the lock.
func (st *tenantState) dropped() {
	if !st.again {
		st.again = true
		st.tries++
	}
}

// edgeID keys an edge in the incremental cache by its identity (type + endpoints),
// matching the stores' upsert key so a delta overwrites the right entry.
type edgeID struct {
	typ      ontology.EdgeType
	from, to string
}

// Service re-computes attack paths per tenant on an interval and caches the
// latest result so the API can serve it without recomputing per request.
type Service struct {
	manager  *graph.Manager
	started  time.Time
	interval time.Duration
	sink     Sink
	policy   *policy.Engine
	alerts   *outbound.Line[notify.DriftEvent]
	leader   Leader
	part     Partition // which tenants this replica analyses (nil: every one)
	passes   PassStore // where the passes are shared among the replicas (nil: not shared)
	maxHops  int
	dbPaths  bool // compute critical paths in the DB (opt-in) instead of in-process Dijkstra

	workers     int  // per-seed pathfinding parallelism (0 = auto = GOMAXPROCS)
	incremental bool // patch a cached snapshot from deltas instead of re-reading the whole graph each pass

	ttl        time.Duration // staleness TTL; 0 disables pruning
	pruneEvery time.Duration // how often to prune a tenant's graph

	history  history.Temporal // temporal store (path lifecycle + posture trend)
	observer PassObserver     // sees every computed pass (nil: none)
	// calibrator, when set, returns a tenant's current calibration headline so each
	// pass can sample the calibration trend into history. Injected (the analyzer
	// doesn't depend on the validation store directly).
	calibrator func(tenant string) (brier, ece float64, samples int)
	// decisions, when set, returns the ids of the routes somebody has decided on, so the
	// pass lists what such a decision would hide. Injected, like calibrator.
	decisions func(ctx context.Context, tenant string) (map[string]bool, error)
	// suppressed, when set, returns the suppressions in force: no drift alert names their routes.
	suppressed func(ctx context.Context, tenant string) (map[string]suppress.Record, error)

	followEvery   time.Duration
	followFailing bool // the last look for shared passes failed; read by the following goroutine only

	// Of the analysing goroutine, for all the tenants.
	next string    // the first tenant that the last round left out, and the first of the next one; "": none
	away bool      // the database did not answer when a pass last asked for the version of a graph
	back time.Time // when it answered again

	mu     sync.RWMutex
	states map[string]*tenantState
	owned  map[string]bool // the tenants this replica analyses, as last assigned
}

// graphVersion reads the version a pass compares to the last one it published. The store's
// own version, when it keeps one (shared), is every replica's; otherwise the version is
// this process's write count. A store whose version cannot be read (ok false) is taken as
// changed.
func (s *Service) graphVersion(ctx context.Context, tenant string, store graph.Store) (version int64, ok, shared bool) {
	if sv, has := graph.As[graph.SharedVersioner](store); has {
		v, err := sv.GraphVersion(ctx)
		if err != nil {
			slog.Warn("analyzer: graph version unreadable; analysing anyway", "tenant", tenant, "err", err)
			return 0, false, true
		}
		return v, true, true
	}
	if vs, has := store.(*graph.VersionedStore); has {
		return vs.Version(), true, false
	}
	return 0, false, false
}

func NewService(manager *graph.Manager, interval time.Duration, sink Sink) *Service {
	if interval <= 0 {
		// time.NewTicker panics on non-positive intervals; config validates
		// too, but guard here so no caller can crash the analyzer loop.
		interval = 30 * time.Second
	}
	own, _ := history.New("") // in memory, which cannot fail
	s := &Service{manager: manager, started: time.Now(), interval: interval, sink: sink,
		history: own, leader: alwaysLeader{}, maxHops: DefaultMaxHops,
		followEvery: followEvery, states: map[string]*tenantState{}, owned: map[string]bool{}}
	return s.WithNotifier(notify.Noop{})
}

// WithMaxHops bounds the length of the attack paths that the DB-side finder looks for
// (WithDBPaths): the in-process search has no limit. A non-positive value keeps the default.
// Returns the service for chaining.
func (s *Service) WithMaxHops(h int) *Service {
	if h > 0 {
		s.maxHops = h
	}
	return s
}

// WithTTL enables staleness pruning: nodes/edges not observed within d are
// removed, by the replica that holds the tenant, so assets that left the source
// feeds stop producing phantom attack paths. A non-positive d disables pruning (the
// default). The pruner runs at most once per derived cadence (≈ d/6, clamped to
// [interval, 1h]) so it isn't re-scanning every pass. Returns the service for chaining.
func (s *Service) WithTTL(d time.Duration) *Service {
	if d <= 0 {
		s.ttl = 0
		return s
	}
	s.ttl = d
	every := d / 6
	if every < s.interval {
		every = s.interval
	}
	if every > time.Hour {
		every = time.Hour
	}
	s.pruneEvery = every
	return s
}

// WithHistory attaches the temporal store; each pass records the open paths'
// lifecycle (for age/MTTR/reopens) and a posture sample (for the trend). What is
// recorded as open is also what the drift alerts have told: without a store, the
// service keeps one in memory. Returns the service for chaining.
func (s *Service) WithHistory(h history.Temporal) *Service {
	if h != nil {
		s.history = h
	}
	return s
}

// WithPassObserver shows o every pass the analyzer computes, on every replica. Returns
// the service for chaining.
func (s *Service) WithPassObserver(o PassObserver) *Service {
	s.observer = o
	return s
}

// WithCalibrator injects a function returning a tenant's current calibration headline
// (Brier/ECE/sample-count), so each pass samples the calibration trend into history -
// letting an operator watch the evidence accumulate. Nil disables it. Returns the
// service for chaining.
func (s *Service) WithCalibrator(f func(tenant string) (brier, ece float64, samples int)) *Service {
	s.calibrator = f
	return s
}

// WithDecisions injects a function returning the ids of a tenant's routes that somebody has
// decided on: suppressed, or refuted by a test. The search finds one route between an entry
// and a sensitive asset, so without it such a decision would take the next route between the
// two off the list with the one it is about (see besideDecided). Nil disables it. Returns the
// service for chaining.
func (s *Service) WithDecisions(f func(ctx context.Context, tenant string) (map[string]bool, error)) *Service {
	s.decisions = f
	return s
}

// Decided returns the ids of a tenant's routes that somebody has decided on, by the rule the
// passes list routes by (WithDecisions).
func (s *Service) Decided(ctx context.Context, tenant string) (map[string]bool, error) {
	if s.decisions == nil {
		return nil, nil
	}
	return s.decisions(ctx, tenant)
}

// WithDBPaths opts into computing critical paths in the database (AGE Cypher)
// instead of the default in-process Dijkstra. Off by default: the variable-length
// enumeration is unbounded in the worst case, so it's reserved for graphs an
// operator knows are bounded. Returns the service for chaining.
func (s *Service) WithDBPaths(on bool) *Service {
	s.dbPaths = on
	return s
}

// WithWorkers sets how many goroutines fan out the per-seed shortest-path searches
// each pass. n <= 0 keeps the automatic default (GOMAXPROCS). The per-seed Dijkstra
// runs are independent reads over an immutable adjacency, so this scales the
// dominant per-pass cost on a large graph with many entry points without changing
// the result. Returns the service for chaining.
func (s *Service) WithWorkers(n int) *Service {
	s.workers = n
	SetPathWorkers(n)
	return s
}

// WithIncremental opts into incremental snapshotting: instead of re-reading the
// whole graph every pass, the analyzer keeps a resident snapshot and patches it
// with just the elements observed since the last pass (a store delta). It still
// recomputes all paths - attack paths can change non-locally - but avoids the full
// fetch + deserialization, the dominant cost on a large AGE graph. A full re-read
// still happens on the first pass, whenever the pruner removed something (deltas
// carry no deletions), periodically as a drift safety net, and if a delta fetch
// errors. A no-op for stores without delta support. Returns the service for chaining.
//
// The engine does not turn it on (ANALYZER_INCREMENTAL is ignored). A delta holds what was
// observed since the last pass, and an asset can be written long after it was observed: a
// later part of a large report, a scan of an earlier date. The pass then misses it until the
// next full read. It needs the time of the write, which no store keeps.
func (s *Service) WithIncremental(on bool) *Service {
	s.incremental = on
	return s
}

// WithLeader gates external side-effects (drift alerts, PR comments) on
// leadership, so multiple replicas don't duplicate them, when every replica analyses every
// tenant: a Partition (WithPartition) gates them on the tenant instead. Returns the service
// for chaining; a nil leader keeps the default (always leader).
func (s *Service) WithLeader(l Leader) *Service {
	if l != nil {
		s.leader = l
	}
	return s
}

// WithPolicy attaches an invariant engine; its violations are recomputed on
// every analysis pass. Returns the service for chaining.
func (s *Service) WithPolicy(e *policy.Engine) *Service {
	s.policy = e
	return s
}

// WithNotifier attaches a drift-alert notifier (e.g. a Slack webhook). An alert that does not get
// through is carried by the next. Returns the service for chaining.
func (s *Service) WithNotifier(n notify.Notifier) *Service {
	if n == nil {
		return s
	}
	s.alerts = outbound.New("drift alert", notify.Join, func(ctx context.Context, tenant string, ev notify.DriftEvent) error {
		ev = s.unsuppressed(ctx, ev)
		// One that is on its way when the engine stops is not called back.
		err := n.Notify(context.WithoutCancel(ctx), ev)
		if err != nil {
			metrics.OutboundFailures.WithLabelValues("alert").Inc()
		}
		if httpx.Refused(err) {
			// For what it says, and not for the moment. Kept, it would be refused each time,
			// longer by the news of the day, and hold up what comes after it.
			slog.Error("the drift webhook refuses the alert, also without names: nobody is told of these paths, and the dashboard has them",
				"tenant", tenant, "appeared", len(ev.Appeared), "resolved", len(ev.Resolved), "err", httpx.Reason(err))
			return nil
		}
		return err
	})
	return s
}

// WithSuppressed injects a function returning a tenant's suppressions in force, whose routes
// the drift alerts leave out. Nil disables it. Returns the service for chaining.
func (s *Service) WithSuppressed(f func(ctx context.Context, tenant string) (map[string]suppress.Record, error)) *Service {
	s.suppressed = f
	return s
}

// Latest returns the attack paths of a tenant's latest complete pass, the one LatestRisk,
// Violations and Status describe too.
func (s *Service) Latest(tenant string) []AttackPath {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.states[graph.NormalizeTenant(tenant)]
	if st == nil {
		return nil
	}
	out := make([]AttackPath, len(st.latest))
	copy(out, st.latest)
	return out
}

// LatestRisk returns the cached Monte Carlo risk simulation of a tenant's latest complete
// pass - so the dashboard never triggers a fresh simulation per poll.
func (s *Service) LatestRisk(tenant string) RiskSimulation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if st := s.states[graph.NormalizeTenant(tenant)]; st != nil {
		return st.risk
	}
	return RiskSimulation{}
}

// Pass is a tenant's latest pass as the merge gate reads it, in one go so its parts
// agree: the paths, when the pass read the graph, and the commits it saw there.
type Pass struct {
	// Paths has a route once, as the list does, and once more for a commit that only another
	// replica of one of its workloads carries (see forCommits).
	Paths []AttackPath
	// AnalyzedAt is when the pass read the graph: every write that had committed by then
	// is in it, and a later one may not be.
	AnalyzedAt time.Time
	commits    map[commitRef][]string
}

// CommitNodes returns the IDs of the nodes stamped with commit (slug, sha) in the graph
// the pass read - none when the pass did not see the commit. Asked of the pass and not
// of the live graph, it says whether the pass's paths account for the commit: an asset
// that reached the graph after the pass read it is in the graph, and in none of them.
func (p Pass) CommitNodes(slug, sha string) []string {
	return p.commits[commitRef{slug, sha}]
}

// Pass returns the tenant's latest pass as the merge gate reads it: published as soon as
// its paths are known, before the risk simulation the gate has no use for. The rest of
// the API - Latest, LatestRisk, Violations, Status - moves to the same pass when its
// simulation lands, seconds later on a large graph. Its paths are a copy; read it once and
// use its parts together.
func (s *Service) Pass(tenant string) Pass {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.states[graph.NormalizeTenant(tenant)]
	if st == nil {
		return Pass{}
	}
	p := st.gate
	p.Paths = make([]AttackPath, len(st.gate.Paths))
	copy(p.Paths, st.gate.Paths)
	return p
}

// commitRef names one commit of one repository, as an asset carries it (see
// ontology.StampedWith).
type commitRef struct{ slug, sha string }

// commitIndex lists, per commit, the nodes of the snapshot stamped with it: what the pass
// saw of each commit. A node carries at most one stamp, so it is no larger than the graph.
func commitIndex(snap graph.Snapshot) map[commitRef][]string {
	idx := map[commitRef][]string{}
	for _, n := range snap.Nodes {
		if k, ok := commitOn(n); ok {
			idx[k] = append(idx[k], n.ID)
		}
	}
	return idx
}

// commitOn reads the commit a node is stamped with, if it is.
func commitOn(n ontology.Node) (ref commitRef, ok bool) {
	ref.slug, _ = n.Properties[ontology.PropRepoSlug].(string)
	ref.sha, _ = n.Properties[ontology.PropCommitSHA].(string)
	return ref, ref.slug != "" && ref.sha != ""
}

// forCommits is found as the merge gate, the commit statuses and the comments read it. They ask
// about the assets a commit touched, and the replica a route is listed through need not be one:
// with the first path of each id it keeps any later one that brings a commit to it.
func forCommits(found []AttackPath) []AttackPath {
	type stamped struct {
		path   string
		commit commitRef // none for the path itself
	}
	had := map[stamped]bool{}
	return slices.DeleteFunc(slices.Clone(found), func(p AttackPath) bool {
		says := []stamped{{path: p.ID}}
		for _, n := range p.Nodes {
			if ref, ok := commitOn(n); ok {
				says = append(says, stamped{p.ID, ref})
			}
		}
		nothingNew := true
		for _, s := range says {
			nothingNew, had[s] = nothingNew && had[s], true
		}
		return nothingNew
	})
}

// Status is a cheap snapshot of a tenant's analysis state, for clients that poll
// to decide whether a full refetch is needed (avoids re-sending the whole graph
// every few seconds).
//
// It describes the pass the API serves, the latest complete one, and all of it moves at
// once when that pass's risk simulation lands: a client that refetches when Version or
// Passes moves gets paths, violations and risk from one pass. The merge gate reads the
// same pass earlier, through Pass.
type Status struct {
	// Version is the store version the pass read.
	Version int64
	Passes  int64
	// Fingerprint moves when the pass the API serves changes, and is the same on every
	// replica serving the same one: the graph version it read, where the store keeps the
	// version itself (graph.SharedVersioner), and after it what changes the routes without a
	// write: when the next live alert stops counting, and a hash of the routes decided on, if
	// there are any. Otherwise the version counts this process's writes and the passes this
	// process ran, so it is "version:passes" - one replica's. Empty before the first pass.
	Fingerprint string
	Paths       int
	// AnalyzedAt is when the pass read the graph (see Pass), and Assets how many it read: -1
	// when that is not known, of a pass that a replica of an earlier release shared.
	AnalyzedAt time.Time
	Assets     int
	// Stale is true when the next pass is overdue: a pass follows within a known time even on a
	// graph nobody writes to, so an older one means that the analysis fails, or that no replica
	// runs it. Every replica says the same: they work it out from the passes, which all of them have.
	Stale bool
	// Staleness pruning visibility (zero values when TTL pruning is off).
	PrunedNodes  int
	PrunedEdges  int
	LastPrunedAt time.Time
}

// Status returns the latest analysis status for a tenant.
func (s *Service) Status(tenant string) Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if st := s.states[graph.NormalizeTenant(tenant)]; st != nil {
		_, late := s.overdue(st)
		return Status{
			Version: st.version, Passes: st.passes, Fingerprint: st.fingerprint(),
			Paths: len(st.latest), AnalyzedAt: st.analyzedAt, Assets: st.assets,
			Stale:       late,
			PrunedNodes: st.prunedNodes, PrunedEdges: st.prunedEdges, LastPrunedAt: st.lastPrunedAt,
		}
	}
	return Status{}
}

// fingerprint is Status.Fingerprint.
func (st *tenantState) fingerprint() string {
	switch {
	case st.passes == 0:
		return ""
	case !st.shared:
		return strconv.FormatInt(st.version, 10) + ":" + strconv.FormatInt(st.passes, 10)
	}
	f := strconv.FormatInt(st.version, 10)
	if !st.alertEnd.IsZero() {
		f += ":" + strconv.FormatInt(st.alertEnd.Unix(), 10)
	}
	if len(st.decided) > 0 {
		f += ":" + strconv.FormatUint(fnv64(slices.Sorted(maps.Keys(st.decided))...), 16)
	}
	return f
}

// Violations returns the invariant violations from a tenant's latest complete pass.
func (s *Service) Violations(tenant string) []policy.Violation {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.states[graph.NormalizeTenant(tenant)]
	if st == nil {
		return nil
	}
	out := make([]policy.Violation, len(st.violations))
	copy(out, st.violations)
	return out
}

// Run computes immediately, then on every tick, until ctx is cancelled. With a pass store it
// first serves the passes already shared - its own from before a restart included, rather
// than nothing until its first pass, minutes on a large graph - and then keeps loading those
// of the tenants other replicas analyse.
func (s *Service) Run(ctx context.Context) error {
	if s.passes != nil {
		s.followOnce(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.follow(ctx)
		}()
		defer func() { <-done }()
	}
	s.runOnce(ctx)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			s.runOnce(ctx)
		}
	}
}

func (s *Service) runOnce(ctx context.Context) {
	tenants := s.assign(ctx)
	if len(tenants) == 0 {
		return // with no session either: it goes on where it stopped once there is one
	}
	from, _ := slices.BinarySearch(tenants, s.next)
	s.next = ""
	for _, tenant := range slices.Concat(tenants[from:], tenants[:from]) {
		s.runTenant(ctx, tenant)
	}
}

// leftOut has the next round begin with the first tenant whose turn came to nothing in this one, since
// the session with the leases had dropped by then. If every round began from the start, a tenant whose
// pass drops the session each time would keep those after it waiting for good.
func (s *Service) leftOut(tenant string) {
	if s.next == "" {
		s.next = tenant
	}
}

// overdue says whether the forced rescan of a tenant is due by the clock, and whether it is late.
// The ticks bring it at dueBy, or later by the time that a round over the tenants held them up. So
// the clock leaves them the longest round there is, in which every tenant is analysed as its last
// pass was. The pass can wait for its turn as long again; and once more if the replica stops
// meanwhile, for the one that takes the tenant over first ends its own round. Caller holds the lock.
func (s *Service) overdue(st *tenantState) (due, late bool) {
	over := time.Since(st.dueBy)
	if st.dueBy.IsZero() || over <= 0 {
		return false, false
	}
	round := s.round()
	return over > round, over > 3*round+lateTicks*s.interval
}

// round is how long the longest round over the tenants takes. Caller holds the lock.
func (s *Service) round() (long time.Duration) {
	for _, st := range s.states {
		long += st.took
	}
	return long
}

func (s *Service) runTenant(ctx context.Context, tenant string) {
	// The tenant's count exists from its first tick, at 0. An alert on a count that stands
	// still reads nothing where there is no series, and it stayed silent for a tenant whose
	// every pass had failed since the start.
	metrics.AnalyzerChecks.WithLabelValues(tenant)
	store, err := s.manager.For(ctx, tenant)
	if err != nil {
		slog.Error("analyzer: store unavailable", "tenant", tenant, "err", err)
		return
	}

	s.mu.Lock()
	st := s.states[tenant]
	if st == nil {
		st = &tenantState{}
		s.states[tenant] = st
	}
	s.mu.Unlock()

	// Staleness pruning runs before change-detection: assets go stale by the
	// passage of time, not by new writes, so a pass that would otherwise be
	// skipped (no writes) still needs to prune. A prune that removed anything
	// forces the recompute below (it bumps the store version via VersionedStore).
	pruned := s.maybePrune(ctx, tenant, store, st)

	// Trend and calibration samples go to the history only from a replica that records it
	// (recordsHistory): on a store every replica shares, the one that holds the tenant.
	records := s.recordsHistory(ctx, tenant)
	if !records {
		s.leftOut(tenant)
	}

	// Calibration trend: sample each pass (verdicts change independently of the graph,
	// so record it before change-detection can skip the rest of the work).
	if s.calibrator != nil && records {
		if b, e, n := s.calibrator(tenant); n > 0 {
			s.history.SampleCalibration(tenant, b, e, n)
		}
	}

	// Change detection: skip when nothing was written since the last pass, no alert has
	// stopped counting since - time does that, not a write - no decision on a route it
	// listed was taken or has ended, and what it found got out. A store that
	// keeps its version itself says so for every replica's writes; otherwise the version
	// counts this process's, and a periodic rescan bounds how long a replica that did not
	// ingest a change can serve a stale cache. The version is taken before the graph is
	// read, so a write during the read moves it past this one and the next tick
	// recomputes; it is recorded only when the pass publishes, so a pass that fails is
	// retried at the next tick rather than skipped.
	version, versioned, shared := s.graphVersion(ctx, tenant, store)
	if shared {
		if s.away && versioned {
			s.back = time.Now()
		}
		s.away = !versioned
	}
	// A graph in memory that nothing was written to since the start says nothing about the
	// routes, and there is nothing to record.
	blank := versioned && !shared && version == 0
	rescanEvery := forceRescanEvery
	if shared {
		rescanEvery = forceRescanShared
	}
	decided, expired := s.decidedRoutes(ctx, tenant, st), s.expired(st)
	if versioned {
		s.mu.RLock()
		ended := !st.alertEnd.IsZero() && !time.Now().Before(st.alertEnd)
		redecided := !maps.Equal(decidedAmong(st.latest, decided), st.decided)
		// The rescan comes by the clock too: where a round outlasts the interval, or the machine
		// slept, the ticks alone would bring it after the time at which readers are told that
		// the analysis has stopped.
		rescan, _ := s.overdue(st)
		due := !st.hasRun || version != st.lastVersion || st.skips >= rescanEvery || rescan || pruned > 0 || ended || redecided
		// What did not get out is handed over again after 1, 2, 4... ticks, if this replica can now. If
		// it is too late to tell it, the history has to get it all the same.
		again := st.again && (st.skips+1)>>(st.tries-1) > 0
		s.mu.RUnlock()
		if !due && !(again && (expired || s.Holds(ctx, tenant))) {
			st.skips++
			metrics.AnalyzerChecks.WithLabelValues(tenant).Inc()
			// The graph is steady, so don't recompute - but keep the exposure trend
			// continuous by sampling the cached posture (coalesced, flushes ~1/min).
			if records && !blank {
				s.mu.RLock()
				n, rp := len(st.latest)-len(besideOf(st.latest)), st.risk.AnyCompromiseProbability*100
				s.mu.RUnlock()
				s.history.SampleTrend(tenant, n, rp)
			}
			return
		}
	}
	// The session with the leases can drop inside a round over many tenants, and those left in it are
	// nobody's until the next tick. A pass could not be told, shared or recorded: it runs then.
	held := s.Holds(ctx, tenant)
	if s.part != nil && !held {
		s.leftOut(tenant)
		return
	}

	// The pass is dated here, before the graph is read: every write that committed by
	// this instant is in the snapshot below, and a later one may not be. It used to be
	// dated when it ended, which claimed for it every write that landed while it ran - and
	// a gate that waits for a pass newer than its own ingest took one that had read the
	// graph before the ingest arrived: zero paths, a green build for a commit that opened
	// a route. The date keeps the microseconds PostgreSQL keeps, cut down rather than
	// rounded: the replicas serving this pass read it back from the database, and a date
	// rounded there could come back later than the read - newer than an ingest it missed.
	start := time.Now()
	dated := start.UTC().Truncate(time.Microsecond)
	ctx, span := tracing.Start(ctx, "analyzer.pass", tracing.String("perspectivegraph.tenant", tenant))
	defer span.End()
	if versioned {
		span.SetAttributes(tracing.Int64("perspectivegraph.graph_version", version))
	}
	sctx, snapSpan := tracing.Start(ctx, "graph.snapshot")
	snap, err := s.acquireSnapshot(sctx, tenant, store, st, pruned > 0)
	snapSpan.SetAttributes(tracing.Int("perspectivegraph.nodes", len(snap.Nodes)), tracing.Int("perspectivegraph.edges", len(snap.Edges)))
	snapSpan.RecordError(err)
	snapSpan.End()
	if err != nil {
		span.RecordError(err)
		slog.Error("analyzer: snapshot failed", "tenant", tenant, "err", err)
		return
	}
	metrics.AnalyzerGraphNodes.WithLabelValues(tenant).Set(float64(len(snap.Nodes)))
	metrics.AnalyzerGraphEdges.WithLabelValues(tenant).Set(float64(len(snap.Edges)))
	if parker, ok := graph.As[graph.EdgeParker](store); ok {
		if _, waiting, err := parker.PendingEdges(ctx, 0); err == nil {
			metrics.GraphPendingEdges.WithLabelValues(tenant).Set(float64(waiting))
		}
	}
	// Critical paths via the in-process Dijkstra (default) or, when opted in, the
	// DB-side Cypher finder. The snapshot is needed regardless for the policy
	// invariants and the Monte Carlo risk model below.
	pfStart := time.Now()
	pctx, pfSpan := tracing.Start(ctx, "analyzer.pathfind")
	found := CriticalPathsVia(pctx, store, snap, s.maxHops, s.dbPaths)
	pathfind := time.Since(pfStart)
	// Triage: assign each path a composite priority and lead with the highest, so
	// the dashboard's default view (and attackPaths(limit:N)) is the actionable
	// Top-N, not a wall of every reachable route. A route seen through several replicas of
	// a workload is one finding, listed through the replica that ranks first.
	Prioritize(found)
	paths, gated := oncePerID(slices.Clone(found)), forCommits(found)
	pfSpan.SetAttributes(tracing.Int("perspectivegraph.paths", len(paths)))
	pfSpan.End()
	span.SetAttributes(tracing.Int("perspectivegraph.paths", len(paths)))

	var violations []policy.Violation
	if s.policy != nil {
		violations = s.policy.Evaluate(snap)
	}

	// Publish in two steps. First the gate's: the paths, the commits the pass saw and when
	// it read the graph. The simulation is most of a pass, seconds to minutes on a large
	// graph, and nothing the gate, the commit statuses or the drift alerts read needs it:
	// a gate polling prVerdict gets the new paths as soon as they exist. The rest of the
	// API keeps serving the previous pass, whole, until the simulation lands below - a
	// dashboard loaded in between would otherwise show this pass's routes beside the last
	// pass's risk, or on the first pass beside no risk at all.
	s.mu.Lock()
	first, prev, decidedBefore := st.gate.AnalyzedAt.IsZero(), slices.Concat(st.gate.Paths, besideOf(st.latest)), st.decided
	if !st.again || version != st.lastVersion {
		st.tries = 0 // all got out, or somebody wrote: the pauses begin again
	}
	st.again = false
	st.gate = Pass{Paths: gated, AnalyzedAt: dated, commits: commitIndex(snap)}
	st.hasRun = true
	if versioned {
		st.lastVersion = version
		st.skips = 0
	}
	s.mu.Unlock()
	metrics.AnalyzerCriticalPaths.WithLabelValues(tenant).Set(float64(len(paths)))

	// The observer's state is derived from the passes. The replica holding the tenant
	// records it below, before it shares the pass, and every other replica loads it with the
	// pass (PassResumer) - one that starts, or takes the tenant over, must know what each
	// commit found when it arrived. It hears the pass together with the paths: until it has,
	// a commit it has not met counts every route through it (impact.Ledger.Judge), so the
	// gap fails closed.
	if s.observer != nil {
		s.observer.ObservePass(tenant, snap, gated)
	}

	// External side-effects (drift alerts, PR comments) are at-most-once across the fleet:
	// only the replica holding the tenant fires them, so adding replicas never duplicates
	// outbound notifications.
	holder := s.Holds(ctx, tenant)
	span.SetAttributes(tracing.Bool("perspectivegraph.holder", holder))

	if r, ok := s.observer.(PassRecorder); ok && holder {
		if err := r.RecordPass(ctx, tenant); err != nil {
			slog.Warn("analyzer: the pass observer's state was not recorded; the next pass records it", "tenant", tenant, "err", err)
		}
	}

	// Then the pass goes to the other replicas, which serve it to the merge gate as soon as
	// they load it, a couple of seconds from now.
	var seq int64
	if s.passes != nil && holder {
		s.mu.RLock()
		gate := st.gate
		s.mu.RUnlock()
		if seq = s.saveGate(ctx, tenant, version, gate); seq > 0 {
			s.mu.Lock()
			st.gateSeq = seq
			s.mu.Unlock()
		}
	}

	// The sink posts PR/MR comments and commit statuses - also the holder's alone, at most
	// once per fleet. It hears a pass with no paths too: a status that went red on a route
	// must be told when the last route is gone, or it stays red.
	if holder && s.sink != nil {
		s.sink.OnCriticalPaths(ctx, tenant, gated)
	}

	// The rest is what people triage, and there the routes a decision would hide are listed
	// too. Not above: a suppression is no reason to let a commit through or to stop it.
	besideStart := time.Now()
	listed := withBeside(paths, besideDecided(ctx, snap, found, decided))
	metrics.AnalyzerPathfindSeconds.Observe((pathfind + time.Since(besideStart)).Seconds())

	// What the history has as open says which of them are new, and which of those not listed
	// are closed. The pass is recorded and then told, before its simulation, which can take
	// minutes: so the history says what the chat knows, and the next pass tells what changed
	// since, on whichever replica it runs, and whatever became of this one.
	if ctx.Err() != nil {
		return // stopping: the next run tells it, if the history is kept
	}
	// The pass is this replica's to tell if it held the tenant when the pass began, or was to tell the
	// one before. If it holds it no more, a later pass tells the news, and so has to find it unrecorded.
	// A history that the replicas share is the holder's alone to write.
	tell, mine := holder && s.Holds(ctx, tenant), held || st.acts || !st.owed.IsZero()
	if expired {
		tell, mine = false, false // the history catches up, and nobody is told
	}
	settled := tell || !mine
	if !settled && st.owed.IsZero() {
		slog.Warn("analyzer: this replica stopped holding the tenant during the pass, so nobody was told what it found; if it holds it again soon, its next pass tells it",
			"tenant", tenant)
	}
	if !blank && (tell || !s.sharesHistory()) {
		recorded, known, err := s.wasOpen(tenant, prev, decidedBefore)
		if err == nil {
			var awaited map[string]bool
			if !shared {
				awaited = s.awaited(recorded)
			}
			drift, hidden := driftOf(tenant, snap, prev, listed, recorded, awaited)
			// The first pass of all has none before it. That of a later run does: a route that opened
			// while the engine was down is news.
			news := !drift.Empty() && (known || !first)
			if settled || !news {
				decidedOn := decided
				if decidedOn == nil { // nobody could say since the start: what the history has of it stands
					decidedOn = map[string]bool{}
					for _, r := range recorded {
						decidedOn[r.ID] = r.Decided
					}
				}
				obs := make([]history.Observation, 0, len(listed)+len(hidden))
				for _, p := range listed {
					obs = append(obs, history.Observation{ID: p.ID, Route: p.Route(), Score: p.Score,
						Legs: legsOf(p), Beside: p.Beside != "", Decided: decidedOn[p.ID]})
				}
				for id := range hidden {
					obs = append(obs, history.Observation{ID: id, Hidden: true})
				}
				err = s.history.ObservePass(tenant, obs, history.RiskLater)
			}
			switch {
			case err != nil || !news:
			case tell:
				notify.LogDrift(s.unsuppressed(ctx, drift))
				s.alerts.Put(ctx, tenant, drift)
			case expired:
				slog.Warn("analyzer: this replica did not lead again soon enough, and tells nobody what it had found; the dashboard shows it",
					"tenant", tenant, "appeared", len(drift.Appeared), "resolved", len(drift.Resolved))
			}
		}
		if err != nil {
			settled = false
			slog.Warn("analyzer: the pass cannot be recorded in the history, so nobody was told what it found; the next one tells it", "tenant", tenant, "err", err)
		}
	}
	s.mu.Lock()
	st.acts = holder
	if settled {
		st.owed = time.Time{}
	} else {
		st.dropped()
		if st.owed.IsZero() {
			st.owed = time.Now()
		}
	}
	s.mu.Unlock()

	// Then the risk, computed once per pass and cached, so the dashboard reads it without
	// triggering a fresh Monte Carlo on every poll. It runs on the analyzer's workers
	// (ANALYZER_WORKERS), and its result does not depend on how many there are.
	//
	// The pass's context carries the cancellation, so a shutdown no longer waits for a
	// full simulation to finish. Abandoning the simulation is right: it is recomputed from
	// scratch on the next pass, and publishing a half-run one would put a wrong
	// probability in the cache every replica then reads.
	riskStart := time.Now()
	rctx, simSpan := tracing.Start(ctx, "analyzer.simulate", tracing.Int("perspectivegraph.iterations", DefaultRiskIterations))
	risk, err := SimulateRiskWith(rctx, snap, DefaultRiskIterations, riskSeed, RiskOptions{Parallel: true})
	simSpan.RecordError(err)
	simSpan.End()
	if err != nil {
		span.RecordError(err)
		slog.Warn("analyzer: risk simulation abandoned", "tenant", tenant, "err", err)
		return
	}
	metrics.AnalyzerRiskSeconds.Observe(time.Since(riskStart).Seconds())
	alertEnd, assets := graph.NextAlertEnd(snap.Nodes), len(snap.Nodes)
	// Then the API's, all at once: the paths, the violations and the risk of this pass.
	s.mu.Lock()
	st.latest = listed
	st.decided = decidedAmong(listed, decided)
	st.violations = violations
	st.risk = risk
	st.analyzedAt, st.assets = dated, assets
	st.version, st.shared = version, versioned && shared
	st.passes++
	st.alertEnd = alertEnd
	st.took, st.dueBy = time.Since(start), dated.Add(time.Duration(rescanEvery+1)*s.interval)
	rest := restPayload{Violations: violations, Risk: risk, Shared: st.shared, Passes: st.passes, Assets: &assets, AlertEnd: alertEnd,
		Took: st.took, DueBy: st.dueBy,
		PrunedNodes: st.prunedNodes, PrunedEdges: st.prunedEdges, LastPrunedAt: st.lastPrunedAt,
		Beside: besideOf(listed), Decided: slices.Sorted(maps.Keys(st.decided))}
	s.mu.Unlock()

	metrics.AnalyzerPasses.Inc()
	metrics.AnalyzerChecks.WithLabelValues(tenant).Inc()
	metrics.AnalyzerPassSeconds.Observe(time.Since(start).Seconds())

	// Whether the tenant is held still does not matter to the second step: it goes with the first,
	// or nowhere, once a later pass has completed (PassStore.Complete).
	if s.passes != nil && holder {
		saved := seq > 0 && s.saveComplete(ctx, tenant, seq, rest)
		s.mu.Lock()
		if saved {
			st.apiSeq = seq
		} else {
			st.dropped() // or the others would serve the pass before it, and call it late
		}
		s.mu.Unlock()
	}

	// The posture trend carries the risk, so it waits for it. Asked again: the simulation can
	// take minutes, and the tenant another replica's by now.
	if !blank && s.recordsHistory(ctx, tenant) {
		s.history.SampleTrend(tenant, len(paths), risk.AnyCompromiseProbability*100)
	}

	slog.Info("analyzer pass complete", "tenant", tenant,
		"nodes", len(snap.Nodes), "edges", len(snap.Edges),
		"critical_paths", len(paths), "policy_violations", len(violations))

	// One line per invariant, not per violation: an estate can have thousands, on every pass.
	broken := map[string]int{}
	for _, v := range violations {
		broken[v.InvariantID]++
	}
	for _, v := range violations {
		if n := broken[v.InvariantID]; n > 0 {
			slog.Warn("policy invariant violated", "tenant", tenant, "id", v.InvariantID, "severity", v.Severity, "violations", n)
			delete(broken, v.InvariantID)
		}
	}
}

// expired reports whether this replica owes what it found for so long that it is not to tell it any
// more, should it lead again: another one leads by now, and tells what it finds itself. It had the time
// for a few ticks and, since a tenant waits for its turn, for a round. The time in which the database is
// away does not count, for nobody leads without it. Where the replicas share the history nothing
// expires: it says what nobody was told, whoever is next.
func (s *Service) expired(st *tenantState) bool {
	if st.owed.IsZero() || s.away || s.sharesHistory() {
		return false
	}
	since := st.owed
	if s.back.After(since) {
		since = s.back
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return time.Since(since) > max(owedFor, lateTicks*s.interval)+s.round()
}

// sharedHistory is implemented by a temporal store every replica writes to and reads
// from (history.PGStore).
type sharedHistory interface{ Shared() bool }

// recordsHistory reports whether this replica writes the tenant's passes and samples into
// the temporal history. Into a store of its own it always does: the API it serves reads
// that store. Into one every replica shares, only the replica holding the tenant does. Two
// replicas whose views of the graph differ for a moment - one has read a write the other
// has not yet - would otherwise close and reopen each other's paths on every pass: reopens
// counted that never happened, resolution times reset, an MTTR that is wrong.
func (s *Service) recordsHistory(ctx context.Context, tenant string) bool {
	return !s.sharesHistory() || s.Holds(ctx, tenant)
}

func (s *Service) sharesHistory() bool {
	sh, ok := s.history.(sharedHistory)
	return ok && sh.Shared()
}

// fullSnapshotEvery bounds how many consecutive incremental passes run before a
// full re-read rebuilds the cache from scratch - a self-healing safety net so any
// drift between the resident cache and the store (a missed delta, a clock skew on
// the last_seen watermark) can't persist beyond this many passes.
const fullSnapshotEvery = 20

// acquireSnapshot returns the graph the pass will reason over, either by reading
// the whole graph (the default) or, when incremental mode is on and the store
// supports deltas, by patching the resident cache with just the elements observed
// since the last pass. It falls back to a full read whenever correctness needs it:
// the first pass, right after a prune (deltas carry no deletions), on the periodic
// rebuild, on any delta error, or for a store without delta support.
func (s *Service) acquireSnapshot(ctx context.Context, tenant string, store graph.Store, st *tenantState, pruned bool) (graph.Snapshot, error) {
	start := time.Now()
	// Capture the watermark BEFORE the read so the next delta re-fetches anything
	// observed during this read too (idempotent upserts make the overlap harmless). What
	// was observed before it and is written after this read slips through: see WithIncremental.
	watermark := start.Unix()

	ds, canDelta := graph.As[graph.DeltaStore](store)
	full := !s.incremental || !canDelta || !st.cacheValid || pruned || st.passesSinceFull >= fullSnapshotEvery

	// A delta carries no deletions. Whatever left the graph since the cache was built - a
	// prune, a complete snapshot's sweep, on this replica or another - is seen through the
	// removal epoch, and costs a full read. Read before the snapshot, so a removal during
	// the read moves it again and the next pass rebuilds too.
	epoch, epochKnown := int64(0), false
	if s.incremental {
		if re, ok := graph.As[graph.RemovalEpocher](store); ok {
			e, err := re.RemovalEpoch(ctx)
			if err != nil {
				full = true
			} else {
				epoch, epochKnown = e, true
				full = full || e != st.removalEpoch
			}
		}
	}

	if !full {
		d, err := ds.SnapshotSince(ctx, st.snapWatermark)
		if err != nil {
			slog.Warn("analyzer: delta snapshot failed, falling back to full read", "tenant", tenant, "err", err)
			full = true
		} else {
			for _, n := range d.Nodes {
				st.cacheNodes[n.ID] = n
			}
			for _, e := range d.Edges {
				st.cacheEdges[edgeID{e.Type, e.From, e.To}] = e
			}
			st.snapWatermark = watermark
			st.passesSinceFull++
			metrics.AnalyzerSnapshots.WithLabelValues("delta").Inc()
			metrics.AnalyzerSnapshotSeconds.Observe(time.Since(start).Seconds())
			return materializeSnapshot(st), nil
		}
	}

	snap, err := store.Snapshot(ctx)
	if err != nil {
		return graph.Snapshot{}, err
	}
	// Only keep the graph resident (and thus reusable as a delta base) when
	// incremental mode is on - otherwise a full read every pass is the contract and
	// holding the cache would just waste memory.
	if s.incremental {
		st.cacheNodes = make(map[string]ontology.Node, len(snap.Nodes))
		for _, n := range snap.Nodes {
			st.cacheNodes[n.ID] = n
		}
		st.cacheEdges = make(map[edgeID]ontology.Edge, len(snap.Edges))
		for _, e := range snap.Edges {
			st.cacheEdges[edgeID{e.Type, e.From, e.To}] = e
		}
		st.cacheValid = true
		st.snapWatermark = watermark
		st.passesSinceFull = 0
		if epochKnown {
			st.removalEpoch = epoch
		}
	}
	metrics.AnalyzerSnapshots.WithLabelValues("full").Inc()
	metrics.AnalyzerSnapshotSeconds.Observe(time.Since(start).Seconds())
	return snap, nil
}

// materializeSnapshot flattens the resident cache maps into the slice-shaped
// Snapshot the finder/policy/risk layers consume.
func materializeSnapshot(st *tenantState) graph.Snapshot {
	snap := graph.Snapshot{
		Nodes: make([]ontology.Node, 0, len(st.cacheNodes)),
		Edges: make([]ontology.Edge, 0, len(st.cacheEdges)),
	}
	for _, n := range st.cacheNodes {
		snap.Nodes = append(snap.Nodes, graph.Settled(n)) // an alert that was live when it was read may not be now
	}
	for _, e := range st.cacheEdges {
		snap.Edges = append(snap.Edges, e)
	}
	return snap
}

// maybePrune removes stale graph elements for a tenant when a TTL is configured,
// throttled to s.pruneEvery and done by the replica holding the tenant alone, so multiple
// replicas don't race on the same deletes. It returns the number of elements removed (0
// when pruning is off, not due, this replica doesn't hold the tenant, or nothing was stale).
func (s *Service) maybePrune(ctx context.Context, tenant string, store graph.Store, st *tenantState) int {
	if s.ttl <= 0 || !s.Holds(ctx, tenant) {
		return 0
	}
	now := time.Now()
	if !st.lastPrune.IsZero() && now.Sub(st.lastPrune) < s.pruneEvery {
		return 0
	}
	st.lastPrune = now

	pruner, ok := graph.As[graph.Pruner](store)
	if !ok {
		return 0 // store can't prune (e.g. a bare custom Store); nothing to do
	}
	cutoff := now.Add(-s.ttl)
	stats, err := pruner.Prune(ctx, cutoff)
	if err != nil {
		slog.Warn("graph prune failed", "tenant", tenant, "err", err)
		return 0
	}
	if stats.Removed() {
		metrics.GraphPrunedNodes.Add(float64(stats.Nodes))
		metrics.GraphPrunedEdges.Add(float64(stats.Edges))
		s.mu.Lock()
		st.prunedNodes += stats.Nodes
		st.prunedEdges += stats.Edges
		st.lastPrunedAt = now
		s.mu.Unlock()
		slog.Info("pruned stale graph elements", "tenant", tenant,
			"nodes", stats.Nodes, "edges", stats.Edges, "claims", stats.Claims, "older_than", cutoff.UTC().Format(time.RFC3339))
	}
	return stats.Nodes + stats.Edges
}

// decidedRoutes returns the ids of the routes somebody has decided on. When they cannot be
// read the last answer holds: an empty one would take off the list the routes it is there to
// keep on it. nil is no answer: there was none since the start.
func (s *Service) decidedRoutes(ctx context.Context, tenant string, st *tenantState) map[string]bool {
	if s.decisions == nil {
		return nil
	}
	decided, err := s.decisions(ctx, tenant)
	if err != nil {
		if !st.decisionsFailing {
			slog.Warn("analyzer: the suppressions and test verdicts cannot be read; the routes are listed by the last ones read", "tenant", tenant, "err", err)
		}
		st.decisionsFailing = true
		return st.decisions
	}
	if st.decisionsFailing {
		slog.Info("analyzer: the suppressions and test verdicts can be read again", "tenant", tenant)
	}
	if decided == nil {
		decided = map[string]bool{} // an answer: there are none
	}
	st.decisions, st.decisionsFailing = decided, false
	return decided
}

// wasOpen returns the routes that a pass is compared with: those recorded as open, which are the ones
// that people were told of. known is false while no pass of the tenant is recorded. Then they are those
// that the pass before this one listed, on whichever replica: it could not be recorded, and what was open
// from the start is no news.
func (s *Service) wasOpen(tenant string, prev []AttackPath, decided map[string]bool) (open []history.PathRecord, known bool, err error) {
	if open, err = s.history.Open(tenant); err != nil || len(open) > 0 {
		return open, true, err
	}
	if known, err = s.history.Known(tenant); err != nil || known {
		return nil, known, err
	}
	for _, p := range prev {
		open = append(open, history.PathRecord{ID: p.ID, Route: p.Route(), Score: p.Score, Legs: legsOf(p), Decided: decided[p.ID]})
	}
	return open, false, nil
}

// decidedAmong returns the ids of paths that are among those decided.
func decidedAmong(paths []AttackPath, decided map[string]bool) map[string]bool {
	among := map[string]bool{}
	for _, p := range paths {
		if decided[p.ID] {
			among[p.ID] = true
		}
	}
	return among
}

// awaited returns the ids of the routes recorded as open that an engine with its graph in
// memory has not listed since it started, and that may still come back with their feeds.
func (s *Service) awaited(recorded []history.PathRecord) map[string]bool {
	if time.Since(s.started) >= refillTime {
		return nil
	}
	ids := map[string]bool{}
	for _, r := range recorded {
		if r.LastSeen.Before(s.started) && time.Since(r.LastSeen) < unseenTime {
			ids[r.ID] = true
		}
	}
	return ids
}

// driftOf tells what a pass changed for whoever follows the routes: which appeared and which
// were resolved. It compares the list with the routes recorded as open; prev, the last list, only
// has more to say of them. A route that is not listed is resolved only if the graph no longer
// holds it: otherwise it is hidden - by a likelier one, or since a decision was taken back - and
// hidden has its id. It has those of the routes awaited too, about which the graph cannot tell yet.
//
// And one that comes into the list is no news if it was open before: recorded so, or listed because of a
// decision taken since. That is so when a route in front of it was listed by the pass that is recorded,
// and nobody had decided on it then. It may have opened since all the same: nobody looked behind that one.
func driftOf(tenant string, snap graph.Snapshot, prev, listed []AttackPath, recorded []history.PathRecord, awaited map[string]bool) (ev notify.DriftEvent, hidden map[string]bool) {
	ev.Tenant = tenant
	now, before := map[string]bool{}, map[string]bool{}
	front, undecided := map[string]string{}, map[string]bool{}
	for _, p := range listed {
		now[p.ID], front[p.ID] = true, p.Beside
	}
	for _, r := range recorded {
		before[r.ID] = true
	}
	for _, r := range history.Listed(recorded) {
		undecided[r.ID] = !r.Decided
	}
	var left []notify.PathSummary // no longer listed
	legs := map[string]string{}
	leave := func(p notify.PathSummary, its string) {
		if _, twice := legs[p.ID]; before[p.ID] && !now[p.ID] && !twice {
			left, legs[p.ID] = append(left, p), its
		}
	}
	for _, p := range prev {
		leave(pathSummary(p), legsOf(p))
	}
	for _, r := range recorded {
		leave(notify.PathSummary{ID: r.ID, Route: r.Route, Score: r.Score}, r.Legs)
	}

	hidden = openIn(snap, legs)
	for _, p := range left {
		if awaited[p.ID] {
			hidden[p.ID] = true
		}
		if !hidden[p.ID] {
			ev.Resolved = append(ev.Resolved, p)
		}
	}
	revealed := func(id string) bool {
		for range maxBeside { // no row is longer, but two can cross, of two replicas of an asset
			if id = front[id]; id == "" || undecided[id] {
				return id != ""
			}
		}
		return false
	}
	for _, p := range listed {
		if !before[p.ID] && !revealed(p.ID) {
			ev.Appeared = append(ev.Appeared, pathSummary(p))
		}
	}
	return ev, hidden
}

// unsuppressed is a drift without the routes suppressed now: the team has decided about them,
// so that one of them is gone or back is no news. A drift whose suppressions cannot be read
// is told whole.
func (s *Service) unsuppressed(ctx context.Context, ev notify.DriftEvent) notify.DriftEvent {
	if s.suppressed == nil || ev.Empty() {
		return ev
	}
	active, err := s.suppressed(ctx, ev.Tenant)
	if err != nil {
		slog.Warn("analyzer: the suppressions cannot be read; the drift alert may name suppressed routes", "tenant", ev.Tenant, "err", err)
		return ev
	}
	decided := func(p notify.PathSummary) bool { _, ok := active[p.ID]; return ok }
	ev.Appeared = slices.DeleteFunc(slices.Clone(ev.Appeared), decided)
	ev.Resolved = slices.DeleteFunc(slices.Clone(ev.Resolved), decided)
	return ev
}

func pathSummary(p AttackPath) notify.PathSummary {
	kev := false
	for _, n := range p.Nodes {
		if n.Label == ontology.LabelCVE && n.Bool(ontology.PropKEV) {
			kev = true
		}
	}
	return notify.PathSummary{
		ID: p.ID, Route: p.Route(), Score: p.Score,
		RuntimeConfirmed: p.RuntimeConfirmed, KEV: kev,
	}
}
