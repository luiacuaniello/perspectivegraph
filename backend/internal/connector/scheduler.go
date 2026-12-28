package connector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/coverage"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// BatchPublisher publishes a whole collection as one tracked batch (broker.Broker), which
// is what lets the complete snapshots in it be applied once all of it has landed.
type BatchPublisher interface {
	PublishBatch(ctx context.Context, events []ontology.Event) (string, int, error)
}

// Publisher pushes collected events onto the bus (implemented by broker.Broker).
type Publisher interface {
	Publish(ctx context.Context, ev ontology.Event) error
}

// Leader gates collection so that, with multiple replicas, exactly one process
// pulls from each external system - a connector firing from every replica would
// multiply API calls and trip the provider's rate limits. A single-process
// deploy is always the leader.
type Leader interface {
	IsLeader(ctx context.Context) bool
}

type alwaysLeader struct{}

func (alwaysLeader) IsLeader(context.Context) bool { return true }

// Status is a connector's last-run health, surfaced for ops (GET /connectors).
type Status struct {
	Source string `json:"source"`
	// ReadBy is "another replica" on one that does not run the connectors: what it says of
	// their runs is no news of them.
	ReadBy        string    `json:"readBy,omitempty"`
	LastRunAt     time.Time `json:"lastRunAt,omitzero"`
	LastOK        bool      `json:"lastOk"`
	LastError     string    `json:"lastError,omitempty"`
	EventsLastRun int       `json:"eventsLastRun"`
	Runs          int64     `json:"runs"`
}

// Scheduler periodically asks each connector to Collect and publishes the result
// onto the bus, leader-gated. It mirrors analyzer.Service: a ticker loop with a
// run-once core, per-connector error isolation (one failing source never stops
// the others), and metrics + structured logs.
type Scheduler struct {
	pub        Publisher
	connectors []Connector
	interval   time.Duration
	timeout    time.Duration
	leader     Leader
	tenant     string
	coverage   *coverage.Store

	mu     sync.Mutex
	status map[string]*Status
	readBy string // see Status.ReadBy
}

// NewScheduler builds a scheduler over the given connectors. A non-positive
// interval falls back to 15 minutes (time.NewTicker panics on ≤0).
func NewScheduler(pub Publisher, interval time.Duration, conns ...Connector) *Scheduler {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	s := &Scheduler{
		pub: pub, connectors: conns, interval: interval,
		leader: alwaysLeader{}, tenant: graph.DefaultTenant,
		status: make(map[string]*Status, len(conns)),
	}
	for _, c := range conns {
		s.status[c.Source()] = &Status{Source: c.Source()}
		// Both results are there before the first run: a counter that starts at 1 does not
		// show its first failure as an increase.
		metrics.ConnectorRuns.WithLabelValues(c.Source(), "ok")
		metrics.ConnectorRuns.WithLabelValues(c.Source(), "error")
	}
	return s
}

// WithLeader gates collection on leadership so replicas don't duplicate pulls.
// A nil leader keeps the default (always leader). Returns the scheduler.
func (s *Scheduler) WithLeader(l Leader) *Scheduler {
	if l != nil {
		s.leader = l
	}
	return s
}

// WithTenant routes every collected event to a specific tenant's graph. Empty
// keeps the default tenant. Returns the scheduler.
func (s *Scheduler) WithTenant(t string) *Scheduler {
	if t != "" {
		s.tenant = graph.NormalizeTenant(t)
	}
	return s
}

// WithTimeout bounds a single connector's Collect, so one hung external call
// (a stalled cloud API) can't block the other connectors or the ticker. A
// non-positive value leaves Collect unbounded (the parent context still applies).
// Returns the scheduler.
func (s *Scheduler) WithTimeout(d time.Duration) *Scheduler {
	if d > 0 {
		s.timeout = d
	}
	return s
}

// WithCoverage records every run as the ingest endpoint records what it is sent, so the
// connectors are among the feeds the graph is said to be built from, and one that fails
// shows. Returns the scheduler; a nil store is a no-op.
func (s *Scheduler) WithCoverage(c *coverage.Store) *Scheduler {
	s.coverage = c
	return s
}

// Enabled reports whether any connector is registered.
func (s *Scheduler) Enabled() bool { return len(s.connectors) > 0 }

// leaderCheck is how soon a replica that is not the leader looks again.
const leaderCheck = 10 * time.Second

// Run blocks, collecting once immediately (so the first pull doesn't wait a full
// interval) and then on every tick, until ctx is cancelled. A replica that takes
// over from another, as the new pod of a rolling update does, collects at once too.
// A no-op (returns nil) when no connector is registered.
func (s *Scheduler) Run(ctx context.Context) error {
	if !s.Enabled() {
		return nil
	}
	slog.Info("connector scheduler started", "connectors", s.sources(), "interval", s.interval, "tenant", s.tenant)
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for led := true; ; {
		if leads := s.collectAll(ctx); leads != led {
			led = leads
			if leads {
				t.Reset(s.interval)
			} else {
				slog.Info("connectors: another replica runs them", "looks_again_after", leaderCheck)
				t.Reset(min(s.interval, leaderCheck))
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// collectAll runs every connector once, leader-gated, and reports whether it did.
func (s *Scheduler) collectAll(ctx context.Context) bool {
	leads := s.leader.IsLeader(ctx)
	s.mu.Lock()
	s.readBy = ""
	if !leads {
		s.readBy = "another replica"
	}
	s.mu.Unlock()
	if !leads {
		for _, c := range s.connectors {
			s.coverage.Forget(s.tenant, c.Source())
		}
		return false
	}
	for _, c := range s.connectors {
		s.collectOne(ctx, c)
	}
	return true
}

// collectOne pulls and publishes one connector's events, isolating its failures
// from the others. A connector may return both events and an error (a partial
// pull where one sub-feed failed): we publish what we got and still record the
// run as degraded, so a transient IAM hiccup doesn't discard the network feed.
func (s *Scheduler) collectOne(ctx context.Context, c Connector) {
	src := c.Source()
	cctx := ctx
	if s.timeout > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	events, cerr := c.Collect(cctx)
	if cerr != nil && errors.Is(cctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		cerr = fmt.Errorf("out of time after %s (raise CONNECTOR_TIMEOUT): %w", s.timeout, cerr)
	}
	now := time.Now()

	// A feed the connector read in full is a complete snapshot (ontology.Snapshot), taken
	// now. It is applied - what it no longer lists retracted - only once the whole
	// collection has landed, which only a tracked batch can tell; published any other way
	// it is a partial observation.
	bp, batched := s.pub.(BatchPublisher)
	for i := range events {
		events[i].Tenant = s.tenant // route to the configured tenant's graph
		if sn := events[i].Snapshot; sn != nil {
			events[i].Snapshot = &ontology.Snapshot{Scope: sn.Scope, Taken: now.UTC()}
			if !batched {
				events[i].Snapshot = nil
			}
		}
	}
	var published, nodes, edges int
	fail := func(perr error, published int) {
		metrics.ConnectorRuns.WithLabelValues(src, "error").Inc()
		s.record(src, now, false, "publish: "+perr.Error(), published, nodes, edges)
		slog.Error("connector publish failed", "source", src, "err", perr)
	}
	if batched && len(events) > 0 {
		if _, _, perr := bp.PublishBatch(ctx, events); perr != nil {
			if !errors.Is(perr, context.Canceled) {
				fail(perr, 0)
			}
			return
		}
		for _, ev := range events {
			published++
			nodes += len(ev.Nodes)
			edges += len(ev.Edges)
			metrics.ConnectorEvents.WithLabelValues(src).Inc()
		}
	} else {
		for _, ev := range events {
			if perr := s.pub.Publish(ctx, ev); perr != nil {
				if !errors.Is(perr, context.Canceled) {
					fail(perr, published)
				}
				return
			}
			published++
			nodes += len(ev.Nodes)
			edges += len(ev.Edges)
			metrics.ConnectorEvents.WithLabelValues(src).Inc()
		}
	}

	if cerr != nil {
		metrics.ConnectorRuns.WithLabelValues(src, "error").Inc()
		s.record(src, now, false, cerr.Error(), published, nodes, edges)
		slog.Warn("connector collect degraded (published partial)", "source", src, "events", published, "err", cerr)
		return
	}
	metrics.ConnectorRuns.WithLabelValues(src, "ok").Inc()
	s.record(src, now, true, "", published, nodes, edges)
	slog.Info("connector collected", "source", src, "events", published, "nodes", nodes)
}

func (s *Scheduler) record(src string, at time.Time, ok bool, errMsg string, events, nodes, edges int) {
	s.coverage.RecordRun(s.tenant, src, events, nodes, edges, errMsg)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status[src]
	if st == nil {
		st = &Status{Source: src}
		s.status[src] = st
	}
	st.LastRunAt = at
	st.LastOK = ok
	st.LastError = errMsg
	st.EventsLastRun = events
	st.Runs++
}

// Status returns a snapshot of every connector's health, source-sorted, for the
// GET /connectors ops endpoint.
func (s *Scheduler) Status() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.status))
	for _, st := range s.status {
		now := *st
		now.ReadBy = s.readBy
		out = append(out, now)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

func (s *Scheduler) sources() []string {
	out := make([]string, 0, len(s.connectors))
	for _, c := range s.connectors {
		out = append(out, c.Source())
	}
	return out
}
