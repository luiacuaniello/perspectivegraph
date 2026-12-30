package analyzer

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/policy"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// hookedStore runs `after` once, right after the next snapshot read returns, and fails
// reads while `fail` is set: a write that lands mid-pass, a read that breaks.
type hookedStore struct {
	graph.Store
	after func()
	fail  bool
}

func (h *hookedStore) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	if h.fail {
		return graph.Snapshot{}, errors.New("the database went away")
	}
	snap, err := h.Store.Snapshot(ctx)
	if f := h.after; f != nil {
		h.after = nil
		f()
	}
	return snap, err
}

func hookedManager(t *testing.T) (*graph.Manager, *graph.VersionedStore, *hookedStore) {
	t.Helper()
	ctx := context.Background()
	hs := &hookedStore{Store: memory.New()}
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return hs, nil })
	if err != nil {
		t.Fatal(err)
	}
	store, err := mgr.For(ctx, graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	seedOnePath(t, store)
	return mgr, store, hs
}

// slowStore takes `reads` to read the graph, and cannot while it is away.
type slowStore struct {
	graph.Store
	reads time.Duration
	away  atomic.Bool
}

func (s *slowStore) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	time.Sleep(s.reads)
	if s.away.Load() {
		return graph.Snapshot{}, errors.New("the database went away")
	}
	return s.Store.Snapshot(ctx)
}

// busyStore is a graph that somebody writes to all the time.
type busyStore struct {
	slowStore
	writes atomic.Int64
}

func (s *busyStore) GraphVersion(context.Context) (int64, error) { return s.writes.Add(1), nil }

// Readers are told that the analysis has stopped, and only then. A graph that nobody writes to
// is not analysed at every tick, so on a healthy instance its last pass can be an hour old: by
// that alone every quiet estate would look broken. Every replica says the same.
func TestTheAnalysisIsStaleOnlyWhenItHasStopped(t *testing.T) {
	const interval = time.Minute
	for _, c := range []struct {
		name          string
		shared        bool          // in the database, where the version says that nothing changed
		reads, others time.Duration // how long a pass takes, and one of another tenant that always changes
		silent, says  time.Duration // since the last pass: not yet, and by then
	}{
		{name: "in memory", silent: 20 * time.Minute, says: 22 * time.Minute},
		{name: "in memory, passes that outlast the interval", reads: 5 * time.Minute, silent: 20 * time.Minute, says: 37 * time.Minute},
		{name: "in the database", shared: true, silent: 2 * time.Hour, says: 132 * time.Minute},
		{name: "in the database, beside a busy tenant", shared: true, others: 3 * time.Minute, silent: 2 * time.Hour, says: 141 * time.Minute},
		{name: "in the database, beside so many that a round outlasts ten intervals", shared: true, others: 35 * time.Minute, silent: 2 * time.Hour, says: 237 * time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				acme := &slowStore{Store: memory.New(), reads: c.reads}
				var store graph.Store = acme
				if c.shared {
					store = &sharedVersionStore{Store: acme, version: 1}
				}
				mgr, err := graph.NewManager(ctx, func(_ context.Context, tenant string) (graph.Store, error) {
					if tenant == "acme" {
						return store, nil
					}
					return &busyStore{slowStore: slowStore{Store: memory.New(), reads: c.others}}, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := mgr.For(ctx, "acme"); err != nil {
					t.Fatal(err)
				}
				svc := NewService(mgr, interval, nil)
				done := make(chan struct{})
				go func() {
					defer close(done)
					_ = svc.Run(ctx)
				}()
				defer func() {
					stop()
					<-done
				}()
				age := func() time.Duration { return time.Since(svc.Status("acme").AnalyzedAt) }

				time.Sleep(interval / 2) // between two ticks
				for range 12 * 60 {
					time.Sleep(interval)
					if st := svc.Status("acme"); st.Stale {
						t.Fatalf("stale %s after the last pass, and nothing is wrong", age())
					}
				}
				acme.away.Store(true)
				for age() < c.says {
					time.Sleep(interval)
					if st := svc.Status("acme"); st.Stale && age() < c.silent {
						t.Fatalf("stale %s after the last pass already", age())
					}
				}
				if !svc.Status("acme").Stale {
					t.Errorf("not stale %s after the last pass, and every one since has failed", age())
				}
				acme.away.Store(false)
				time.Sleep(2*interval + 2*c.others + c.reads)
				if svc.Status("acme").Stale {
					t.Error("stale after the analysis went on")
				}
			})
		})
	}
}

// The machine slept for a night: the analysis is overdue when it wakes, and has not stopped.
func TestAnAnalysisIsNotStaleForLongAfterTheMachineSlept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr, err := graph.NewManager(t.Context(), func(context.Context, string) (graph.Store, error) {
			return &sharedVersionStore{Store: memory.New(), version: 1}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		svc := NewService(mgr, time.Minute, nil)
		svc.runOnce(t.Context())
		time.Sleep(8 * time.Hour)
		if !svc.Status(graph.DefaultTenant).Stale {
			t.Fatal("not stale after a night without a tick")
		}
		svc.runOnce(t.Context())
		if svc.Status(graph.DefaultTenant).Stale {
			t.Error("still stale after the first tick")
		}
	})
}

// A tenant whose passes have all failed since the start has its count of checks, at 0:
// PerspectiveGraphAnalyzerStalled fires on a count that stands still, and a series that does
// not exist does not stand still.
func TestATenantNoPassSucceedsForCountsZeroChecks(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(_ context.Context, tenant string) (graph.Store, error) {
		if tenant == "cannot-open" {
			return nil, errors.New("the database went away")
		}
		return &hookedStore{Store: memory.New(), fail: true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(mgr, time.Minute, nil)
	for _, tenant := range []string{"cannot-open", "cannot-read"} {
		svc.runTenant(ctx, tenant)
		if n, ok := scraped(t, `perspectivegraph_analyzer_checks_total{tenant="`+tenant+`"}`); !ok || n != 0 {
			t.Errorf("%s: checks = %v, exported %v; want 0, exported", tenant, n, ok)
		}
	}
}

// A pass is dated when it reads the graph, not when it ends. A write that commits while
// the pass runs is not in it; dated at its end, the pass claimed that write, and a gate
// waiting for a pass newer than its own ingest went green on a pass that never saw the
// commit - zero paths through it, because none of its assets were there yet.
func TestPassIsDatedWhenItReadsTheGraph(t *testing.T) {
	ctx := context.Background()
	mgr, store, hs := hookedManager(t)
	svc := NewService(mgr, time.Minute, nil)

	const slug, sha = "acme/payments", "abc123"
	var wroteAt time.Time
	hs.after = func() {
		if err := store.UpsertNode(ctx, ontology.Node{ID: "svc", Label: ontology.LabelContainer, Name: "payments",
			Properties: map[string]any{ontology.PropRepoSlug: slug, ontology.PropCommitSHA: sha}}); err != nil {
			t.Error(err)
		}
		wroteAt = time.Now()
		time.Sleep(20 * time.Millisecond) // the pass goes on after the write, as a real one does
	}
	svc.runTenant(ctx, graph.DefaultTenant)

	pass := svc.Pass(graph.DefaultTenant)
	if pass.AnalyzedAt.IsZero() || len(pass.Paths) != 1 {
		t.Fatalf("the pass did not publish: %+v", pass)
	}
	if pass.AnalyzedAt.After(wroteAt) {
		t.Fatalf("the pass is dated %v, after a write it never read (%v): a gate waiting for a pass "+
			"newer than that write would take this one", pass.AnalyzedAt, wroteAt)
	}
	if got := pass.CommitNodes(slug, sha); len(got) != 0 {
		t.Fatalf("the pass read the graph before the commit arrived, yet says it saw %v", got)
	}
	if got := svc.Status(graph.DefaultTenant).AnalyzedAt; !got.Equal(pass.AnalyzedAt) {
		t.Errorf("Status dates the pass %v, Pass %v", got, pass.AnalyzedAt)
	}

	// The write moved the version, so the next tick reads the graph again, and sees it.
	svc.runTenant(ctx, graph.DefaultTenant)
	pass = svc.Pass(graph.DefaultTenant)
	if got := pass.CommitNodes(slug, sha); len(got) != 1 || got[0] != "svc" {
		t.Fatalf("the next pass should have seen the commit on node svc, saw %v", got)
	}
	if !pass.AnalyzedAt.After(wroteAt) {
		t.Errorf("the pass that read the write is dated %v, not after it (%v)", pass.AnalyzedAt, wroteAt)
	}
	if got := pass.CommitNodes(slug, "another"); len(got) != 0 {
		t.Errorf("a commit is matched by repository and SHA together, got %v", got)
	}
}

// A pass reaches the merge gate before its risk simulation, which is most of its cost:
// the sink - and a gate polling prVerdict - has the paths while the Monte Carlo still
// runs. The rest of the API moves to the pass when its risk lands, all at once. Published
// with the gate's, the paths reached the dashboard ahead of their risk: on the first pass
// beside no risk at all - routes to a crown jewel and no crown jewel at risk - and on
// every later one beside the previous pass's.
func TestTheGateGetsAPassBeforeItsRiskAndTheAPIAfter(t *testing.T) {
	ctx := context.Background()
	mgr, store, _ := hookedManager(t)

	type view struct {
		gate   Pass
		api    []AttackPath
		status Status
		risk   RiskSimulation
	}
	var svc *Service
	var during []view
	svc = NewService(mgr, time.Minute, sinkFunc(func(tenant string, _ []AttackPath) {
		during = append(during, view{svc.Pass(tenant), svc.Latest(tenant), svc.Status(tenant), svc.LatestRisk(tenant)})
	}))

	svc.runTenant(ctx, graph.DefaultTenant)
	// The route closes, and a second pass sees it.
	if err := store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	svc.runTenant(ctx, graph.DefaultTenant)
	if len(during) != 2 {
		t.Fatalf("the sink heard %d passes, want 2", len(during))
	}

	first, second := during[0], during[1]
	if len(first.gate.Paths) != 1 || first.gate.AnalyzedAt.IsZero() {
		t.Fatalf("the sink ran before the gate had the pass's paths: %+v", first.gate)
	}
	if len(first.api) != 0 || first.status != (Status{}) || first.risk.Iterations != 0 {
		t.Fatalf("before its simulation, the first pass was served to the API: %d path(s), %+v, %d iterations",
			len(first.api), first.status, first.risk.Iterations)
	}

	if len(second.gate.Paths) != 0 || !second.gate.AnalyzedAt.After(first.gate.AnalyzedAt) {
		t.Fatalf("the gate did not get the second pass before its simulation: %+v", second.gate)
	}
	if len(second.api) != 1 || second.status.Paths != 1 || second.status.Passes != 1 ||
		!second.status.AnalyzedAt.Equal(first.gate.AnalyzedAt) || second.risk.Iterations != DefaultRiskIterations {
		t.Fatalf("while the second pass simulated, the API should serve the whole first one, got %d path(s), %+v, %d iterations",
			len(second.api), second.status, second.risk.Iterations)
	}

	after := svc.Status(graph.DefaultTenant)
	if after.Passes != 2 || after.Paths != 0 || len(svc.Latest(graph.DefaultTenant)) != 0 ||
		!after.AnalyzedAt.Equal(second.gate.AnalyzedAt) || after.Version == second.status.Version {
		t.Fatalf("the API did not move to the second pass when its simulation landed: %+v", after)
	}
}

type sinkFunc func(tenant string, paths []AttackPath)

func (f sinkFunc) OnCriticalPaths(_ context.Context, tenant string, paths []AttackPath) {
	f(tenant, paths)
}

// A pass whose read failed is retried at the next tick. The version used to be recorded
// before the read, so the next tick found it unchanged and skipped - up to ten ticks
// serving the paths from before the write the failed pass was meant to pick up.
func TestFailedReadIsRetriedAtTheNextTick(t *testing.T) {
	ctx := context.Background()
	mgr, store, hs := hookedManager(t)
	svc := NewService(mgr, time.Minute, nil)
	svc.runTenant(ctx, graph.DefaultTenant)

	// The route closes; the pass meant to see it cannot read the graph.
	if err := store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	hs.fail = true
	svc.runTenant(ctx, graph.DefaultTenant)
	hs.fail = false

	svc.runTenant(ctx, graph.DefaultTenant) // nothing written since the failure
	if got := len(svc.Latest(graph.DefaultTenant)); got != 0 {
		t.Fatalf("the tick after a failed read skipped: still %d path(s) from before the write", got)
	}
}

// countingHistory counts what the analyzer records; sharedHistory says every replica
// writes to it, as history.PGStore does.
type countingHistory struct {
	passes, trends, calibrations int
	unreadable                   error // what Open fails with
}

func (h *countingHistory) ObservePass(string, []history.Observation, float64) error {
	h.passes++
	return nil
}
func (h *countingHistory) Open(string) ([]history.PathRecord, error)       { return nil, h.unreadable }
func (h *countingHistory) Known(string) (bool, error)                      { return h.passes > 0, h.unreadable }
func (h *countingHistory) SampleTrend(string, int, float64)                { h.trends++ }
func (h *countingHistory) SampleCalibration(string, float64, float64, int) { h.calibrations++ }
func (h *countingHistory) Get(string, string) (history.PathRecord, bool, error) {
	return history.PathRecord{}, false, nil
}
func (h *countingHistory) Trend(string, int) []history.PosturePoint { return nil }
func (h *countingHistory) CalibrationTrend(string, int) []history.CalibrationSample {
	return nil
}
func (h *countingHistory) Stats(string) history.Stats { return history.Stats{} }
func (h *countingHistory) Persistent() bool           { return true }

type sharedCountingHistory struct{ countingHistory }

func (h *sharedCountingHistory) Shared() bool { return true }

var _ sharedHistory = (*history.PGStore)(nil)

// History shared by every replica is written by the leader alone. Two replicas whose
// views of the graph differ by one write would otherwise resolve and reopen each other's
// paths on every pass, and the MTTR read from it would be wrong. A store of a replica's
// own is still written by that replica: its API reads it.
func TestSharedHistoryIsRecordedByTheLeaderOnly(t *testing.T) {
	if _, ok := any(&history.Store{}).(sharedHistory); ok {
		t.Fatal("the file store belongs to one replica, and must not read as shared")
	}
	calibrator := func(string) (float64, float64, int) { return 0.1, 0.05, 10 }
	run := func(h history.Temporal, leader bool) {
		t.Helper()
		ctx := context.Background()
		mgr, _, _ := hookedManager(t)
		svc := NewService(mgr, time.Minute, nil).WithLeader(fakeLeader{leader: leader}).
			WithHistory(h).WithCalibrator(calibrator)
		svc.runTenant(ctx, graph.DefaultTenant) // a pass, and a trend sample once its risk is known
		svc.runTenant(ctx, graph.DefaultTenant) // a tick with nothing new: another sample
	}

	follower := &sharedCountingHistory{}
	run(follower, false)
	if follower.passes+follower.trends+follower.calibrations != 0 {
		t.Errorf("a follower wrote to the shared history: %+v", follower.countingHistory)
	}
	leader := &sharedCountingHistory{}
	run(leader, true)
	if leader.passes != 1 || leader.trends != 2 || leader.calibrations != 2 {
		t.Errorf("the leader should record 1 pass, 2 trend samples and 2 calibration samples, got %+v",
			leader.countingHistory)
	}
	own := &countingHistory{}
	run(own, false)
	if own.passes != 1 || own.trends != 2 || own.calibrations != 2 {
		t.Errorf("a replica's own history is its to write, leader or not, got %+v", *own)
	}
}

// sharedVersionStore keeps its version itself, as the AGE store does in its database: every
// replica reads the same one. The test moves it for each write, as a committing
// transaction does, whichever replica's.
type sharedVersionStore struct {
	graph.Store
	version int64
	err     error
}

func (s *sharedVersionStore) GraphVersion(context.Context) (int64, error) { return s.version, s.err }

// Two replicas over one database. A write through one is analysed by the other at its next
// tick, and both then serve the same fingerprint - a dashboard behind a load balancer sees
// one value, not one per replica. Counting its own process's writes, the replica that did
// not ingest the write served the old paths for up to ten ticks, and the two replicas'
// "version:passes" never agreed.
func TestAWriteThroughAnyReplicaIsAnalysedAtTheNextTick(t *testing.T) {
	ctx := context.Background()
	shared := &sharedVersionStore{Store: memory.New()}
	replica := func() (*Service, *graph.VersionedStore) {
		t.Helper()
		mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return shared, nil })
		if err != nil {
			t.Fatal(err)
		}
		store, err := mgr.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		return NewService(mgr, time.Minute, nil), store
	}
	a, viaA := replica()
	b, _ := replica()
	seedOnePath(t, viaA)
	shared.version = 1
	a.runTenant(ctx, graph.DefaultTenant)
	b.runTenant(ctx, graph.DefaultTenant)
	fa, fb := a.Status(graph.DefaultTenant).Fingerprint, b.Status(graph.DefaultTenant).Fingerprint
	if fa != "1" || fb != fa {
		t.Fatalf("two replicas that analysed graph version 1 serve fingerprints %q and %q, want both %q", fa, fb, "1")
	}

	// The route closes, written through A.
	if err := viaA.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	shared.version = 2
	b.runTenant(ctx, graph.DefaultTenant)
	if got := len(b.Latest(graph.DefaultTenant)); got != 0 {
		t.Fatalf("the replica that did not take the write still serves %d path(s) at its next tick", got)
	}
	if got := b.Status(graph.DefaultTenant).Fingerprint; got != "2" {
		t.Errorf("fingerprint after the write = %q, want %q", got, "2")
	}

	// Nothing written: the next tick skips, and the fingerprint stays.
	passes := b.Status(graph.DefaultTenant).Passes
	b.runTenant(ctx, graph.DefaultTenant)
	if st := b.Status(graph.DefaultTenant); st.Passes != passes || st.Fingerprint != "2" {
		t.Errorf("an unchanged graph was analysed again: %+v", st)
	}

	// A version that cannot be read is taken as a change: the pass runs.
	shared.err = errors.New("the database went away")
	b.runTenant(ctx, graph.DefaultTenant)
	if st := b.Status(graph.DefaultTenant); st.Passes != passes+1 {
		t.Errorf("with its version unreadable the graph was not analysed: %+v", st)
	}
}

// scriptedStore holds the graph a test sets, under a new version each time. As a database
// store does, it keeps the version itself.
type scriptedStore struct {
	sharedVersionStore
	snap   graph.Snapshot
	during func() // what happens while a pass reads it
}

func (s *scriptedStore) Snapshot(context.Context) (graph.Snapshot, error) {
	if s.during != nil {
		s.during()
	}
	return s.snap, nil
}

func (s *scriptedStore) set(snap graph.Snapshot) { s.snap, s.version = snap, s.version+1 }

// ways is an entry and a sensitive asset with a route between them for each name given, over
// an asset of its own and as likely as said.
func ways(likely map[string]float64) graph.Snapshot {
	snap := graph.Snapshot{Nodes: []ontology.Node{
		{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true}},
		{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}},
	}}
	for way, p := range likely {
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: way, Label: ontology.LabelContainer, Name: way, Properties: map[string]any{}})
		snap.Edges = append(snap.Edges,
			ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: way, ExploitProbability: p},
			ontology.Edge{Type: ontology.EdgeAssumes, From: way, To: "role", ExploitProbability: 0.9})
	}
	return snap
}

// apart is a route over each way given, from an entry of its own to an asset of its own: a pass
// lists them all.
func apart(ways ...string) graph.Snapshot {
	snap := graph.Snapshot{}
	for _, way := range ways {
		lb, role := "lb-"+way, "role-"+way
		snap.Nodes = append(snap.Nodes,
			ontology.Node{ID: lb, Label: ontology.LabelLoadBalancer, Name: lb, Properties: map[string]any{ontology.PropInternetExposed: true}},
			ontology.Node{ID: way, Label: ontology.LabelContainer, Name: way},
			ontology.Node{ID: role, Label: ontology.LabelIAMRole, Name: role, Properties: map[string]any{ontology.PropCrownJewel: true}})
		snap.Edges = append(snap.Edges,
			ontology.Edge{Type: ontology.EdgeExposes, From: lb, To: way, ExploitProbability: 0.9},
			ontology.Edge{Type: ontology.EdgeAssumes, From: way, To: role, ExploitProbability: 0.9})
	}
	return snap
}

// wayID is the id of the route over one of ways.
func wayID(way string) string { return FindCriticalPaths(ways(map[string]float64{way: 0.5}))[0].ID }

func waysOf(paths []AttackPath) string {
	var names []string
	for _, p := range paths {
		names = append(names, p.Nodes[1].Name)
	}
	return strings.Join(names, " ")
}

// watch runs a tenant's passes one at a time, over the graph of the store given, and says what
// each told: the ways that appeared, and those that were resolved. It needs a synctest bubble:
// the alerts are sent on goroutines of their own.
type watch struct {
	t     *testing.T
	svc   *Service
	graph *graph.VersionedStore
	drift *driftLog
	every time.Duration // before each tick; an hour, so that the ages below are in hours
	told  int
}

func newWatch(t *testing.T, store graph.Store, h history.Temporal) *watch {
	t.Helper()
	mgr, err := graph.NewManager(context.Background(), func(context.Context, string) (graph.Store, error) { return store, nil })
	if err != nil {
		t.Fatal(err)
	}
	vs, err := mgr.For(context.Background(), graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	w := &watch{t: t, graph: vs, drift: &driftLog{}, every: time.Hour}
	w.svc = NewService(mgr, time.Minute, nil).WithNotifier(w.drift)
	if h != nil {
		w.svc.WithHistory(h)
	}
	return w
}

// tick is one look at the graph: the pass must list the ways given, the highest priority
// first, and tell of the others given and of nothing else.
func (w *watch) tick(when, listed, appeared, resolved string) {
	w.t.Helper()
	time.Sleep(w.every)
	w.svc.runOnce(context.Background())
	synctest.Wait()
	if got := waysOf(w.svc.Latest(graph.DefaultTenant)); got != listed {
		w.t.Errorf("%s: the routes listed go over %q, want %q", when, got, listed)
	}
	var came, went []string
	for _, ev := range w.drift.all()[w.told:] {
		w.told++
		for _, p := range ev.Appeared {
			came = append(came, strings.Split(p.Route, " → ")[1])
		}
		for _, p := range ev.Resolved {
			went = append(went, strings.Split(p.Route, " → ")[1])
		}
	}
	if got := strings.Join(came, " "); got != appeared {
		w.t.Errorf("%s: told of new routes over %q, want %q", when, got, appeared)
	}
	if got := strings.Join(went, " "); got != resolved {
		w.t.Errorf("%s: told that the routes over %q are resolved, want %q", when, got, resolved)
	}
}

// The pass lists one route between an entry and a sensitive asset, the likeliest. When a
// likelier one opens, the first leaves the list and is as open as before. It used to be
// announced as resolved, and recorded so; when the likelier one was closed it came back as a
// new route that had been open for no time at all. A restart of the engine changes none of it.
func TestARouteThatALikelierOneHidesIsNotResolved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "history.json")
		restarted := func(store *scriptedStore) (*watch, *history.Store) {
			h, err := history.New(file)
			if err != nil {
				t.Fatal(err)
			}
			return newWatch(t, store, h), h
		}
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w, h := restarted(store)
		since := func(way string) (hours float64, open bool) {
			t.Helper()
			rec, ok, _ := h.Get(graph.DefaultTenant, wayID(way))
			if !ok || rec.Reopens != 0 {
				t.Errorf("the record of the route over %s is %+v (found %v), want one never reopened", way, rec, ok)
			}
			if rec.Open {
				return time.Since(rec.FirstSeen).Hours(), true
			}
			return rec.ResolvedAt.Sub(rec.FirstSeen).Hours(), false
		}

		store.set(ways(map[string]float64{"a": 0.8}))
		w.tick("a alone", "a", "", "")
		store.set(ways(map[string]float64{"a": 0.8, "c": 0.95}))
		w.tick("c opens", "c", "c", "")
		w, h = restarted(store)
		w.tick("after a restart", "c", "", "")
		if hours, open := since("a"); !open || hours != 2 {
			t.Errorf("the hidden route is open %v for %v hours, want open for 2", open, hours)
		}
		if st := h.Stats(graph.DefaultTenant); st.ResolvedPaths != 0 || st.OpenPaths != 1 {
			t.Errorf("with a route hidden: %+v, want 1 open path listed and none resolved", st)
		}
		store.set(ways(map[string]float64{"a": 0.8}))
		w.tick("c closes", "a", "", "c")
		if hours, open := since("a"); !open || hours != 3 {
			t.Errorf("the route that is back is open %v for %v hours, want open for 3", open, hours)
		}
		store.set(ways(map[string]float64{"a": 0.8, "c": 0.95}))
		w.tick("c opens again", "c", "c", "")
		store.set(ways(map[string]float64{"c": 0.95}))
		w.tick("a closes, behind c", "c", "", "a")
		if hours, open := since("a"); open || hours != 5 {
			t.Errorf("the route closed while hidden is open %v, after %v hours, want resolved after 5", open, hours)
		}
	})

	// Without a store the history is kept in memory, and tells the same.
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		store.set(ways(map[string]float64{"a": 0.8}))
		w.tick("a alone", "a", "", "")
		store.set(ways(map[string]float64{"a": 0.8, "c": 0.95}))
		w.tick("c opens", "c", "c", "")
		store.set(ways(map[string]float64{"b": 0.8}))
		w.tick("b opens, a and c close", "b", "b", "c a")
	})
}

// A graph kept in memory is empty after a restart, and its feeds come back one at a time. That
// used to resolve every route the history had as open, and each came back with its feed as a
// regression that had been open for no time at all. Now a route is closed by not being in the
// graph once this run has listed it, or a day after the start.
func TestARestartWithTheGraphInMemoryClosesNoRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "history.json")
		run := func() (*watch, *history.Store) {
			t.Helper()
			h, err := history.New(file)
			if err != nil {
				t.Fatal(err)
			}
			return newWatch(t, memory.New(), h), h
		}
		// feed is a report of one way, from an entry of its own to an asset of its own.
		feed := func(w *watch, way string, p float64, sensitive bool) {
			t.Helper()
			lb, role := "lb-"+way, "role-"+way
			if err := w.graph.UpsertBatch(context.Background(), []ontology.Node{
				{ID: lb, Label: ontology.LabelLoadBalancer, Name: lb, Properties: map[string]any{ontology.PropInternetExposed: true}},
				{ID: way, Label: ontology.LabelContainer, Name: way},
				{ID: role, Label: ontology.LabelIAMRole, Name: role, Properties: map[string]any{ontology.PropCrownJewel: sensitive}},
			}, []ontology.Edge{
				{Type: ontology.EdgeExposes, From: lb, To: way, ExploitProbability: p},
				{Type: ontology.EdgeAssumes, From: way, To: role, ExploitProbability: 0.9},
			}); err != nil {
				t.Fatal(err)
			}
		}

		w, _ := run()
		feed(w, "a", 0.9, true)
		feed(w, "b", 0.8, true)
		feed(w, "c", 0.7, true)
		w.tick("the first run", "a b c", "", "")
		opened, id := time.Now(), map[string]string{}
		for _, p := range w.svc.Latest(graph.DefaultTenant) {
			id[p.Nodes[1].Name] = p.ID
		}

		time.Sleep(72 * time.Hour)
		w, h := run()
		w.tick("back after three days, and no feed is", "", "", "")
		w.tick("nor an hour later", "", "", "")
		feed(w, "a", 0.9, true)
		w.tick("the first feed is", "a", "", "")
		feed(w, "a", 0.9, false)
		feed(w, "b", 0.8, true)
		w.tick("a is closed, and b is back", "b", "", "a")
		time.Sleep(18 * time.Hour)
		feed(w, "b", 0.8, true)
		w.tick("c is not back after 23 hours", "b", "", "")
		feed(w, "b", 0.8, true)
		w.tick("nor after a day", "b", "", "c")

		for way, hours := range map[string]float64{"a": 72 + 4, "b": 0, "c": 72 + 24} { // 0: open
			rec, _, _ := h.Get(graph.DefaultTenant, id[way])
			if !rec.FirstSeen.Equal(opened) || rec.Reopens != 0 || rec.Open != (hours == 0) {
				t.Errorf("the route over %s has the record %+v, want one open since %v and never reopened", way, rec, opened)
			}
			if !rec.Open && rec.ResolvedAt.Sub(opened).Hours() != hours {
				t.Errorf("the route over %s was closed after %v, want %v hours", way, rec.ResolvedAt.Sub(opened), hours)
			}
		}
		for _, p := range h.Trend(graph.DefaultTenant, 0) {
			if p.CriticalPaths == 0 {
				t.Errorf("the trend has a pass over the empty graph: %+v", p)
			}
		}

		// No run lasts for a day now: b is not back in any, and is closed after a week.
		for day := 1; day <= 8; day++ {
			time.Sleep(20 * time.Hour)
			w, h = run()
			feed(w, "d", 0.9, true)
			w.tick(fmt.Sprintf("day %d without b", day), "d", map[int]string{1: "d"}[day], map[int]string{8: "b"}[day])
			if rec, _, _ := h.Get(graph.DefaultTenant, id["b"]); rec.Open != (day <= 7) {
				t.Errorf("day %d: the route over b is open %v", day, rec.Open)
			}
		}
		// After more than a week a route is no longer waited for, but an empty graph closes none.
		time.Sleep(8 * 24 * time.Hour)
		w, _ = run()
		w.tick("eight days later, before any feed", "", "", "")
		feed(w, "d", 0.9, true)
		w.tick("the feed is back", "d", "", "")
	})

	// A graph that lasts is believed from the first pass on.
	synctest.Test(t, func(t *testing.T) {
		h, err := history.New("")
		if err != nil {
			t.Fatal(err)
		}
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		store.set(ways(map[string]float64{"a": 0.8}))
		newWatch(t, store, h).tick("the first run", "a", "", "")
		time.Sleep(time.Minute)
		w := newWatch(t, store, h)
		store.set(ways(map[string]float64{"b": 0.8}))
		w.tick("a restart, and a was closed meanwhile", "b", "b", "a")
		if rec, _, _ := h.Get(graph.DefaultTenant, wayID("a")); rec.Open || rec.ResolvedAt == nil || !rec.ResolvedAt.Equal(time.Now()) {
			t.Errorf("the record of the route over a is %+v, want it resolved now", rec)
		}
	})
}

// The first pass of a run used to tell nobody anything, so a route that a deployment opened
// while the engine was down for its upgrade was never announced. The history knows what was
// open before; where there is none, everything would be news, and nothing is told.
func TestWhatChangedWhileTheEngineWasDownIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, kept := range []bool{true, false} {
			file := filepath.Join(t.TempDir(), "history.json")
			store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
			tick := func(when, listed, appeared, resolved string) { // of a run of its own
				t.Helper()
				if !kept {
					appeared, resolved = "", ""
					file = ""
				}
				h, err := history.New(file)
				if err != nil {
					t.Fatal(err)
				}
				newWatch(t, store, h).tick(when, listed, appeared, resolved)
			}
			store.set(ways(nil))
			tick("a new install, with no route yet", "", "", "")
			store.set(ways(map[string]float64{"a": 0.8}))
			tick("a opened while it was down", "a", "a", "")
			tick("nothing did", "a", "", "")
			store.set(ways(map[string]float64{"b": 0.8}))
			tick("b opened, and a was closed", "b", "b", "a")

			// It is stopped in the middle of a pass, which tells nobody any more.
			store.set(ways(map[string]float64{"c": 0.8}))
			h, err := history.New(file)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(t.Context())
			store.during = stop
			newWatch(t, store, h).svc.runOnce(ctx)
			store.during = nil
			tick("c opened and b was closed just before it stopped", "c", "c", "b")
		}
	})
}

// A chat that is busy answers 429, one that is down nothing at all. The alert was sent once,
// and the next one named only what was new since. Now it waits, and goes out with the next.
func TestARefusedAlertGoesOutWithTheNext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		var suppressed atomic.Pointer[map[string]suppress.Record]
		suppressed.Store(&map[string]suppress.Record{})
		w.svc.WithSuppressed(func(context.Context, string) (map[string]suppress.Record, error) { return *suppressed.Load(), nil })

		store.set(apart("a", "b"))
		w.tick("the first pass", "a b", "", "")
		w.drift.refuse(errors.New("503 Service Unavailable"))
		failures, _ := scraped(t, `perspectivegraph_outbound_failures_total{kind="alert"}`)
		store.set(apart("a", "b", "c", "d", "e"))
		w.tick("the chat is down when c, d and e open", "a b c d e", "", "")
		if n, ok := scraped(t, `perspectivegraph_outbound_failures_total{kind="alert"}`); !ok || n != failures+1 {
			t.Errorf("one alert was refused, and the count went from %v to %v (exported %v)", failures, n, ok)
		}
		store.set(apart("b", "d", "e", "f"))
		for _, p := range w.svc.Latest(graph.DefaultTenant) {
			if p.Nodes[1].Name == "d" {
				suppressed.Store(&map[string]suppress.Record{p.ID: {}})
			}
		}
		w.tick("a and c are closed, d is suppressed and f opens", "b d e f", "", "")
		w.drift.refuse(nil)
		w.tick("the chat is back, and nothing is new", "b d e f", "e f", "a")
		w.tick("nor later", "b d e f", "", "")
	})
}

// An alert that the receiver does not take for what it is would be refused at every try, longer each
// time by the news since. It is dropped, and the log says so: the next one has its own news alone.
func TestAnAlertThatNoReceiverTakesHoldsUpNoOther(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(prev)
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		failures, _ := scraped(t, `perspectivegraph_outbound_failures_total{kind="alert"}`)
		store.set(ways(map[string]float64{"a": 0.5}))
		w.tick("the first pass", "a", "", "")
		w.drift.refuse(&httpx.StatusError{Code: http.StatusBadRequest})
		store.set(ways(map[string]float64{"b": 0.5}))
		w.tick("the chat does not take the alert on a and b", "b", "", "")
		w.drift.refuse(nil)
		w.tick("nor is it sent again", "b", "", "")
		store.set(ways(map[string]float64{"c": 0.5}))
		w.tick("the next alert", "c", "c", "b")
		if n, _ := scraped(t, `perspectivegraph_outbound_failures_total{kind="alert"}`); n != failures+1 {
			t.Errorf("one alert was refused, and the count went from %v to %v", failures, n)
		}
	})
	if !strings.Contains(logged.String(), "level=ERROR") || !strings.Contains(logged.String(), "appeared=1 resolved=1") {
		t.Errorf("the log does not say what nobody was told:\n%s", logged.String())
	}
}

// A roll-out replaces every pod of a workload, and changes nothing that is told of the routes
// through it: the route is listed once however many replicas there are, under the id it had,
// with its age, and what was decided on it holds.
func TestARolloutIsNoNews(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, err := history.New("")
		if err != nil {
			t.Fatal(err)
		}
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, h)
		rng := rand.New(rand.NewSource(1))
		replicas := func(n int) graph.Snapshot {
			return replicated(ways(map[string]float64{"web": 0.9, "vpn": 0.5}), map[string]int{"lb": n, "web": n}, rng)
		}
		store.set(replicas(3))
		w.tick("3 replicas", "web", "", "")
		id := w.svc.Latest(graph.DefaultTenant)[0].ID
		w.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) { return map[string]bool{id: true}, nil })
		w.tick("the route is decided on", "web vpn", "", "")
		for _, n := range []int{3, 1, 5} {
			store.set(replicas(n))
			w.tick(fmt.Sprintf("every pod replaced, %d now", n), "web vpn", "", "")
		}
		if rec, _, _ := h.Get(graph.DefaultTenant, id); !rec.Open || rec.Reopens != 0 || time.Since(rec.FirstSeen) != 4*time.Hour {
			t.Errorf("after the roll-outs the route has the record %+v, want it open since the first pass", rec)
		}
	})
}

// A pass that cannot read which routes were open is not recorded: it would close every hidden
// one. The trend goes on.
func TestAPassThatCannotReadTheOpenRoutesIsNotRecorded(t *testing.T) {
	mgr, _, _ := hookedManager(t)
	h := &countingHistory{unreadable: errors.New("the database went away")}
	svc := NewService(mgr, time.Minute, nil).WithHistory(h)
	svc.runTenant(context.Background(), graph.DefaultTenant)
	if h.passes != 0 || h.trends != 1 {
		t.Errorf("%d passes and %d trend samples recorded, want the sample alone", h.passes, h.trends)
	}
}

// A decision is about one route. Suppressing the likeliest between an entry and a sensitive
// asset, or refuting it, used to take every other route between the two off the board with it:
// the pass lists one, and that one was marked as dealt with. Now the next one is listed too,
// at the next tick and not at the next write to the graph, down to one nobody has decided on.
// Listing it is no news: it was open all along.
func TestADecisionOnARouteDoesNotHideTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, err := history.New("")
		if err != nil {
			t.Fatal(err)
		}
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, h)
		var heard []string // what the sink is given, and the merge gate reads
		w.svc.sink = sinkFunc(func(tenant string, paths []AttackPath) {
			heard = append(heard, waysOf(paths))
			if gate := waysOf(w.svc.Pass(tenant).Paths); gate != waysOf(paths) {
				t.Errorf("the merge gate reads the routes over %q, the sink was given those over %q", gate, waysOf(paths))
			}
		})
		var decided []string
		w.svc.WithDecisions(func(_ context.Context, tenant string) (map[string]bool, error) {
			if tenant != graph.DefaultTenant {
				t.Errorf("asked for the decisions of tenant %q", tenant)
			}
			ids := map[string]bool{}
			for _, way := range decided {
				ids[wayID(way)] = true
			}
			return ids, nil
		})
		// decide runs the tick after the decisions change, over the same graph, and the one
		// after it, which has nothing to do.
		decide := func(listed string, ways ...string) {
			t.Helper()
			decided = ways
			before := w.svc.Status(graph.DefaultTenant)
			w.tick("deciding on "+strings.Join(ways, " "), listed, "", "")
			after := w.svc.Status(graph.DefaultTenant)
			if after.Passes != before.Passes+1 || after.Version != before.Version {
				t.Errorf("deciding on %q ran %d passes over version %d of the graph, want one over version %d",
					ways, after.Passes-before.Passes, after.Version, before.Version)
			}
			if after.Fingerprint == before.Fingerprint {
				t.Errorf("deciding on %q left the fingerprint at %s: a dashboard would not refetch", ways, after.Fingerprint)
			}
			w.tick("nothing new", listed, "", "")
			if again := w.svc.Status(graph.DefaultTenant); again.Passes != after.Passes {
				t.Error("a tick with nothing new ran a pass")
			}
		}

		store.set(ways(map[string]float64{"a": 0.9, "b": 0.8, "c": 0.7, "d": 0.6}))
		w.tick("no decision", "a", "", "")
		w.tick("nothing new", "a", "", "")
		decide("a b", "a")
		if rec, ok, _ := h.Get(graph.DefaultTenant, wayID("b")); !ok || !rec.Open {
			t.Errorf("the route listed with a decided one has the record %+v (found %v), want one of its own", rec, ok)
		}
		decide("a b c", "a", "b")
		decide("a b c d", "a", "b", "c", "d") // every route there is
		decide("a b", "a")                    // the others' decisions ended

		// The graph changes under a decision: what is told is what changed in it.
		store.set(ways(map[string]float64{"a": 0.9, "c": 0.7, "d": 0.6}))
		w.tick("b closes", "a c", "", "b")
		store.set(ways(map[string]float64{"a": 0.9, "c": 0.7, "d": 0.6, "e": 0.85}))
		w.tick("e opens", "a e", "e", "")
		store.set(ways(map[string]float64{"c": 0.7, "d": 0.6, "e": 0.85}))
		w.tick("a closes", "e", "", "a")
		store.set(ways(map[string]float64{"a": 0.9, "c": 0.7, "d": 0.6, "e": 0.85, "f": 0.87}))
		w.tick("a comes back, and f opens behind it", "a f", "a f", "")

		if want := strings.Split(strings.Repeat("a,", 7)+"e,a", ","); !slices.Equal(heard, want) {
			t.Errorf("the sink and the merge gate were given the routes over %q, want %q: they take no notice of a decision", heard, want)
		}
		for _, p := range h.Trend(graph.DefaultTenant, 0) {
			if p.CriticalPaths != 1 {
				t.Errorf("the trend is %+v, want 1 throughout: a decision opens no route", h.Trend(graph.DefaultTenant, 0))
				break
			}
		}
	})
}

// deciding has a watch's passes list what is open behind the routes over these ways.
func (w *watch) deciding(ways ...string) {
	ids := map[string]bool{}
	for _, way := range ways {
		ids[wayID(way)] = true
	}
	w.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) { return ids, nil })
}

// A route behind one that was decided on is news if it opened, and none if the decision is what brings it
// into the list. The record of the one in front tells which: it holds after a restart, and while that one
// is hidden, and for all of a row.
func TestARouteBehindADecidedOneIsNewsIfItOpened(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "history.json")
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		start := func(decided ...string) *watch {
			t.Helper()
			h, err := history.New(file)
			if err != nil {
				t.Fatal(err)
			}
			w := newWatch(t, store, h)
			w.deciding(decided...)
			return w
		}

		store.set(ways(map[string]float64{"a": 0.9}))
		w := start("a")
		w.tick("a is suppressed", "a", "", "")
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5}))
		w = start("a")
		w.tick("b opened behind it while the engine was down", "a b", "b", "")

		store.set(ways(map[string]float64{"a": 0.9, "c": 0.95}))
		w.tick("b closes, and c opens and hides a", "c", "c", "b")
		store.set(ways(map[string]float64{"a": 0.9, "c": 0.95, "b": 0.5, "d": 0.4}))
		w.tick("b and d open behind both", "c", "", "")
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5, "d": 0.4}))
		w.tick("c closes, and b is the next to look at", "a b", "b", "c")

		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5, "d": 0.4, "e": 0.3}))
		w.tick("e opens at the end of the row", "a b", "", "")
		w.deciding("a", "b", "d")
		w.tick("b is suppressed, and d was already: e was open before", "a b d e", "", "")
		w = start("a", "b", "d")
		w.tick("a restart", "a b d e", "", "")

		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5, "d": 0.4, "f": 0.35}))
		w.tick("e closes, and f opens", "a b d f", "f", "e")
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5, "d": 0.4, "f": 0.35, "g": 0.2}))
		w.deciding("a", "b", "d", "f")
		w.tick("g opens and f is suppressed at once, and nobody can say which came first", "a b d f g", "", "")
	})
}

// A release before this one listed no route behind a decided one, and its records do not say which were
// decided on. The first start after the upgrade lists them, and tells nobody: they were open.
func TestTheRoutesThatAnUpgradeListsAreNoNews(t *testing.T) {
	for listed, decided := range map[string][]string{"a": nil, "a b": {"a"}, "a b c": {"a", "b"}} {
		synctest.Test(t, func(t *testing.T) {
			at := func(ago time.Duration) string { return time.Now().Add(-ago).UTC().Format(time.RFC3339) }
			file := filepath.Join(t.TempDir(), "history.json")
			if err := os.WriteFile(file, fmt.Appendf(nil, `{"paths": [
				{"id": %q, "tenant": "default", "route": "edge → a → admin", "score": 0.8, "first_seen": %q, "last_seen": %q, "open": true, "reopens": 0},
				{"id": %q, "tenant": "default", "route": "edge → b → admin", "score": 0.8, "first_seen": %q, "last_seen": %q, "open": false, "resolved_at": %q, "reopens": 0}
			], "posture": [{"tenant": "default", "at": %q, "critical_paths": 1, "risk_pct": 40}]}`,
				wayID("a"), at(900*time.Hour), at(time.Minute), wayID("b"), at(900*time.Hour), at(400*time.Hour), at(400*time.Hour), at(time.Minute)), 0o600); err != nil {
				t.Fatal(err)
			}
			h, err := history.New(file)
			if err != nil {
				t.Fatal(err)
			}
			store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
			w := newWatch(t, store, h)
			w.deciding(decided...)
			store.set(ways(map[string]float64{"a": 0.9, "b": 0.8, "c": 0.7}))
			w.tick("the first start after the upgrade", listed, "", "")
			w.tick("later", listed, "", "")
		})
	}
}

// A suppressed route is one the team has decided about. When it went, the chat was told that
// it was resolved, and when it came back, that there was a new critical route.
func TestNoAlertNamesASuppressedRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		active, unreadable := map[string]suppress.Record{}, error(nil)
		w.svc.WithSuppressed(func(_ context.Context, tenant string) (map[string]suppress.Record, error) {
			if tenant != graph.DefaultTenant {
				t.Errorf("asked for the suppressions of tenant %q", tenant)
			}
			return active, unreadable
		})
		there, gone := ways(map[string]float64{"a": 0.9}), ways(nil)

		store.set(there)
		w.tick("the first pass", "a", "", "")
		active[wayID("a")] = suppress.Record{}
		store.set(gone)
		w.tick("a suppressed route goes", "", "", "")
		store.set(there)
		w.tick("and comes back", "a", "", "")

		delete(active, wayID("a"))
		store.set(gone)
		w.tick("the suppression has ended, and it goes", "", "", "a")
		active[wayID("a")], unreadable = suppress.Record{}, errors.New("the database went away")
		store.set(there)
		w.tick("the suppressions cannot be read", "a", "a", "")
	})
}

// While the decisions cannot be read the last ones read hold, and the log says so once: taken
// as none, they would take off the list the routes that are on it because of them.
func TestTheLastDecisionsReadHoldWhileTheyCannotBeRead(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		var unreadable error
		w.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) {
			if unreadable != nil {
				return nil, unreadable
			}
			return map[string]bool{wayID("a"): true}, nil
		})
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.8}))
		w.tick("a is decided on", "a b", "", "")
		unreadable = errors.New("the database went away")
		w.tick("unreadable", "a b", "", "")
		if n := w.svc.Status(graph.DefaultTenant).Passes; n != 1 {
			t.Errorf("%d passes, want 1: decisions that cannot be read are no change of them", n)
		}
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.8, "c": 0.85}))
		w.tick("a new route while unreadable", "a c", "c", "")
		unreadable = nil
		w.tick("readable again", "a c", "", "")
	})
	const refused, back = "verdicts cannot be read", "can be read again"
	if strings.Count(logged.String(), refused) != 1 || strings.Count(logged.String(), back) != 1 {
		t.Errorf("want one line when the decisions cannot be read and one when they can again, got:\n%s", logged.String())
	}
}

// After a start there is no last answer to go by, and the routes are listed as if nobody had decided on
// any. The record of a route goes on saying that somebody had. The next pass would take the decision for a
// new one otherwise, and what opened behind the route while the engine was down for open before.
func TestTheHistorySaysWhatWasDecidedOnUntilTheDecisionsAreRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, err := history.New("")
		if err != nil {
			t.Fatal(err)
		}
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		store.set(ways(map[string]float64{"a": 0.8}))
		w := newWatch(t, store, h)
		w.deciding("a")
		w.tick("a is decided on", "a", "", "")
		w = newWatch(t, store, h)
		w.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) {
			return nil, errors.New("the database went away")
		})
		store.set(ways(map[string]float64{"a": 0.8, "b": 0.7}))
		w.tick("b opened while it was down, and the decisions cannot be read", "a", "", "")
		store.set(ways(map[string]float64{"a": 0.8, "b": 0.7, "c": 0.9}))
		w.tick("nor now, and c opens", "c", "c", "")
		store.set(ways(map[string]float64{"a": 0.8, "b": 0.7}))
		w.tick("c closes", "a", "", "c")
		w.deciding("a")
		w.tick("they can be read", "a b", "b", "")
	})
}

// An invariant that is broken many times is one line in the log, with how many times: behind
// one entry there can be thousands of violations, on every pass.
func TestABrokenInvariantIsOneLineInTheLog(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	snap := ways(map[string]float64{"a": 0.9})
	for _, image := range []string{"shop:1", "bank:1", "mail:1"} {
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: image, Label: ontology.LabelImage, Properties: map[string]any{ontology.PropSigned: false}})
		snap.Edges = append(snap.Edges, ontology.Edge{Type: ontology.EdgeBuiltFrom, From: "a", To: image})
	}
	store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
	store.set(snap)
	w := newWatch(t, store, nil)
	w.svc.WithPolicy(policy.NewEngine(policy.Builtins()...))
	w.svc.runTenant(context.Background(), graph.DefaultTenant)
	if n := len(w.svc.Violations(graph.DefaultTenant)); n != 4 {
		t.Errorf("%d violations, want the sensitive asset and the three images", n)
	}
	for _, want := range []string{"id=no-internet-to-sensitive-asset severity=CRITICAL violations=1", "id=no-internet-to-unsigned-image severity=HIGH violations=3"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log has no line with %q", want)
		}
	}
	if n := strings.Count(logged.String(), "policy invariant violated"); n != 2 {
		t.Errorf("%d lines in the log for two broken invariants", n)
	}
}

// hold is a session with the database, which says that a tenant is this replica's.
type hold struct{ mine, held bool }

func (h *hold) Assign(_ context.Context, tenants []string) []string {
	if !h.mine {
		return nil
	}
	return tenants
}
func (h *hold) Holds(context.Context, string) bool { return h.held }
func (h *hold) IsLeader(context.Context) bool      { return h.held }

// both runs a test with a lease on the tenant, where the replicas share the history, and with one
// leader for all, where each has its own.
func both(t *testing.T, f func(t *testing.T, w *watch, store *scriptedStore, h *hold)) {
	for name, told := range map[string]func(*Service, *hold, *history.Store){
		"a lease on the tenant": func(s *Service, h *hold, file *history.Store) {
			s.WithPartition(h).WithHistory(&oneHistory{Store: file})
		},
		"one leader": func(s *Service, h *hold, _ *history.Store) { s.WithLeader(h) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				file, err := history.New(filepath.Join(t.TempDir(), "history.json"))
				if err != nil {
					t.Fatal(err)
				}
				store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
				w, h := newWatch(t, store, file), &hold{mine: true, held: true}
				told(w.svc, h, file)
				f(t, w, store, h)
			})
		})
	}
}

// The session can drop while a pass runs and be back at the next tick. What that pass found is told
// then, and once: the pass after it used to know it already, and nobody was ever told.
func TestAPassThatCouldNotBeToldIsToldByTheNext(t *testing.T) {
	both(t, func(t *testing.T, w *watch, store *scriptedStore, h *hold) {
		w.every = time.Minute
		store.during = func() { h.held = false }
		store.set(ways(map[string]float64{"a": 0.5}))
		w.tick("the session drops in the first pass of all", "a", "", "")
		h.held, store.during = true, nil
		w.tick("it is back, and a is no news", "a", "", "")
		store.during = func() { h.held = false }
		store.set(ways(map[string]float64{"b": 0.5}))
		w.tick("the session drops", "b", "", "")
		h.held = true
		store.set(ways(map[string]float64{"b": 0.4, "c": 0.5}))
		w.tick("it is back, and drops again", "c", "", "")
		h.held, store.during = true, nil
		w.tick("it is back, and nothing was written", "c", "c", "a")
		passes := w.svc.Status(graph.DefaultTenant).Passes
		w.tick("a tick later", "c", "", "")
		if n := w.svc.Status(graph.DefaultTenant).Passes; n != passes {
			t.Errorf("%d passes more on a graph that nobody wrote to, and all is told", n-passes)
		}
		w.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) { return map[string]bool{wayID("c"): true}, nil })
		store.during = func() { h.held = false }
		w.tick("a decision on c brings b into the list, and the session drops", "c b", "", "")
		h.held, store.during = true, nil
		w.tick("it is back, and b was open all along", "c b", "", "")
	})
}

// The first pass of all found no route, and the session dropped in it. The next one is compared with
// it all the same: a route that opened between the two is news.
func TestWhatOpensAfterAFirstPassThatWasCutIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, h := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, &hold{held: true}
		w := newWatch(t, store, nil)
		w.svc.WithLeader(h)
		w.every = time.Minute
		store.during = func() { h.held = false }
		store.set(ways(nil))
		w.tick("the session drops in the first pass of all", "", "", "")
		h.held, store.during = true, nil
		store.set(ways(map[string]float64{"a": 0.5}))
		w.tick("it is back, and a opened", "a", "a", "")
	})
	synctest.Test(t, func(t *testing.T) {
		w, store, l, c := leased(t)
		w.deciding("a")
		store.set(ways(map[string]float64{"a": 0.9}))
		l.dropAfter(3)
		w.ticks(1, nil)
		l.dropAfter(-1)
		store.set(ways(map[string]float64{"a": 0.9, "b": 0.5}))
		w.ticks(1, nil)
		if got := c.knows(graph.DefaultTenant); got != "b" {
			t.Errorf("a was decided on in the first pass, which was cut, and b opened behind it: the chat knows of %q, want b", got)
		}
	})
}

// replicaOf is one of the replicas that share the tenants by leases, with one chat and one history, over
// the graph of one tenant.
func replicaOf(t *testing.T, store graph.Store, db *leaseTable, passes *memPasses, c *chat) (*watch, *leases) {
	t.Helper()
	w, l := newWatch(t, store, &oneHistory{Store: passes.history}), newLeases(db)
	w.svc.WithPartition(l).WithPassStore(passes).WithNotifier(c)
	return w, l
}

// A history that the replicas share knows nothing of a tenant until a pass of it is recorded, and the
// first can be cut anywhere, or not be recorded. Whoever goes on compares its pass with the one that was
// shared, if one was. All that was open from the start used to be announced.
func TestTheFirstPassIsNoNewsWhereverItIsCut(t *testing.T) {
	const refused = 7
	for questions := range refused + 1 { // that the first replica's session answers; the last time the history refuses the pass
		synctest.Test(t, func(t *testing.T) {
			store, c := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, &chat{}
			db, passes := &leaseTable{holder: map[string]*leases{}}, newMemPasses()
			one, session := replicaOf(t, store, db, passes, c)
			store.set(apart("a", "b", "c", "d"))
			session.dropAfter(questions)
			if questions == refused {
				session.dropAfter(-1)
				one.svc.history.(*oneHistory).down = errors.New("canceling statement due to user request")
			}
			one.ticks(1, nil)
			db.Lock()
			session.close() // it is stopped, and another one, or itself after a restart, goes on
			db.Unlock()
			two, _ := replicaOf(t, store, db, passes, c)
			two.svc.followOnce(t.Context())
			two.ticks(1, nil)
			if c.heard != 0 {
				t.Errorf("the first pass was cut after %d questions, and the chat was told of the routes over %q: none has opened", questions, c.knows(graph.DefaultTenant))
			}
			store.set(apart("a", "b", "c", "d", "e"))
			two.ticks(1, nil)
			if got := c.knows(graph.DefaultTenant); got != "e" || c.heard != 1 {
				t.Errorf("the first pass was cut after %d questions, and the chat was told %d times, and knows of %q: want e, once", questions, c.heard, got)
			}
		})
	}
}

// deafHistory does not say whether it knows a tenant, for so many questions.
type deafHistory struct {
	*oneHistory
	deaf int
}

func (h *deafHistory) Known(tenant string) (bool, error) {
	if h.deaf > 0 {
		h.deaf--
		return false, errors.New("the database went away")
	}
	return h.oneHistory.Known(tenant)
}

// A tenant can have no open route for days, and then only the history can say that what opens now is not
// what was open from the start. While it does not answer, the pass is neither recorded nor told. And it
// knows it still after a day and more in which it took no pass, but the points of the trend, which forgets
// the oldest.
func TestWhatOpensInAQuietTenantIsToldThoughTheHistoryFails(t *testing.T) {
	for what, fails := range map[string]func(h *deafHistory, l *leases){
		"the session drops, and then the history does not say whether it knows the tenant": func(h *deafHistory, l *leases) {
			l.dropAfter(3)
			h.deaf = 1
		},
		"the history takes no pass for 40 hours": func(h *deafHistory, _ *leases) {
			h.down = errors.New("the disk is full")
		},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, store, l, c := leased(t)
				h := &deafHistory{oneHistory: w.svc.history.(*oneHistory)}
				w.svc.WithHistory(h)
				store.set(apart())
				w.ticks(10, nil)
				fails(h, l)
				store.set(apart("a"))
				w.ticks(40*60, nil)
				h.down = nil
				w.ticks(60+forceRescanShared, nil)
				if got := c.knows(graph.DefaultTenant); got != "a" || c.heard != 1 {
					t.Errorf("the chat was told %d times, and knows of %q: want a, once", c.heard, got)
				}
			})
		})
	}
}

// The lead can come to a replica, and be gone before its first pass is told. Nobody else may have told
// it, so it is told as soon as this one leads again, with what was written since.
func TestWhatOneFoundThatLedForAMomentIsToldLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w, l := newWatch(t, store, nil), &lead{session: session{yes: -1}, back: time.Now().Add(150 * time.Second)}
		w.svc.WithLeader(l)
		w.every = time.Minute
		store.set(ways(map[string]float64{"a": 0.5}))
		w.tick("another one leads", "a", "", "")
		store.set(ways(map[string]float64{"b": 0.5}))
		w.tick("still", "b", "", "")
		l.dropAfter(1)
		store.set(ways(map[string]float64{"c": 0.5}))
		w.tick("this one does, for a moment", "c", "", "")
		l.back = time.Now().Add(90 * time.Second)
		store.set(ways(map[string]float64{"d": 0.5}))
		w.tick("a write while nobody does", "d", "", "")
		w.tick("this one leads again", "d", "d", "b")
	})
}

// A comment, a status or an alert can wait for its receiver. Whoever sends it asks then whether the
// tenant is still this replica's, and drops it when it is not: the next pass hands it over again.
func TestWhatIsDroppedWhileTheSessionIsAwayIsHandedOverAgain(t *testing.T) {
	both(t, func(t *testing.T, w *watch, store *scriptedStore, h *hold) {
		sink := &recordingSink{}
		w.svc.sink = sink
		store.set(ways(map[string]float64{"a": 0.5}))
		w.tick("at first", "a", "", "")
		h.held = false
		if w.svc.HoldsForSink(t.Context(), graph.DefaultTenant) {
			t.Fatal("the tenant is held without a session")
		}
		h.held = true
		w.tick("the session is back", "a", "", "")
		if sink.calls != 2 {
			t.Errorf("the passes were handed over %d times, want 2: nothing was written, and something was dropped", sink.calls)
		}
		w.tick("a tick later", "a", "", "")
		if sink.calls != 2 {
			t.Errorf("handed over %d times, and nothing was dropped since the second", sink.calls)
		}
	})
}

// leased is a replica that holds the tenants by leases, over the graph of one of them.
func leased(t *testing.T) (w *watch, store *scriptedStore, l *leases, c *chat) {
	t.Helper()
	store, l, c = &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, newLeases(&leaseTable{holder: map[string]*leases{}}), &chat{}
	passes := newMemPasses()
	w = newWatch(t, store, &oneHistory{Store: passes.history})
	w.svc.WithPartition(l).WithPassStore(passes).WithNotifier(c)
	return w, store, l, c
}

// ticks runs so many, a minute apart, and returns at which of them there was a pass.
func (w *watch) ticks(n int, before func()) (passes []int) {
	for i := range n {
		time.Sleep(time.Minute)
		if before != nil {
			before()
		}
		had := w.svc.Status(graph.DefaultTenant).Passes
		w.svc.runOnce(context.Background())
		synctest.Wait()
		if w.svc.Status(graph.DefaultTenant).Passes > had {
			passes = append(passes, i)
		}
	}
	return passes
}

// The session can drop anywhere in a pass, and do so in every one: something on the way to the
// database may close a connection that is silent for as long as a simulation takes. What changed is
// told once all the same, and what changes back is told too. What was open from the start is no news.
func TestAChangeIsToldOnceWhereverTheSessionDrops(t *testing.T) {
	for questions := range 8 {
		synctest.Test(t, func(t *testing.T) {
			w, store, l, c := leased(t)
			dropping := func() { l.dropAfter(questions) }
			store.set(apart("c"))
			w.ticks(10, dropping)
			l.dropAfter(-1)
			w.ticks(10, nil)
			most := 7 // with the pauses between them
			if questions >= 4 {
				most = 1 // it drops in the simulation, or not in a pass: all got out before
			}
			for _, open := range [][]string{{"a", "c"}, {"b", "c"}, {"a", "b", "c"}} {
				store.set(apart(open...))
				if n := len(w.ticks(100, dropping)); n > most {
					t.Errorf("the session drops after %d questions: %d passes in 100 ticks for one write, want %d at most", questions, n, most)
				}
			}
			l.dropAfter(-1)
			w.ticks(forceRescanShared+2, nil)
			if got := c.knows(graph.DefaultTenant); got != "a b" || len(c.wrong) > 0 {
				t.Errorf("the session drops after %d questions: the chat knows that the routes over %q are open, want \"a b\"; and it was told wrong: %q",
					questions, got, c.wrong)
			}
			if questions >= 4 && c.heard != 4 {
				t.Errorf("the chat was told of %d changes, want 4: a opens, b opens and a closes, a opens again", c.heard)
			}
		})
	}
}

// What did not get out is handed over again by another pass, and that costs what any pass does. So
// where it never gets out, the next comes after one tick, then two, four and so on, up to the forced
// rescan; and a write, or a pass that gets everything out, ends the pauses.
func TestWhatNeverGetsOutIsTriedLessAndLessOften(t *testing.T) {
	down := errors.New("the database went away")
	for what, breaks := range map[string]func(w *watch, store *scriptedStore, l *leases, broken bool){
		"the alert: the session drops while the graph is read": func(_ *watch, store *scriptedStore, l *leases, broken bool) {
			store.during = nil
			if broken {
				store.during = func() { l.dropAfter(0) }
			}
		},
		"the record: the history cannot be written": func(w *watch, _ *scriptedStore, _ *leases, broken bool) {
			w.svc.history.(*oneHistory).down = map[bool]error{true: down}[broken]
		},
		"the pass for the other replicas": func(w *watch, _ *scriptedStore, _ *leases, broken bool) {
			w.svc.passes.(*memPasses).failed = map[bool]error{true: down}[broken]
		},
		"the message to a forge, which asks later whose the tenant is": func(w *watch, _ *scriptedStore, l *leases, broken bool) {
			w.svc.sink = sinkFunc(func(tenant string, _ []AttackPath) {
				time.AfterFunc(time.Second, func() {
					if broken {
						l.dropAfter(0)
					}
					w.svc.HoldsForSink(context.Background(), tenant)
				})
			})
		},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w, store, l, c := leased(t)
				w.ticks(1, nil)
				breaks(w, store, l, true)
				store.set(apart("a"))
				if got, want := fmt.Sprint(w.ticks(300, nil)), "[0 1 3 7 15 31 63 127 248]"; got != want {
					t.Errorf("passes at the ticks %s after a write, want %s", got, want)
				}
				store.set(apart("a", "b"))
				if got, want := fmt.Sprint(w.ticks(4, nil)), "[0 1 3]"; got != want {
					t.Errorf("passes at the ticks %s after another write, want %s", got, want)
				}
				breaks(w, store, l, false)
				if got, want := fmt.Sprint(w.ticks(200, nil)), "[3 124]"; got != want {
					t.Errorf("passes at the ticks %s once it gets out, want %s: the one that was due, and the forced rescan", got, want)
				}
				if got := c.knows(graph.DefaultTenant); got != "a b" || c.heard != 2 {
					t.Errorf("the chat was told %d times, and knows that the routes over %q are open; want \"a b\", each told once", c.heard, got)
				}
				breaks(w, store, l, true)
				l.dropAfter(0)
				w.svc.HoldsForSink(t.Context(), graph.DefaultTenant)
				if got, want := fmt.Sprint(w.ticks(4, nil)), "[0 2]"; got != want {
					t.Errorf("a message was dropped, and passes ran at the ticks %s; want %s: the pauses begin again", got, want)
				}
			})
		})
	}
}

// Nobody writes to an estate of many tenants, and the session drops somewhere in a round over them:
// the next one takes them back, and there is nothing to make up for. Where a pass was running, that
// one runs again, and no other.
func TestADroppedSessionCostsThePassThatItCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const tenants = 50
		stores := map[string]*scriptedStore{}
		mgr, err := graph.NewManager(t.Context(), func(_ context.Context, tenant string) (graph.Store, error) {
			stores[tenant] = &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New(), version: 1}}
			return stores[tenant], nil
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := range tenants - 1 { // and the default one
			if _, err := mgr.For(t.Context(), fmt.Sprintf("t%02d", i)); err != nil {
				t.Fatal(err)
			}
		}
		l, passes := newLeases(&leaseTable{holder: map[string]*leases{}}), newMemPasses()
		recorded := &oneHistory{Store: passes.history}
		svc := NewService(mgr, time.Minute, nil).WithPartition(l).WithPassStore(passes).
			WithHistory(recorded).WithTTL(24 * time.Hour)
		rounds := func(n int) (passes int64) {
			for range n {
				time.Sleep(time.Minute)
				for tenant := range stores {
					passes -= svc.Status(tenant).Passes
				}
				svc.runOnce(t.Context())
				for tenant := range stores {
					passes += svc.Status(tenant).Passes
				}
			}
			return passes
		}
		cut := func() { l.dropAfter(0); stores["t20"].during = nil }
		stores["t20"].during = cut
		if n := rounds(5); n != tenants+1 || recorded.passes != tenants {
			t.Errorf("the session dropped in one of the first passes: %d ran and %d were recorded, want %d and that one once more", n, recorded.passes, tenants)
		}
		for _, questions := range []int{0, 1, tenants, 2*tenants - 1} {
			l.dropAfter(questions)
			if n := rounds(3); n != 0 {
				t.Errorf("nobody wrote, the session dropped after %d questions, and %d passes ran", questions, n)
			}
		}
		stores["t20"].during = cut
		stores["t20"].version++
		if n := rounds(5); n != 2 {
			t.Errorf("one write, the session dropped in its pass, and %d passes ran; want that one, and once more", n)
		}
	})
}

// Something closes the session in every pass of some tenants, which are written to all the time. The next
// round began with them again, and those behind them waited for good: for their pass, or for another try
// to tell the last. It begins with the first that was left out, and each comes to its turn.
func TestATenantBehindOnesThatDropTheSessionGetsItsTurn(t *testing.T) {
	for _, busy := range [][]string{{"a"}, {"a", "b", "c", "d"}} {
		synctest.Test(t, func(t *testing.T) {
			stores := map[string]*scriptedStore{}
			mgr, err := graph.NewManager(t.Context(), func(_ context.Context, tenant string) (graph.Store, error) {
				stores[tenant] = &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New(), version: 1}}
				return stores[tenant], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			quiet := []string{"x", "y"}
			for _, tenant := range slices.Concat(busy, quiet) {
				if _, err := mgr.For(t.Context(), tenant); err != nil {
					t.Fatal(err)
				}
			}
			l, passes, c := newLeases(&leaseTable{holder: map[string]*leases{}}), newMemPasses(), &chat{}
			svc := NewService(mgr, time.Minute, nil).WithPartition(l).WithPassStore(passes).
				WithHistory(&oneHistory{Store: passes.history}).WithNotifier(c)
			round := func() {
				time.Sleep(time.Minute)
				for _, tenant := range busy {
					stores[tenant].version++
				}
				svc.runOnce(t.Context())
				synctest.Wait()
			}
			round()
			drop := func() { l.dropAfter(0) }
			for _, tenant := range slices.Concat(busy, quiet) {
				stores[tenant].during = drop
				stores[tenant].set(apart(tenant))
			}
			told := func(n int, tenants ...string) {
				t.Helper()
				for range n {
					round()
				}
				for _, tenant := range tenants {
					if got := c.knows(tenant); got != tenant {
						t.Errorf("%d tenants drop the session: after %d rounds the chat knows the routes over %q of %s, want the one that opened", len(busy), n, got, tenant)
					}
				}
			}
			told(len(busy)+len(quiet), nil...)
			for _, tenant := range quiet { // each had a pass, and it was cut
				if n := svc.Status(tenant).Paths; n != 1 {
					t.Errorf("%d tenants drop the session: %s serves %d routes after a round for each tenant, want 1", len(busy), tenant, n)
				}
				stores[tenant].during = nil
			}
			told(3*len(busy)+len(quiet), quiet...)

			// A round begins with x, and the session drops between two questions about it: so does the next.
			svc.next = "x"
			stores["x"].set(apart("x", "z"))
			l.dropAfter(1)
			round()
			round()
			if got := c.knows("x"); got != "x z" {
				t.Errorf("%d tenants drop the session: the chat knows the routes over %q of x, want the one more that opened", len(busy), got)
			}
		})
	}
}

// Every replica analyses every tenant, the lead passes on, and the routes go on opening. The one that led
// waits some minutes for the lead, with what it could not tell; its own history, which the API it serves
// reads, has that after them. And when the lead comes back later, it tells nothing that the other told.
func TestTheLeadComesBackAfterAWhile(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, c := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, &chat{}
		var services [2]*Service
		var histories [2]*history.Store
		leads := [2]*hold{{held: true}, {}}
		for i := range services {
			histories[i], _ = history.New("")
			services[i] = newWatch(t, store, histories[i]).svc.WithLeader(leads[i]).WithNotifier(c)
		}
		ticks := func(n int) {
			for range n {
				time.Sleep(time.Minute)
				for _, svc := range services {
					svc.runOnce(t.Context())
				}
				synctest.Wait()
			}
		}
		store.set(apart("a"))
		ticks(3)
		leads[0].held, leads[1].held = false, true
		store.set(apart("a", "b"))
		ticks(lateTicks + 2) // and nobody writes
		for i, h := range histories {
			if open, _ := h.Open(graph.DefaultTenant); len(open) != 2 {
				t.Errorf("%d ticks after the write replica %d has %d open routes in its history, want 2", lateTicks+2, i, len(open))
			}
		}
		store.set(apart("a", "b", "c"))
		ticks(1)
		leads[0].held, leads[1].held = true, false
		ticks(3)
		if got := c.knows(graph.DefaultTenant); got != "b c" || c.heard != 2 {
			t.Errorf("the chat was told %d times, and knows of %q: want b and c, each once", c.heard, got)
		}
	})
}

// database holds the graph and says who leads. While it is away it does neither.
type database struct {
	scriptedStore
	away bool
	gone *time.Time // its host is gone till then, so a call is not refused: it waits, and fails after two minutes
}

func (d *database) GraphVersion(ctx context.Context) (int64, error) {
	return d.version, d.reach()
}

func (d *database) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	if err := d.reach(); err != nil {
		return graph.Snapshot{}, err
	}
	return d.scriptedStore.Snapshot(ctx)
}

func (d *database) IsLeader(context.Context) bool { return d.reach() == nil }

func (d *database) reach() error {
	if d.away {
		return errors.New("connect: connection refused")
	}
	for start := time.Now(); d.gone != nil && time.Now().Before(*d.gone); time.Sleep(time.Second) {
		if time.Since(start) > 2*time.Minute {
			return errors.New("connect: connection timed out")
		}
	}
	return nil
}

// The one replica has a history of its own, and the database goes away while a pass runs. Nobody else
// can have told what the pass found, so it is told once the database is back, however long that takes.
func TestWhatAnOutageCutIsToldHoweverLongItWas(t *testing.T) {
	for _, minutes := range []int{1, lateTicks, 5 * lateTicks, 24 * 60} {
		synctest.Test(t, func(t *testing.T) {
			db, c := &database{scriptedStore: scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}}, &chat{}
			w := newWatch(t, db, nil)
			w.svc.WithLeader(db).WithNotifier(c)
			db.set(apart("a"))
			w.ticks(3, nil)
			db.set(apart("a", "b"))
			db.during = func() { db.away = true }
			w.ticks(1+minutes, nil)
			if c.heard != 0 {
				t.Fatal("told without the lead")
			}
			db.away, db.during = false, nil
			db.set(apart("a", "b", "c"))
			w.ticks(3, nil)
			if got := c.knows(graph.DefaultTenant); got != "b c" || c.heard != 2 {
				t.Errorf("the database was away for %d minutes, and the chat was told %d times, and knows of %q: want b and c, each once", minutes, c.heard, got)
			}
		})
	}
}

// Where the host of the database is gone, each call waits, and those of the other tenants as well. So a
// tenant can have its next turn when the database has been back for a while, or before it answers any.
func TestWhatAnOutageCutIsToldWhereEachCallWaits(t *testing.T) {
	for away := 2 * time.Minute; away < time.Hour; away += 101 * time.Second {
		synctest.Test(t, func(t *testing.T) {
			var gone time.Time
			stores := map[string]*database{}
			mgr, err := graph.NewManager(t.Context(), func(_ context.Context, tenant string) (graph.Store, error) {
				stores[tenant] = &database{scriptedStore: scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, gone: &gone}
				return stores[tenant], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, tenant := range []string{graph.DefaultTenant, "acme", "globex"} {
				if _, err := mgr.For(t.Context(), tenant); err != nil {
					t.Fatal(err)
				}
			}
			db, c := stores[graph.DefaultTenant], &chat{}
			svc := NewService(mgr, 30*time.Second, nil).WithLeader(db).WithNotifier(c).WithTTL(720 * time.Hour)
			rounds := func(n int) {
				for range n {
					time.Sleep(30 * time.Second)
					svc.runOnce(t.Context())
					synctest.Wait()
				}
			}
			db.set(apart("a"))
			rounds(3)
			db.during = func() { gone, db.during = time.Now().Add(away), nil }
			db.set(apart("a", "b"))
			for rounds(1); time.Now().Before(gone); {
				rounds(1)
			}
			rounds(20)
			if got := c.knows(graph.DefaultTenant); got != "b" || c.heard != 1 {
				t.Errorf("the host was gone for %s, and the chat was told %d times, and knows of %q: want b, once", away, c.heard, got)
			}
		})
	}
}

// The lead can drop in the pass of a tenant and be back 40 seconds later. What the pass found is told then,
// though the tenant has its next turn after all the others, or with the next tick, and either can be longer
// than those minutes.
func TestWhatOneThatLeadsFoundWaitsForTheTenantsNextTurn(t *testing.T) {
	for what, takes := range map[string]struct{ interval, large time.Duration }{
		"a tick each second":        {interval: time.Second},
		"a tick each half an hour":  {interval: 30 * time.Minute},
		"a round of three quarters": {interval: time.Minute, large: 45 * time.Minute},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stores := map[string]*scriptedStore{}
				mgr, err := graph.NewManager(t.Context(), func(_ context.Context, tenant string) (graph.Store, error) {
					stores[tenant] = &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New(), version: 1}}
					return stores[tenant], nil
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, tenant := range []string{"large", "small"} {
					if _, err := mgr.For(t.Context(), tenant); err != nil {
						t.Fatal(err)
					}
				}
				l, c := &lead{session: session{yes: -1}}, &chat{}
				svc := NewService(mgr, takes.interval, nil).WithLeader(l).WithNotifier(c)
				round := func() {
					time.Sleep(takes.interval)
					stores["large"].version++
					svc.runOnce(t.Context())
					synctest.Wait()
				}
				stores["large"].during = func() { time.Sleep(takes.large) }
				round()
				stores["small"].set(apart("a"))
				stores["small"].during = func() { l.dropAfter(0) }
				round()
				stores["small"].during = nil
				if c.heard != 0 {
					t.Fatal("told without the lead")
				}
				for until := time.Now().Add(2 * time.Minute); time.Now().Before(until); {
					round()
				}
				if got := c.knows("small"); got != "a" {
					t.Errorf("the chat knows of %q in the small tenant, want a", got)
				}
			})
		})
	}
}

// Where every replica analyses every tenant, one that does not tell has nothing to make up for: it
// runs no pass that the graph does not call for. One that led and could not tell its last pass keeps
// it for some minutes, in case it leads again. After that it is old, and another one leads: this one
// tells it to nobody, and the log says so.
func TestAReplicaThatNeverTellsRunsNoPassForIt(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(prev)
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w, h := newWatch(t, store, nil), &hold{}
		w.svc.WithLeader(h).WithTTL(24 * time.Hour) // the pruning asks who leads, at every tick
		round := func(n int) (passes int64) {
			before := w.svc.Status(graph.DefaultTenant).Passes
			for range n {
				time.Sleep(time.Second)
				w.svc.runOnce(t.Context())
			}
			return w.svc.Status(graph.DefaultTenant).Passes - before
		}
		store.set(ways(map[string]float64{"a": 0.5}))
		if n := round(50); n != 1 {
			t.Errorf("one that never told ran %d passes, want 1", n)
		}
		// Work outside the analysis asks every replica, and goes on only where the answer is yes.
		if w.svc.Holds(t.Context(), graph.DefaultTenant) || round(5) != 0 {
			t.Error("asked whether the tenant is its own, it ran a pass again")
		}
		h.held = true
		store.set(ways(map[string]float64{"b": 0.5}))
		if n := round(50); n != 1 {
			t.Errorf("the leader ran %d passes, want 1", n)
		}
		h.held = false
		if n := round(50); n != 0 {
			t.Errorf("one that is not the leader any more, and had told all, ran %d passes", n)
		}
		store.set(ways(map[string]float64{"c": 0.5}))
		if n := round(50); n != 1 {
			t.Errorf("one that could not tell its last pass ran %d, want that one until it leads again", n)
		}
		time.Sleep(lateTicks * time.Minute)
		if n := round(50); n != 1 {
			t.Errorf("one that did not lead again ran %d passes, want one, to record what it had found", n)
		}
		h.held = true
		if n := round(50); n != 0 {
			t.Errorf("one that leads again later ran %d passes, and has nothing left to tell", n)
		}
		synctest.Wait()
		if told := w.drift.all(); len(told) != 1 || len(told[0].Appeared) != 1 || told[0].Appeared[0].ID != wayID("b") {
			t.Errorf("told %+v, want the one route that opened while it was the leader", told)
		}
		store.set(ways(map[string]float64{"d": 0.5}))
		round(1)
		synctest.Wait()
		if told := w.drift.all(); len(told) != 2 || len(told[1].Resolved) != 1 || told[1].Resolved[0].ID != wayID("c") {
			t.Errorf("then told %+v, want what changed since: d is open, and c is closed", told)
		}
	})
	if n := strings.Count(logged.String(), "did not lead again soon enough"); n != 1 || !strings.Contains(logged.String(), "appeared=1 resolved=1") {
		t.Errorf("%d lines in the log say what was told to nobody, want one, with how much it was:\n%s", n, logged.String())
	}
}

// promise is what the manual says that people are told of the ways between an entry and a sensitive
// asset, worked out from the ways that are open and those decided on. An analysis lists the likeliest
// and, behind one that is decided on, the next, up to the first that nobody has decided on.
type promise struct {
	known map[string]bool // the ways that are open as of the last analysis that is recorded
	last  string          // the one that it listed and nobody had decided on; "": none
}

// analysis is the next one that is recorded. It returns the ways that open in it and those that close. A
// way that comes into the list behind one decided on since the last is neither: the decision may have
// brought it there, and it may have opened since. Nobody can say, so nobody is told.
func (p *promise) analysis(open map[string]float64, decided map[string]bool) (came, went []string) {
	behind, last := false, ""
	for _, way := range slices.SortedFunc(maps.Keys(open), func(a, b string) int { return cmp.Compare(open[b], open[a]) }) {
		if !p.known[way] && !behind {
			came = append(came, way)
		}
		p.known[way], behind = true, behind || way == p.last
		if !decided[way] {
			last = way
			break
		}
	}
	p.last = last
	for way := range p.known {
		if _, still := open[way]; !still {
			went = append(went, way)
			delete(p.known, way)
		}
	}
	slices.Sort(came)
	slices.Sort(went)
	return came, went
}

// Each path that opens or closes is told once, but for the cases that the manual names (promise). The
// courses are random: the ways open, close and overtake each other, and are decided on, while the engine
// is stopped and starts again, the session with the leases drops anywhere in a pass, two replicas take
// the tenant over from each other, and the database goes away while a pass runs.
func TestEachChangeIsToldOnceInRandomCourses(t *testing.T) {
	for what, sharing := range map[string]int{
		"one replica with a history of its own, and the database goes away": 0,
		"one replica, and the session drops now and then":                   1,
		"two replicas, and the sessions drop now and then":                  2,
	} {
		t.Run(what, func(t *testing.T) {
			for seed := range courses {
				synctest.Test(t, func(t *testing.T) { randomCourse(t, firstCourse+int64(seed), sharing) })
			}
		})
	}
}

// ownHistory is one that the replica shares with no other.
type ownHistory struct{ *oneHistory }

func (ownHistory) Shared() bool { return false }

// The random courses run with so many seeds, from this one on.
const firstCourse, courses = 1, 25

// randomCourse is one of 30 minutes, with a tick and a change at most in each, and of 20 in which nothing
// happens any more: by then all is told. It has so many replicas that share the history, or for 0 one with
// its own, which it finds again after a restart, and there the database that says who leads can be away for
// longer than the lead waits. Nothing drops before the first analysis is recorded: for that see
// TestTheFirstPassIsNoNewsWhereverItIsCut.
func randomCourse(t *testing.T, seed int64, sharing int) {
	rng, course := rand.New(rand.NewSource(seed)), []string{}
	store := &database{scriptedStore: scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}}
	open, decided := map[string]float64{}, map[string]bool{}
	db, passes, told := &leaseTable{holder: map[string]*leases{}}, newMemPasses(), &driftLog{}
	type run struct {
		svc     *Service
		session *leases
		history *oneHistory
	}
	start := func() run {
		r := run{svc: newWatch(t, store, passes.history).svc.WithNotifier(told)}
		r.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) {
			ids := map[string]bool{}
			for way := range decided {
				ids[wayID(way)] = true
			}
			return ids, nil
		})
		r.history = &oneHistory{Store: passes.history}
		if sharing > 0 {
			r.session = newLeases(db)
			r.svc.WithPartition(r.session).WithPassStore(passes).WithHistory(r.history)
		} else {
			r.svc.WithLeader(store).WithHistory(ownHistory{r.history})
		}
		return r
	}
	change := func(decisions bool) {
		way := string(rune('a' + rng.Intn(5)))
		if decisions && rng.Intn(5) < 2 {
			decided[way] = !decided[way]
			maps.DeleteFunc(decided, func(_ string, on bool) bool { return !on })
			course = append(course, fmt.Sprintf("%s decided on: %v", way, decided[way]))
			return
		}
		if _, is := open[way]; is && rng.Intn(5) < 3 {
			delete(open, way)
		} else {
			open[way] = 0.3 + 0.6*rng.Float64()
		}
		course = append(course, fmt.Sprintf("%s open: %.2f", way, open[way]))
		store.set(ways(open))
	}

	runs := make([]run, max(sharing, 1))
	for i := range runs {
		runs[i] = start()
	}
	due, heard, begun, away := &promise{known: map[string]bool{}}, 0, false, 0
	for minute := range 50 {
		busy := minute < 30
		if busy && rng.Intn(5) > 0 {
			change(true)
		}
		if i := rng.Intn(len(runs)); busy && rng.Intn(5) == 0 {
			course = append(course, fmt.Sprintf("restart of %d", i))
			if runs[i].session != nil {
				db.Lock()
				runs[i].session.close()
				db.Unlock()
			}
			for range rng.Intn(3) {
				change(false)
			}
			runs[i] = start()
		}
		time.Sleep(time.Minute)
		recorded := false
		for _, i := range rng.Perm(len(runs)) {
			r := runs[i]
			before := r.history.passes
			if sharing == 0 {
				if away--; away < 0 {
					store.away, store.during = false, nil
				}
				if begun && busy && away < 0 && rng.Intn(5) == 0 {
					away = min(rng.Intn(3*lateTicks), 45-minute)
					store.during = func() { store.away = true }
					course = append(course, fmt.Sprintf("the next pass loses the database for %d minutes", away+1))
				}
				r.svc.runOnce(t.Context())
				recorded = r.history.passes > before
				continue
			}
			if begun && busy && rng.Intn(3) == 0 {
				questions := rng.Intn(6)
				r.session.dropAfter(questions)
				course = append(course, fmt.Sprintf("%d drops after %d questions", i, questions))
			}
			r.svc.followOnce(t.Context())
			r.svc.runOnce(t.Context())
			r.session.dropAfter(-1)
			recorded = recorded || r.history.passes > before
		}
		synctest.Wait()
		var came, went, toCome, toGo []string
		if recorded {
			toCome, toGo = due.analysis(open, decided)
			if !begun {
				begun, toCome = true, nil // the first analysis of all: what is open is no news
			}
		}
		for _, ev := range told.all()[heard:] {
			heard++
			for _, p := range ev.Appeared {
				came = append(came, strings.Split(p.Route, " → ")[1])
			}
			for _, p := range ev.Resolved {
				went = append(went, strings.Split(p.Route, " → ")[1])
			}
		}
		slices.Sort(came)
		slices.Sort(went)
		if !slices.Equal(came, toCome) || !slices.Equal(went, toGo) {
			t.Errorf("seed %d, minute %d: told that the ways %q are open and %q are closed, want %q and %q, after %q",
				seed, minute, came, went, toCome, toGo, course)
			return
		}
	}
	if came, went := due.analysis(open, decided); len(came)+len(went) > 0 {
		t.Errorf("seed %d: nobody was told that the ways %q are open and %q are closed, after %q", seed, came, went, course)
	}
}
