package analyzer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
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
}

func (h *countingHistory) ObservePass(string, []history.Observation, float64) { h.passes++ }
func (h *countingHistory) SampleTrend(string, int, float64)                   { h.trends++ }
func (h *countingHistory) SampleCalibration(string, float64, float64, int)    { h.calibrations++ }
func (h *countingHistory) Get(string, string) (history.PathRecord, bool) {
	return history.PathRecord{}, false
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
		svc.runTenant(ctx, graph.DefaultTenant) // a pass
		svc.runTenant(ctx, graph.DefaultTenant) // a tick with nothing new: a trend sample
	}

	follower := &sharedCountingHistory{}
	run(follower, false)
	if follower.passes+follower.trends+follower.calibrations != 0 {
		t.Errorf("a follower wrote to the shared history: %+v", follower.countingHistory)
	}
	leader := &sharedCountingHistory{}
	run(leader, true)
	if leader.passes != 1 || leader.trends != 1 || leader.calibrations != 2 {
		t.Errorf("the leader should record 1 pass, 1 trend sample and 2 calibration samples, got %+v",
			leader.countingHistory)
	}
	own := &countingHistory{}
	run(own, false)
	if own.passes != 1 || own.trends != 1 || own.calibrations != 2 {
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
