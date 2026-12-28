package analyzer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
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
	unreadable                   error // what Open fails with
}

func (h *countingHistory) ObservePass(string, []history.Observation, float64) { h.passes++ }
func (h *countingHistory) Open(string) ([]history.PathRecord, error)          { return nil, h.unreadable }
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

// scriptedStore holds the graph a test sets, under a new version each time. As a database
// store does, it keeps the version itself.
type scriptedStore struct {
	sharedVersionStore
	snap graph.Snapshot
}

func (s *scriptedStore) Snapshot(context.Context) (graph.Snapshot, error) { return s.snap, nil }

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
	w := &watch{t: t, graph: vs, drift: &driftLog{}}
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
	time.Sleep(time.Hour) // the bubble's: the ages below are in hours
	w.svc.runTenant(context.Background(), graph.DefaultTenant)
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
			rec, ok := h.Get(graph.DefaultTenant, wayID(way))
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

	// With no history the last list is all there is to compare with. A route that is still
	// open is not announced as resolved either.
	synctest.Test(t, func(t *testing.T) {
		store := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}
		w := newWatch(t, store, nil)
		store.set(ways(map[string]float64{"a": 0.8}))
		w.tick("a alone", "a", "", "")
		store.set(ways(map[string]float64{"a": 0.8, "c": 0.95}))
		w.tick("c opens", "c", "c", "")
		store.set(ways(map[string]float64{"b": 0.8}))
		w.tick("b opens, a and c close", "b", "b", "c")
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
			rec, _ := h.Get(graph.DefaultTenant, id[way])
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
			w.tick(fmt.Sprintf("day %d without b", day), "d", "", "")
			if rec, _ := h.Get(graph.DefaultTenant, id["b"]); rec.Open != (day <= 7) {
				t.Errorf("day %d: the route over b is open %v", day, rec.Open)
			}
		}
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
		w.tick("a restart, and a was closed meanwhile", "b", "", "")
		if rec, _ := h.Get(graph.DefaultTenant, wayID("a")); rec.Open || rec.ResolvedAt == nil || !rec.ResolvedAt.Equal(time.Now()) {
			t.Errorf("the record of the route over a is %+v, want it resolved now", rec)
		}
	})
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
		if rec, _ := h.Get(graph.DefaultTenant, id); !rec.Open || rec.Reopens != 0 || time.Since(rec.FirstSeen) != 4*time.Hour {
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
		if rec, ok := h.Get(graph.DefaultTenant, wayID("b")); !ok || !rec.Open {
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

		if want := strings.Split(strings.Repeat("a,", 7)+"e", ","); !slices.Equal(heard, want) {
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
