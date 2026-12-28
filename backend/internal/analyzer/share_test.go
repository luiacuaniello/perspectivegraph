package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// memPasses is a PassStore in memory, with the PostgreSQL store's rules: numbers grow per
// tenant, a pass that read the graph earlier than a saved one is refused, a completed pass
// drops the ones before it. held, when set, keeps the next Complete back until releaseHeld.
type memPasses struct {
	mu   sync.Mutex
	rows map[string][]SavedPass

	hold   bool
	held   func()
	heads  int // Heads calls
	loads  int // Load calls
	failed error
}

func newMemPasses() *memPasses { return &memPasses{rows: map[string][]SavedPass{}} }

func (m *memPasses) SaveGate(_ context.Context, tenant string, p SavedPass) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var last int64
	for _, r := range m.rows[tenant] {
		if r.AnalyzedAt.After(p.AnalyzedAt) {
			return 0, nil
		}
		last = max(last, r.Seq)
	}
	p.Seq, p.Gate, p.Rest = last+1, slices.Clone(p.Gate), nil
	m.rows[tenant] = append(m.rows[tenant], p)
	return p.Seq, nil
}

func (m *memPasses) Complete(_ context.Context, tenant string, seq int64, rest []byte) error {
	apply := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		var kept []SavedPass
		found := false
		for _, r := range m.rows[tenant] {
			if r.Seq == seq {
				r.Rest, found = slices.Clone(rest), true
			}
			kept = append(kept, r)
		}
		if !found {
			return
		}
		m.rows[tenant] = slices.DeleteFunc(kept, func(r SavedPass) bool { return r.Seq < seq })
	}
	m.mu.Lock()
	hold := m.hold
	if hold {
		m.held = apply
	}
	m.mu.Unlock()
	if !hold {
		apply()
	}
	return nil
}

func (m *memPasses) releaseHeld() {
	m.mu.Lock()
	apply := m.held
	m.hold, m.held = false, nil
	m.mu.Unlock()
	if apply != nil {
		apply()
	}
}

func (m *memPasses) Heads(context.Context) (map[string]PassHeads, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.heads++
	if m.failed != nil {
		return nil, m.failed
	}
	out := map[string]PassHeads{}
	for tenant, rows := range m.rows {
		var h PassHeads
		for _, r := range rows {
			h.Gate = max(h.Gate, r.Seq)
			if r.Rest != nil {
				h.Complete = max(h.Complete, r.Seq)
			}
		}
		out[tenant] = h
	}
	return out, nil
}

func (m *memPasses) Load(_ context.Context, tenant string, seq int64, gate bool) (SavedPass, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loads++
	for _, r := range m.rows[tenant] {
		if r.Seq == seq {
			if !gate {
				r.Gate = nil
			}
			return r, true, nil
		}
	}
	return SavedPass{}, false, nil
}

// fixedPartition assigns this replica the tenants set on it.
type fixedPartition struct {
	mu   sync.Mutex
	mine map[string]bool
}

func partitionOf(tenants ...string) *fixedPartition {
	p := &fixedPartition{}
	p.set(tenants...)
	return p
}

func (p *fixedPartition) set(tenants ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mine = map[string]bool{}
	for _, t := range tenants {
		p.mine[t] = true
	}
}

func (p *fixedPartition) Assign(_ context.Context, tenants []string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, t := range tenants {
		if p.mine[t] {
			out = append(out, t)
		}
	}
	return out
}

func (p *fixedPartition) Holds(_ context.Context, tenant string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mine[tenant]
}

// resumer is a pass observer that records which tenants it was asked to resume.
type resumer struct {
	recordingObserver
	resumed []string
}

func (r *resumer) ResumePass(_ context.Context, tenant string) error {
	r.resumed = append(r.resumed, tenant)
	return nil
}

type driftLog struct {
	mu     sync.Mutex
	events []notify.DriftEvent
}

func (d *driftLog) Notify(_ context.Context, ev notify.DriftEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, ev)
	return nil
}

func (d *driftLog) Enabled() bool { return true }

func (d *driftLog) all() []notify.DriftEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.events)
}

// replica is one backend in a shared deployment: its own manager over the shared graph of
// tenant "acme", its own analyzer, the shared pass store.
type replica struct {
	svc      *Service
	store    *graph.VersionedStore
	part     *fixedPartition
	sink     *recordingSink
	observer *resumer
	history  *sharedCountingHistory
	drift    *driftLog
}

func newReplica(t *testing.T, shared graph.Store, passes PassStore, owns ...string) *replica {
	t.Helper()
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(_ context.Context, tenant string) (graph.Store, error) {
		if tenant == "acme" {
			return shared, nil
		}
		return memory.New(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := mgr.For(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	r := &replica{store: store, part: partitionOf(owns...), sink: &recordingSink{}, observer: &resumer{},
		history: &sharedCountingHistory{}, drift: &driftLog{}}
	r.svc = NewService(mgr, time.Minute, r.sink).WithPartition(r.part).WithPassStore(passes).
		WithPassObserver(r.observer).WithHistory(r.history).WithNotifier(r.drift)
	return r
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// One replica analyses a tenant; another serves the same pass without computing it - the
// same paths, the same commits for the merge gate, the same risk, violations and status,
// fingerprint included - and performs none of its side effects.
func TestAReplicaServesThePassesTheHolderShares(t *testing.T) {
	ctx := context.Background()
	shared, passes := &sharedVersionStore{Store: memory.New(), version: 1}, newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	b := newReplica(t, shared, passes)
	seedCommitPath(t, a.store)
	if err := a.store.UpsertNode(ctx, ontology.Node{ID: "svc", Label: ontology.LabelLoadBalancer, Properties: map[string]any{
		ontology.PropRuntimeAlert: true, ontology.PropRuntimeAlertAt: time.Now().UTC().Format(time.RFC3339)}}); err != nil {
		t.Fatal(err)
	}

	a.svc.runOnce(ctx)
	b.svc.runOnce(ctx)
	if b.observer.passes != 0 || b.sink.calls != 0 || b.history.passes != 0 {
		t.Fatalf("a replica that does not hold the tenant analysed it: observed %d, sink %d, history %d",
			b.observer.passes, b.sink.calls, b.history.passes)
	}
	if a.observer.passes != 1 || a.sink.calls != 1 || a.history.passes != 1 {
		t.Fatalf("the holder: observed %d, sink %d, history %d - want one pass each", a.observer.passes, a.sink.calls, a.history.passes)
	}

	b.svc.followOnce(ctx)
	if got, want := jsonOf(t, b.svc.Latest("acme")), jsonOf(t, a.svc.Latest("acme")); got != want || len(a.svc.Latest("acme")) == 0 {
		t.Fatalf("the paths served differ:\n%s\n%s", got, want)
	}
	ga, gb := a.svc.Pass("acme"), b.svc.Pass("acme")
	if !gb.AnalyzedAt.Equal(ga.AnalyzedAt) || jsonOf(t, gb.Paths) != jsonOf(t, ga.Paths) {
		t.Fatalf("the merge gate's view differs: %v vs %v", gb.AnalyzedAt, ga.AnalyzedAt)
	}
	if got, want := gb.CommitNodes("acme/app", "sha-1"), ga.CommitNodes("acme/app", "sha-1"); len(want) == 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("the commits the pass saw: %v, want %v", got, want)
	}
	if !reflect.DeepEqual(b.svc.LatestRisk("acme"), a.svc.LatestRisk("acme")) || a.svc.LatestRisk("acme").Iterations == 0 {
		t.Fatalf("the risk served differs: %+v vs %+v", b.svc.LatestRisk("acme"), a.svc.LatestRisk("acme"))
	}
	if jsonOf(t, b.svc.Violations("acme")) != jsonOf(t, a.svc.Violations("acme")) {
		t.Fatal("the violations served differ")
	}
	sa, sb := a.svc.Status("acme"), b.svc.Status("acme")
	if sb.Fingerprint != sa.Fingerprint || sb.Passes != sa.Passes || sb.Version != sa.Version || sb.Paths != sa.Paths ||
		!sb.AnalyzedAt.Equal(sa.AnalyzedAt) || sa.Fingerprint == "" {
		t.Fatalf("the status served differs: %+v vs %+v", sb, sa)
	}
	if !slices.Equal(b.observer.resumed, []string{"acme"}) {
		t.Fatalf("the follower resumed the observer for %v, want once for acme with the pass", b.observer.resumed)
	}

	// Nothing new: nothing loaded, nothing resumed.
	loads := passes.loads
	b.svc.followOnce(ctx)
	if passes.loads != loads || len(b.observer.resumed) != 1 {
		t.Fatalf("a look with nothing new loaded %d pass(es) and resumed %v", passes.loads-loads, b.observer.resumed)
	}
}

// The routes listed because of a decision are shared with the pass they belong to: every
// replica serves the same list under the same fingerprint, and the merge gate, on every one of
// them, the list without. One that takes the tenant over goes on from there: it runs no pass
// for a decision the last holder took in, and announces none of these routes as new.
func TestTheRoutesListedBecauseOfADecisionAreShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		shared, passes := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, newMemPasses()
		shared.set(ways(map[string]float64{"a": 0.9, "b": 0.8, "c": 0.7}))
		a, b := newReplica(t, shared, passes, "acme"), newReplica(t, shared, passes)
		for _, r := range []*replica{a, b} {
			r.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) {
				return map[string]bool{wayID("a"): true}, nil
			})
		}
		a.svc.runOnce(ctx)
		b.svc.followOnce(ctx)
		for name, r := range map[string]*replica{"the holder": a, "the other": b} {
			if got, gate := waysOf(r.svc.Latest("acme")), waysOf(r.svc.Pass("acme").Paths); got != "a b" || gate != "a" {
				t.Errorf("%s lists the routes over %q and gives the merge gate %q, want \"a b\" and \"a\"", name, got, gate)
			}
		}
		if jsonOf(t, a.svc.Latest("acme")) != jsonOf(t, b.svc.Latest("acme")) {
			t.Error("the two replicas serve the same routes differently")
		}
		if fa, fb := a.svc.Status("acme").Fingerprint, b.svc.Status("acme").Fingerprint; fa != fb || fa == "1" {
			t.Errorf("fingerprints %q and %q, want one, that says a decision counted", fa, fb)
		}

		a.part.set()
		b.part.set("acme")
		time.Sleep(time.Minute)
		b.svc.runOnce(ctx) // a taken-over tenant is analysed whatever the version says
		b.svc.runOnce(ctx)
		synctest.Wait()
		if st := b.svc.Status("acme"); st.Passes != 2 || waysOf(b.svc.Latest("acme")) != "a b" {
			t.Errorf("the replica that took over serves %q after %d passes, want \"a b\" after the last holder's and one of its own",
				waysOf(b.svc.Latest("acme")), st.Passes)
		}
		if told := b.drift.all(); len(told) != 0 {
			t.Errorf("the replica that took over announced %+v, and nothing changed", told)
		}
	})
}

// The list holds a route once, through the replica of a workload that ranks first. The merge
// gate and the commit statuses ask about the assets a commit touched, and that replica need not
// be one of them: they get the route once more for each commit that only another one carries,
// or the commit would pass with its route open.
func TestTheGateSeesTheCommitOnAnyReplica(t *testing.T) {
	ctx := context.Background()
	snap := graph.Snapshot{Nodes: []ontology.Node{
		{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}},
	}}
	for i, commit := range []string{"", "", "c1", "c1", "c2"} {
		id := fmt.Sprintf("i-%d", i)
		props := map[string]any{ontology.PropInternetExposed: true, ontology.PropWorkload: "AutoScalingGroup/web"}
		if commit != "" {
			props[ontology.PropRepoSlug], props[ontology.PropCommitSHA] = "acme/web", commit
		}
		snap.Nodes = append(snap.Nodes, ontology.Node{ID: id, Label: ontology.LabelVirtualMachine, Name: id, Properties: props})
		snap.Edges = append(snap.Edges, ontology.Edge{Type: ontology.EdgeAssumes, From: id, To: "role", ExploitProbability: 0.9})
	}
	shared, passes := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, newMemPasses()
	shared.set(snap)
	a, b := newReplica(t, shared, passes, "acme"), newReplica(t, shared, passes)
	entries := func(paths []AttackPath) string {
		var names []string
		for _, p := range paths {
			names = append(names, p.Source().Name)
		}
		return strings.Join(names, " ")
	}
	var told string
	a.svc.sink = sinkFunc(func(_ string, paths []AttackPath) { told = entries(paths) })
	a.svc.runOnce(ctx)
	b.svc.followOnce(ctx)

	const want = "i-0 i-2 i-4" // the first of all, of c1 and of c2
	if told != want {
		t.Errorf("the commit statuses are given the routes from %q, want %q", told, want)
	}
	if got := entries(a.observer.paths); got != want {
		t.Errorf("the ledger is given the routes from %q, want %q", got, want)
	}
	for name, r := range map[string]*replica{"the holder": a, "the other": b} {
		if got := entries(r.svc.Pass("acme").Paths); got != want {
			t.Errorf("%s gives the merge gate the routes from %q, want %q", name, got, want)
		}
		if got := entries(r.svc.Latest("acme")); got != "i-0" {
			t.Errorf("%s lists the routes from %q, want the one route once", name, got)
		}
	}
}

// A pass is shared in the two steps it is published in: the other replicas give the merge
// gate its paths while the holder still simulates its risk, and keep serving the previous
// pass, whole, to the rest of the API until the risk lands.
func TestTheGateViewIsSharedBeforeTheRisk(t *testing.T) {
	ctx := context.Background()
	shared, passes := memory.New(), newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	b := newReplica(t, shared, passes)
	seedOnePath(t, a.store)
	a.svc.runOnce(ctx)

	// The route closes; the holder's next pass has saved its paths, not yet its risk.
	if err := a.store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	passes.hold = true
	a.svc.runOnce(ctx)

	b.svc.followOnce(ctx)
	if gate := b.svc.Pass("acme"); len(gate.Paths) != 0 || !gate.AnalyzedAt.Equal(a.svc.Pass("acme").AnalyzedAt) {
		t.Fatalf("the gate view is not the second pass: %d path(s) at %v", len(gate.Paths), gate.AnalyzedAt)
	}
	if st := b.svc.Status("acme"); len(b.svc.Latest("acme")) != 1 || st.Passes != 1 || st.Paths != 1 {
		t.Fatalf("before the second pass's risk, the API should serve the first pass whole: %d path(s), %+v",
			len(b.svc.Latest("acme")), st)
	}

	passes.releaseHeld()
	b.svc.followOnce(ctx)
	if st := b.svc.Status("acme"); len(b.svc.Latest("acme")) != 0 || st.Passes != 2 || st.Fingerprint != a.svc.Status("acme").Fingerprint {
		t.Fatalf("once its risk is shared, the API should serve the second pass: %d path(s), %+v", len(b.svc.Latest("acme")), st)
	}
	if rows := passes.rows["acme"]; len(rows) != 1 || rows[0].Seq != 2 {
		t.Fatalf("the completed pass should have dropped the one before it: %d row(s)", len(rows))
	}

	// A replica serving a pass's paths before its risk sees, within one look, that pass
	// complete and the next share its paths: the gate view moves to the next pass, the rest
	// of the API to the completed one - with the paths the gate view served until this look.
	if err := a.store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: true}}); err != nil {
		t.Fatal(err)
	}
	passes.hold = true
	a.svc.runOnce(ctx) // the third pass: its paths shared, its risk held
	c := newReplica(t, shared, passes)
	c.svc.followOnce(ctx) // c serves the third pass's paths; then the third pass completes...
	passes.releaseHeld()
	passes.hold = true
	if err := a.store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	a.svc.runOnce(ctx) // ...and a fourth, the route closed again, shares its paths
	c.svc.followOnce(ctx)
	if gate := c.svc.Pass("acme"); len(gate.Paths) != 0 {
		t.Fatalf("the gate view should be the fourth pass's, with no path: %d", len(gate.Paths))
	}
	if st := c.svc.Status("acme"); st.Passes != 3 || st.Paths != 1 || len(c.svc.Latest("acme")) != 1 {
		t.Fatalf("the API should serve the third pass, its one path included: %d path(s), %+v", len(c.svc.Latest("acme")), st)
	}
}

// A tenant that changes hands carries on where its last holder stopped: the new holder
// resumes the observer, compares its first pass with the last holder's to tell drift, and
// continues its count of passes; the replica that let it go serves the new holder's.
func TestATenantTakenOverResumesFromItsLastHolder(t *testing.T) {
	ctx := context.Background()
	shared, passes := memory.New(), newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	b := newReplica(t, shared, passes)
	seedOnePath(t, a.store)
	a.svc.runOnce(ctx)
	b.svc.followOnce(ctx)

	// The route closes, and the tenant moves to b.
	if err := a.store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	a.part.set()
	b.part.set("acme")
	b.observer.resumed = nil
	b.svc.runOnce(ctx)

	if !slices.Equal(b.observer.resumed, []string{"acme"}) || b.observer.passes != 1 {
		t.Fatalf("the new holder should resume the observer, then observe its pass: resumed %v, observed %d",
			b.observer.resumed, b.observer.passes)
	}
	waitFor(t, func() bool { return len(b.drift.all()) == 1 })
	if ev := b.drift.all()[0]; len(ev.Resolved) != 1 || len(ev.Appeared) != 0 {
		t.Fatalf("the new holder's first pass should report the route the last holder saw resolved: %+v", ev)
	}
	if st := b.svc.Status("acme"); st.Passes != 2 {
		t.Fatalf("the count of passes restarted on the new holder: %+v", st)
	}

	a.svc.runOnce(ctx)
	if a.observer.passes != 1 {
		t.Fatalf("the replica that let the tenant go analysed it again (%d passes observed)", a.observer.passes)
	}
	a.svc.followOnce(ctx)
	if st := a.svc.Status("acme"); st.Passes != 2 || len(a.svc.Latest("acme")) != 0 {
		t.Fatalf("the replica that let the tenant go should serve the new holder's pass: %+v", st)
	}
}

// A replica that starts serves the passes already shared at once, rather than nothing
// until its first pass of its own - minutes, on a large graph.
func TestAReplicaThatStartsServesTheSharedPassesAtOnce(t *testing.T) {
	ctx := context.Background()
	shared, passes := memory.New(), newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	seedOnePath(t, a.store)
	a.svc.runOnce(ctx)

	c := newReplica(t, shared, passes)
	c.svc.followEvery = time.Hour // only the look at startup can load it
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- c.svc.Run(runCtx) }()
	waitFor(t, func() bool { return c.svc.Status("acme").Passes == 1 })
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("Run returned %v", err)
	}
	if len(c.svc.Latest("acme")) != 1 {
		t.Fatalf("the started replica serves %d path(s), want the shared pass's 1", len(c.svc.Latest("acme")))
	}
}

// A pass that read the graph before a saved one does not replace it: a replica that lost
// the tenant while it computed does not put its older pass over the new holder's.
func TestAnOlderPassIsNotSharedOverANewerOne(t *testing.T) {
	ctx := context.Background()
	passes := newMemPasses()
	now := time.Now()
	if seq, err := passes.SaveGate(ctx, "acme", SavedPass{AnalyzedAt: now, Gate: []byte{1}}); seq != 1 || err != nil {
		t.Fatalf("first pass: %d, %v", seq, err)
	}
	if seq, err := passes.SaveGate(ctx, "acme", SavedPass{AnalyzedAt: now.Add(-time.Second), Gate: []byte{2}}); seq != 0 || err != nil {
		t.Fatalf("an older pass was saved as %d (%v)", seq, err)
	}
}

// The replica letting a tenant go leaves its gauges to the new holder, so a sum over the
// replicas counts every tenant once; one that takes a tenant back analyses it at its next
// tick, the graph unchanged or not, and exports them again.
func TestALetGoTenantsGaugesAreLeftToItsHolder(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.For(ctx, "gauged"); err != nil {
		t.Fatal(err)
	}
	part := partitionOf("gauged")
	svc := NewService(mgr, time.Minute, nil).WithPartition(part)
	exported := func(want bool, when string) {
		t.Helper()
		for _, gauge := range []string{"perspectivegraph_analyzer_critical_paths", "perspectivegraph_analyzer_graph_nodes",
			"perspectivegraph_analyzer_graph_edges", "perspectivegraph_graph_pending_edges"} {
			if _, ok := scraped(t, gauge+`{tenant="gauged"}`); ok != want {
				t.Errorf("%s: %s exported %v, want %v", when, gauge, ok, want)
			}
		}
		held, _ := scraped(t, "perspectivegraph_analyzer_tenants")
		if wantHeld := map[bool]float64{true: 1, false: 0}[want]; held != wantHeld {
			t.Errorf("%s: the replica reports %v tenant(s) held, want %v", when, held, wantHeld)
		}
	}
	svc.runOnce(ctx)
	exported(true, "holding the tenant")
	part.set()
	svc.runOnce(ctx)
	exported(false, "after letting it go")
	part.set("gauged")
	svc.runOnce(ctx)
	exported(true, "after taking it back, the graph unchanged")
}

// A tick that finds a tenant's graph unchanged is a check, as a pass is: the count summed over
// the replicas stops only when no replica looks at the tenant any more.
func TestATickThatFindsTheGraphUnchangedCountsAsACheck(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.For(ctx, "checked"); err != nil {
		t.Fatal(err)
	}
	svc := NewService(mgr, time.Minute, nil).WithPartition(partitionOf("checked"))
	const sample = `perspectivegraph_analyzer_checks_total{tenant="checked"}`
	svc.runOnce(ctx)
	first, _ := scraped(t, sample)
	svc.runOnce(ctx)
	second, _ := scraped(t, sample)
	if svc.Status("checked").Passes != 1 || second != first+1 || first < 1 {
		t.Fatalf("a pass then an unchanged tick: %d pass(es), checks %v then %v - want one pass and a check each",
			svc.Status("checked").Passes, first, second)
	}
}

// A replica serves its own passes of a tenant it analyses: one shared by another replica -
// which lost the tenant during a pass - does not replace them.
func TestAReplicaServesItsOwnPassesOfATenantItAnalyses(t *testing.T) {
	ctx := context.Background()
	shared, passes := memory.New(), newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	seedOnePath(t, a.store)
	a.svc.runOnce(ctx)

	gate, err := encodePayload(gatePayload{})
	if err != nil {
		t.Fatal(err)
	}
	rest, err := encodePayload(restPayload{Passes: 7})
	if err != nil {
		t.Fatal(err)
	}
	seq, err := passes.SaveGate(ctx, "acme", SavedPass{AnalyzedAt: time.Now().Add(time.Minute), Gate: gate})
	if err != nil || seq != 2 {
		t.Fatalf("another replica's pass: %d, %v", seq, err)
	}
	if err := passes.Complete(ctx, "acme", seq, rest); err != nil {
		t.Fatal(err)
	}
	a.svc.followOnce(ctx)
	if st := a.svc.Status("acme"); len(a.svc.Pass("acme").Paths) != 1 || st.Passes != 1 || st.Paths != 1 {
		t.Fatalf("the replica analysing the tenant serves another's pass: %d gate path(s), %+v", len(a.svc.Pass("acme").Paths), st)
	}
}

// A replica that lets a tenant go does not read back the pass it shared itself: what it
// serves is that pass already, and a large tenant's are megabytes.
func TestAReplicaThatLetsATenantGoDoesNotReadBackItsOwnPass(t *testing.T) {
	ctx := context.Background()
	shared, passes := memory.New(), newMemPasses()
	a := newReplica(t, shared, passes, "acme")
	seedOnePath(t, a.store)
	a.svc.runOnce(ctx)
	a.part.set()
	a.svc.runOnce(ctx)
	a.svc.followOnce(ctx)
	if passes.loads != 0 {
		t.Fatalf("the replica read back %d pass(es) it had shared itself", passes.loads)
	}
	if st := a.svc.Status("acme"); st.Passes != 1 || len(a.svc.Latest("acme")) != 1 || len(a.svc.Pass("acme").Paths) != 1 {
		t.Fatalf("the replica stopped serving its last pass: %+v", st)
	}
}

// scraped reads one sample from the exposition the metrics handler serves, as Prometheus
// does; ok is false when the sample is not exported.
func scraped(t *testing.T, sample string) (v float64, ok bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if value, found := strings.CutPrefix(line, sample+" "); found {
			f, err := strconv.ParseFloat(value, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f, true
		}
	}
	return 0, false
}

// A pass's payload comes back as the holder had it: the follower's API answers in the same
// JSON as the holder's.
func TestASharedPassDecodesAsItWasEncoded(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	seedStampedPath(t, store, "x", 1_790_000_000)
	seedCommitPath(t, store)
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	paths := FindCriticalPaths(snap)
	Prioritize(paths)
	in := gatePayload{Paths: paths, Commits: savedCommitsOf(commitIndex(snap))}
	b, err := encodePayload(in)
	if err != nil {
		t.Fatal(err)
	}
	var out gatePayload
	if err := decodePayload(b, &out); err != nil {
		t.Fatal(err)
	}
	if jsonOf(t, out) != jsonOf(t, in) || len(out.Paths) == 0 || len(out.Commits) == 0 {
		t.Fatalf("the payload changed on the way:\n%s\n%s", jsonOf(t, out), jsonOf(t, in))
	}
}

// seedCommitPath writes an internet-facing service a pull request's commit (acme/app at
// sha-1) deployed, in front of a crown jewel: a route the merge gate attributes to the commit.
func seedCommitPath(t *testing.T, store graph.Store) {
	t.Helper()
	ctx := context.Background()
	for _, n := range []ontology.Node{
		{ID: "svc", Label: ontology.LabelLoadBalancer, Name: "svc", Properties: map[string]any{
			ontology.PropInternetExposed: true, ontology.PropRepoSlug: "acme/app", ontology.PropCommitSHA: "sha-1"}},
		{ID: "db", Label: ontology.LabelDatabase, Name: "db", Properties: map[string]any{ontology.PropCrownJewel: true}},
	} {
		if err := store.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.UpsertEdge(ctx, ontology.Edge{Type: ontology.EdgeExposes, From: "svc", To: "db", ExploitProbability: 0.8}); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
