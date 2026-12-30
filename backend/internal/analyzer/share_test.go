package analyzer

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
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
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// memPasses is a PassStore in memory, with the PostgreSQL store's rules: numbers grow per
// tenant, a pass that read the graph earlier than a saved one is refused, a completed pass
// drops the ones before it. held, when set, keeps the next Complete back until releaseHeld.
// The replicas that share it share the history in the same database.
type memPasses struct {
	mu      sync.Mutex
	rows    map[string][]SavedPass
	history *history.Store

	hold   bool
	held   func()
	heads  int // Heads calls
	loads  int // Load calls
	failed error
}

func newMemPasses() *memPasses {
	h, _ := history.New("") // in memory, which cannot fail
	return &memPasses{rows: map[string][]SavedPass{}, history: h}
}

// oneHistory is a replica's way to the history that all of them share. It counts the passes that
// this one records, and records none while it is down.
type oneHistory struct {
	*history.Store
	passes int
	down   error
}

func (h *oneHistory) Shared() bool { return true }

func (h *oneHistory) ObservePass(tenant string, open []history.Observation, riskPct float64) error {
	if h.down != nil {
		return h.down
	}
	h.passes++
	return h.Store.ObservePass(tenant, open, riskPct)
}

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
	hold, failed := m.hold, m.failed
	if hold {
		m.held = apply
	}
	m.mu.Unlock()
	if failed != nil {
		return failed
	}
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

// session is a replica's session with the database, which says whose the tenants are. It answers so
// many questions more and drops; it does not while the number is negative.
type session struct {
	mu   sync.Mutex
	yes  int
	cuts int // the passes that a drop can have cut
}

func (s *session) dropAfter(questions int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.yes = questions
}

// drops counts a question, and reports whether the session drops at this one.
func (s *session) drops() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.yes--
	return s.yes == -1
}

// leaseTable is the database in which the replicas' sessions hold the tenants.
type leaseTable struct {
	sync.Mutex
	holder map[string]*leases
	live   int // sessions
}

// leases is one replica's part of it, by the rules of leader.Leases: it holds its share of the
// tenants, loses them all when its session drops, and only the next assignment opens another.
type leases struct {
	*leaseTable
	session
	open  bool
	had   []string            // the last assignment
	taken func(tenant string) // hears of each tenant that was not in it, if set
}

func newLeases(db *leaseTable) *leases { return &leases{leaseTable: db, session: session{yes: -1}} }

func (l *leases) Assign(_ context.Context, tenants []string) []string {
	l.Lock()
	defer l.Unlock()
	if !l.open {
		l.open = true
		l.live++
	}
	share := (len(tenants) + l.live - 1) / l.live
	var mine []string
	for _, by := range []*leases{l, nil} { // those that it has, then free ones
		for _, t := range tenants {
			switch {
			case l.holder[t] != by || slices.Contains(mine, t):
			case len(mine) < share:
				mine, l.holder[t] = append(mine, t), l
			default:
				delete(l.holder, t)
			}
		}
	}
	for _, t := range mine {
		if l.taken != nil && !slices.Contains(l.had, t) {
			l.taken(t)
		}
	}
	slices.Sort(mine)
	l.had = mine
	return mine
}

// close ends the session, if there is one: its tenants are free. Caller holds the lock.
func (l *leases) close() {
	if !l.open {
		return
	}
	l.open = false
	l.live--
	maps.DeleteFunc(l.holder, func(_ string, by *leases) bool { return by == l })
}

func (l *leases) Holds(_ context.Context, tenant string) bool {
	l.Lock()
	defer l.Unlock()
	if l.holder[tenant] != l {
		return false
	}
	if l.drops() {
		l.cuts++
		l.close()
		return false
	}
	return true
}

// lead is the lead of one replica for all tenants. When its session drops, nobody leads until the
// server has noticed.
type lead struct {
	session
	back time.Time
}

func (l *lead) IsLeader(context.Context) bool {
	if l.drops() {
		l.back = time.Now().Add(40 * time.Second)
	}
	if time.Now().Before(l.back) {
		l.cuts++
		return false
	}
	return true
}

// chat is told which routes opened and which were closed, of graphs made by apart. It notes what it
// was told wrong: that a route opened which it knows as open, or was closed and it does not.
type chat struct {
	mu    sync.Mutex
	open  map[string]map[string]bool // the ways, by tenant
	heard int
	wrong []string
}

func (c *chat) Enabled() bool { return true }

func (c *chat) Notify(_ context.Context, ev notify.DriftEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[string]map[string]bool{}
	}
	if c.open[ev.Tenant] == nil {
		c.open[ev.Tenant] = map[string]bool{}
	}
	hear := func(paths []notify.PathSummary, open bool) {
		for _, p := range paths {
			c.heard++
			way := strings.Split(p.Route, " → ")[1]
			if c.open[ev.Tenant][way] == open {
				c.wrong = append(c.wrong, fmt.Sprintf("%s: the route over %s is open: %v, and it was told so before", ev.Tenant, way, open))
			}
			c.open[ev.Tenant][way] = open
		}
	}
	hear(ev.Appeared, true)
	hear(ev.Resolved, false)
	return nil
}

// knows are the ways that it was told are open, and still are.
func (c *chat) knows(tenant string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ways []string
	for way, open := range c.open[tenant] {
		if open {
			ways = append(ways, way)
		}
	}
	slices.Sort(ways)
	return strings.Join(ways, " ")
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
	down   error
}

func (d *driftLog) Notify(_ context.Context, ev notify.DriftEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down == nil {
		d.events = append(d.events, ev)
	}
	return d.down
}

// refuse makes it take no event, or take them again.
func (d *driftLog) refuse(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = err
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
	history  *oneHistory
	drift    *driftLog
}

func newReplica(t *testing.T, shared graph.Store, passes *memPasses, owns ...string) *replica {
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
		history: &oneHistory{Store: passes.history}, drift: &driftLog{}}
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
		!sb.AnalyzedAt.Equal(sa.AnalyzedAt) || sb.Assets != sa.Assets || sa.Assets == 0 || sa.Fingerprint == "" {
		t.Fatalf("the status served differs: %+v vs %+v", sb, sa)
	}
	if st, there := a.svc.states["acme"], b.svc.states["acme"]; st.dueBy.IsZero() || !there.dueBy.Equal(st.dueBy) || st.took == 0 || there.took != st.took {
		t.Fatalf("the holder's pass took %s and the next is due by %v, on the other replica %s and %v", st.took, st.dueBy, there.took, there.dueBy)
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

// A replica that lost the tenant in the middle of a pass has nothing to make up for once another
// one has told it: when it gets the tenant back, it goes on from there.
func TestWhatAnotherReplicaToldIsNotToldAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		shared, passes := &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, newMemPasses()
		a, b, h := newReplica(t, shared, passes), newReplica(t, shared, passes), &hold{mine: true, held: true}
		a.svc.WithPartition(h)
		tick := func(r *replica) {
			t.Helper()
			time.Sleep(time.Second)
			r.svc.runOnce(t.Context())
			r.svc.followOnce(t.Context())
			synctest.Wait()
		}
		shared.set(ways(map[string]float64{"a": 0.5}))
		tick(a)
		tick(b)
		shared.set(ways(map[string]float64{"b": 0.5}))
		h.held = false
		tick(a)
		h.mine = false
		b.part.set("acme")
		tick(b)
		tick(a)
		b.part.set()
		h.mine, h.held = true, true
		shared.set(ways(map[string]float64{"b": 0.4}))
		tick(a)
		if told := b.drift.all(); len(told) != 1 || len(told[0].Appeared) != 1 {
			t.Errorf("the one that took over told %+v, want the new route", told)
		}
		if told := a.drift.all(); len(told) != 0 {
			t.Errorf("the one that got it back told %+v, which the other one had told", told)
		}
	})
}

// A replica of an earlier release shares a pass without the number of assets it read, as in the
// middle of an upgrade. It is not known then, which is not the same as none.
func TestAPassOfAnEarlierReleaseHasNoAssetCount(t *testing.T) {
	ctx := context.Background()
	shared, passes := &sharedVersionStore{Store: memory.New(), version: 1}, newMemPasses()
	a, b := newReplica(t, shared, passes, "acme"), newReplica(t, shared, passes)
	seedCommitPath(t, a.store)
	a.svc.runOnce(ctx)

	var rest map[string]any
	saved := &passes.rows["acme"][0]
	if err := decodePayload(saved.Rest, &rest); err != nil || rest["assets"] != 2.0 {
		t.Fatalf("the pass is shared with %v assets (%v), want the 2 it read", rest["assets"], err)
	}
	delete(rest, "assets")
	var err error
	if saved.Rest, err = encodePayload(rest); err != nil {
		t.Fatal(err)
	}
	b.svc.followOnce(ctx)
	if st := b.svc.Status("acme"); st.Assets != -1 || st.Passes != 1 || st.Paths != 1 {
		t.Errorf("the pass is served with %d assets, %d passes and %d paths, want -1, 1 and 1", st.Assets, st.Passes, st.Paths)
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
// resumes the observer, compares its first pass with what the last one recorded to tell drift, and
// continues its count of passes; the replica that let it go serves the new holder's.
func TestATenantTakenOverResumesFromItsLastHolder(t *testing.T) {
	ctx := context.Background()
	shared, passes := &sharedVersionStore{Store: memory.New(), version: 1}, newMemPasses()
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
	shared.version++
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

// A tenant leaves a replica in the middle of a pass, and comes back after another one has analysed it:
// what the first one could not tell is told by then, and it goes by what the other one found. A route
// that opens behind a decided one is news, unless the decision is what brought it into the list.
func TestATenantThatComesBackIsComparedWithItsLastHoldersPass(t *testing.T) {
	ctx, shared, passes := context.Background(), &scriptedStore{sharedVersionStore: sharedVersionStore{Store: memory.New()}}, newMemPasses()
	a, b := newReplica(t, shared, passes, "acme"), newReplica(t, shared, passes)
	decided := map[string]bool{}
	for _, r := range []*replica{a, b} {
		r.svc.WithDecisions(func(context.Context, string) (map[string]bool, error) { return decided, nil })
	}
	shared.set(ways(map[string]float64{"a": 0.9, "b": 0.7}))
	a.svc.runOnce(ctx)
	shared.set(ways(map[string]float64{"a": 0.9, "b": 0.75}))
	shared.during = func() { a.part.set() }
	a.svc.runOnce(ctx)
	shared.during = nil

	decided = map[string]bool{wayID("a"): true}
	b.part.set("acme")
	b.svc.runOnce(ctx)
	a.svc.runOnce(ctx)
	a.svc.followOnce(ctx)
	if got := waysOf(a.svc.Latest("acme")); got != "a b" {
		t.Fatalf("the first replica serves the routes over %q, want the other one's: a, and b behind it", got)
	}

	shared.set(ways(map[string]float64{"a": 0.9, "b": 0.75, "c": 0.8}))
	b.part.set()
	a.part.set("acme")
	a.svc.runOnce(ctx)
	waitFor(t, func() bool { return len(a.drift.all()) == 1 })
	if ev := a.drift.all()[0]; len(ev.Appeared) != 1 || ev.Appeared[0].ID != wayID("c") || len(ev.Resolved) != 0 {
		t.Errorf("told %+v, want the route over c", ev)
	}
	if told := b.drift.all(); len(told) != 0 {
		t.Errorf("the other replica told %+v, and only a decision was new", told)
	}
}

// estate is a deployment over many tenants, which one replica analyses, or two.
type estate struct {
	tenants  []string
	graphs   map[string]*estateGraph
	replicas []*estateReplica
	chat     *chat
	history  *history.Store // of the replicas that tell
}

type estateReplica struct {
	svc     *Service
	views   map[string]*estateView
	session *session // nil: it has none to lose
	halt    func()   // stops it, and waits until it has
}

// estateGraph is a tenant's graph in the database, which people write to while the passes read it.
type estateGraph struct {
	mu      sync.Mutex
	version int64
	open    []string // the ways
	takes   time.Duration
}

// estateView is that graph as one replica reads it.
type estateView struct {
	graph.Store
	*estateGraph
	read   int64     // the version that its last pass read; 0 when it has just taken the tenant over
	at     time.Time // when that pass began
	passes int
	idle   int // those that nothing called for: no write, no change of hands, and no hour gone by
}

func (v *estateView) GraphVersion(context.Context) (int64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.version, nil
}

func (v *estateView) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return graph.Snapshot{}, err
	}
	v.mu.Lock()
	if v.passes++; v.read == v.version && time.Since(v.at) < time.Hour {
		v.idle++
	}
	v.read, v.at = v.version, time.Now()
	snap := apart(v.open...)
	v.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(v.takes):
	}
	return snap, ctx.Err()
}

const estateInterval = 30 * time.Second

// inEachWay plays f on an estate with nothing in it yet, for each way to share the work among its
// replicas. A pass takes as long as takes says for its tenant.
func inEachWay(t *testing.T, tenants int, takes func(*rand.Rand) time.Duration, f func(t *testing.T, e *estate, rng *rand.Rand)) {
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(prev)
	for _, way := range []string{"a lease on each tenant", "one leader for all", "one replica"} {
		t.Run(way, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rng, db, passes := rand.New(rand.NewSource(1)), &leaseTable{holder: map[string]*leases{}}, newMemPasses()
				e := &estate{tenants: []string{graph.DefaultTenant}, graphs: map[string]*estateGraph{}, chat: &chat{}, history: passes.history}
				defer e.halt()
				for i := range tenants - 1 {
					e.tenants = append(e.tenants, fmt.Sprintf("t%02d", i))
				}
				for _, tenant := range e.tenants {
					e.graphs[tenant] = &estateGraph{version: 1, takes: takes(rng)}
				}
				for i := range 2 {
					ctx, stop := context.WithCancel(t.Context())
					var running sync.WaitGroup
					r := &estateReplica{views: map[string]*estateView{}, halt: func() { stop(); running.Wait() }}
					mgr, err := graph.NewManager(ctx, func(_ context.Context, tenant string) (graph.Store, error) {
						r.views[tenant] = &estateView{Store: memory.New(), estateGraph: e.graphs[tenant]}
						return r.views[tenant], nil
					})
					if err != nil {
						t.Fatal(err)
					}
					for _, tenant := range e.tenants {
						if _, err := mgr.For(ctx, tenant); err != nil {
							t.Fatal(err)
						}
					}
					r.svc = NewService(mgr, estateInterval, nil).WithNotifier(e.chat)
					switch {
					case way == "a lease on each tenant":
						l := newLeases(db)
						l.taken = func(tenant string) { r.views[tenant].read = 0 }
						r.svc.WithPartition(l).WithPassStore(passes).WithHistory(&oneHistory{Store: e.history})
						r.session, r.halt = &l.session, func() { stop(); running.Wait(); l.Lock(); l.close(); l.Unlock() }
					case way == "one leader for all" && i == 0:
						l := &lead{session: session{yes: -1}}
						r.svc.WithLeader(l).WithHistory(e.history)
						r.session = &l.session
					case way == "one leader for all":
						r.svc.WithLeader(&hold{}) // it analyses every tenant too, and never leads
					case i == 0:
						r.svc.WithHistory(e.history)
					default:
						stop()
						continue
					}
					e.replicas = append(e.replicas, r)
					running.Go(func() { _ = r.svc.Run(ctx) })
					time.Sleep(estateInterval / 2) // so that the two look in turn
				}
				f(t, e, rng)
			})
		})
	}
}

func (e *estate) halt() {
	for _, r := range e.replicas {
		r.halt()
	}
}

// goOn has the replicas work for so long, and calls play at every tick. It fails if one of them calls
// a tenant late meanwhile: the analysis goes on.
func (e *estate) goOn(t *testing.T, long time.Duration, play func(at time.Duration)) {
	t.Helper()
	late := ""
	time.Sleep(estateInterval / 4)
	for at := time.Duration(0); at < long; at += estateInterval {
		time.Sleep(estateInterval)
		for i, r := range e.replicas {
			for _, tenant := range e.tenants {
				if st := r.svc.Status(tenant); st.Stale && late == "" {
					late = fmt.Sprintf("after %s replica %d calls %s late, %s after its last pass", at, i, tenant, time.Since(st.AnalyzedAt))
				}
			}
		}
		play(at)
	}
	e.halt()
	if late != "" {
		t.Error(late)
	}
}

// A day of an estate whose tenants take half an hour to analyse one after the other. People open
// routes and close them, and the session that says whose the tenants are drops again and again,
// wherever the analysis is. Yet no pass runs that nothing calls for, but for one where a session
// dropped; each change is told once and recorded once; and no replica says that the analysis has
// stopped.
func TestADayOfAnEstate(t *testing.T) {
	upToThreeMinutes := func(rng *rand.Rand) time.Duration { return time.Duration(rng.Intn(180_000)) * time.Millisecond }
	inEachWay(t, 20, upToThreeMinutes, func(t *testing.T, e *estate, rng *rand.Rand) {
		writes, written, closed := 0, map[string]time.Time{}, map[string]int{}
		const inTime = 2 * time.Hour // for a change to be told
		e.goOn(t, 24*time.Hour+inTime, func(at time.Duration) {
			if at >= 24*time.Hour {
				return
			}
			if r := e.replicas[rng.Intn(len(e.replicas))]; rng.Intn(80) == 0 && r.session != nil {
				r.session.dropAfter(rng.Intn(20))
			}
			tenant := e.tenants[rng.Intn(len(e.tenants))]
			if rng.Intn(10) > 0 || time.Since(written[tenant]) < inTime || len(e.history.Trend(tenant, 1)) == 0 {
				return // the first pass is a baseline, and each change is looked for by the next
			}
			g, way := e.graphs[tenant], string(rune('a'+rng.Intn(3)))
			g.mu.Lock()
			defer g.mu.Unlock()
			if knows := e.chat.knows(tenant); knows != strings.Join(g.open, " ") {
				t.Errorf("%s after its last write to %s the chat knows that the routes over %q are open, and %q are",
					time.Since(written[tenant]), tenant, knows, g.open)
			}
			if i, open := slices.BinarySearch(g.open, way); open {
				g.open = slices.Delete(slices.Clone(g.open), i, i+1)
				closed[tenant]++
			} else {
				g.open = slices.Insert(slices.Clone(g.open), i, way)
			}
			g.version++
			written[tenant] = time.Now()
			writes++
		})

		for _, tenant := range e.tenants {
			var recorded []string
			open, _ := e.history.Open(tenant)
			for _, r := range open {
				recorded = append(recorded, strings.Split(r.Route, " → ")[1])
			}
			slices.Sort(recorded)
			if got, want := e.chat.knows(tenant), strings.Join(e.graphs[tenant].open, " "); got != want || strings.Join(recorded, " ") != want {
				t.Errorf("%s: the routes over %q are open, those over %q were told to be and those over %q are recorded so", tenant, want, got, recorded)
			}
			if n := e.history.Stats(tenant).ResolvedPaths; n != closed[tenant] {
				t.Errorf("%s: %d routes were closed, and %d are recorded so", tenant, closed[tenant], n)
			}
		}
		if e.chat.heard != writes || len(e.chat.wrong) > 0 || writes < 50 {
			t.Errorf("%d changes, told %d times; and wrongly: %q", writes, e.chat.heard, e.chat.wrong)
		}
		idle, cuts := 0, 0
		for _, r := range e.replicas {
			for _, v := range r.views {
				idle += v.idle
			}
			if r.session != nil {
				cuts += r.session.cuts
			}
		}
		if dropped := e.replicas[0].session != nil; idle > cuts || dropped != (cuts > 0) {
			t.Errorf("%d passes ran that nothing called for, and the sessions that dropped can have cut %d", idle, cuts)
		}
	})
}

// Nobody writes to an estate whose tenants take 25 minutes to analyse one after the other. Each is
// analysed again an hour after the round that it was in, from the first round on, and that is all.
func TestAQuietEstateIsAnalysedOnceInAnHourAndARound(t *testing.T) {
	const tenants, takes, long = 50, 30 * time.Second, 8 * time.Hour
	inEachWay(t, tenants, func(*rand.Rand) time.Duration { return takes }, func(t *testing.T, e *estate, _ *rand.Rand) {
		e.goOn(t, long, func(time.Duration) {})
		for i, r := range e.replicas {
			passes, mine, alone := 0, tenants, 0
			for _, v := range r.views {
				passes += v.passes
			}
			if r.svc.part != nil {
				mine = tenants / 2
				if i == 0 {
					alone = mine // in the first round it has the other one's too
				}
			}
			rounds := 1 + int(long/(time.Duration(mine)*takes+(forceRescanShared+1)*estateInterval))
			if passes != rounds*mine+alone {
				t.Errorf("replica %d ran %d passes, want %d rounds of %d, and %d before the other one came", i, passes, rounds, mine, alone)
			}
		}
	})
}

// Every tenant but one is written to all the time, and the quiet one waits for its turn behind them.
// Just before it comes, one of two replicas stops. The other one ends its round, and then has all of
// them in the next. No tenant waits longer than that, and nobody calls it late.
func TestATenantBehindBusyOnesIsNotLate(t *testing.T) {
	const tenants, takes = 10, 150 * time.Second
	inEachWay(t, tenants, func(*rand.Rand) time.Duration { return takes }, func(t *testing.T, e *estate, _ *rand.Rand) {
		before, quiet, last := e.tenants[tenants-2], e.tenants[tenants-1], e.replicas[len(e.replicas)-1]
		e.goOn(t, 5*time.Hour, func(time.Duration) {
			for tenant, g := range e.graphs {
				if tenant != quiet {
					g.mu.Lock()
					g.version++
					g.mu.Unlock()
				}
			}
			g := e.graphs[before]
			g.mu.Lock()
			next := time.Since(last.views[before].at) < takes // the quiet one's turn
			g.mu.Unlock()
			waited := time.Since(last.svc.Status(quiet).AnalyzedAt) - (forceRescanShared+1)*estateInterval
			if len(e.replicas) == 2 && next && waited > tenants*takes {
				last.halt()
				e.replicas = e.replicas[:1]
			}
		})
		if len(e.replicas) != 1 || e.replicas[0].views[quiet].passes < 2 {
			t.Error("no replica stopped, or the quiet tenant was not analysed again")
		}
	})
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
