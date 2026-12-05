package impact

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// memStore is a LedgerStore in memory, counting its saves.
type memStore struct {
	states  map[string][]byte
	saves   int
	failing error
}

func newMemStore() *memStore { return &memStore{states: map[string][]byte{}} }

func (m *memStore) LoadLedgers(context.Context) (map[string][]byte, error) {
	if m.failing != nil {
		return nil, m.failing
	}
	out := make(map[string][]byte, len(m.states))
	for k, v := range m.states {
		out[k] = append([]byte(nil), v...)
	}
	return out, nil
}

func (m *memStore) LoadLedger(_ context.Context, tenant string) ([]byte, bool, error) {
	if m.failing != nil {
		return nil, false, m.failing
	}
	state, ok := m.states[tenant]
	return append([]byte(nil), state...), ok, nil
}

func (m *memStore) SaveLedger(_ context.Context, tenant string, state []byte) error {
	if m.failing != nil {
		return m.failing
	}
	m.states[tenant] = append([]byte(nil), state...)
	m.saves++
	return nil
}

// A restart keeps every commit's "before". The change opens one route and finds another
// already there, and the leader saves the ledger; the engine restarts, and the commit is
// judged as it was before the restart - one route introduced, one preexisting - not by the
// per-commit rule, where both count. Its first pass after the restart compares with the
// last pass before it, as it would have with no restart in between.
func TestARestartKeepsWhatEachCommitFoundWhenItArrived(t *testing.T) {
	ctx := context.Background()
	saved := newMemStore()
	eng := newLive(t, estate(t))
	eng.ledger.WithStore(saved)
	eng.pass()
	must(t, eng.ledger.RecordPass(ctx, tenant))
	eng.ingest(scan(
		[]ontology.Node{node("cve-new", ontology.LabelCVE, nil)},
		[]ontology.Edge{edge("lib", "cve-new", ontology.EdgeAffects, 0.5), edge("cve-new", "ledger", ontology.EdgeExploits, 0.9)},
	))
	paths := eng.pass()
	must(t, eng.ledger.RecordPass(ctx, tenant))
	counted, preexisting, changes := eng.judged(paths)
	if counted != 1 || preexisting != 1 || changes[0] != Introduced {
		t.Fatalf("before the restart: counted %d (%d preexisting) %v, want one route introduced and one preexisting", counted, preexisting, changes)
	}

	// The restart: the same graph, a ledger that has seen nothing - and the saved state.
	eng.ledger = NewLedger().WithStore(saved)
	n, err := eng.ledger.Restore(ctx)
	must(t, err)
	if n != 1 {
		t.Fatalf("restored %d tenants, want 1", n)
	}
	for _, when := range []string{"before its first pass", "after its first pass"} {
		if when == "after its first pass" {
			paths = eng.pass()
		}
		c, pre, ch := eng.judged(paths)
		if c != counted || pre != preexisting || !reflect.DeepEqual(ch, changes) {
			t.Errorf("after the restart, %s: counted %d (%d preexisting) %v, want %d (%d) %v", when, c, pre, ch, counted, preexisting, changes)
		}
	}

	// The same restart with nothing saved - the ledger with no store - counts both routes.
	eng.ledger = NewLedger()
	c, pre, ch := eng.judged(eng.pass())
	if c != 2 || pre != 0 || ch[0] != Recorded || ch[1] != Recorded {
		t.Fatalf("a restart with nothing saved: counted %d (%d preexisting) %v, want both routes by the per-commit rule", c, pre, ch)
	}
}

// A change that lands while the engine is down arrives at the first pass after the
// restart, against the last pass the leader saved - its route introduced, as with no
// restart in between - not as a commit that was already there.
func TestAChangeThatLandsWhileTheEngineIsDownArrivesAgainstTheSavedPass(t *testing.T) {
	ctx := context.Background()
	saved := newMemStore()
	eng := newLive(t, estate(t))
	eng.ledger.WithStore(saved)
	eng.pass()
	must(t, eng.ledger.RecordPass(ctx, tenant))

	eng.ledger = NewLedger().WithStore(saved) // down; the change lands meanwhile
	eng.ingest(scan(
		[]ontology.Node{node("cve-new", ontology.LabelCVE, nil)},
		[]ontology.Edge{edge("lib", "cve-new", ontology.EdgeAffects, 0.5), edge("cve-new", "ledger", ontology.EdgeExploits, 0.9)},
	))
	_, err := eng.ledger.Restore(ctx)
	must(t, err)
	counted, preexisting, changes := eng.judged(eng.pass())
	if counted != 1 || preexisting != 1 || changes[0] != Introduced {
		t.Fatalf("counted %d (%d preexisting) %v, want one route introduced and one preexisting", counted, preexisting, changes)
	}
}

// A replica that serves the passes another computes - or takes the tenant over - judges a
// commit as the holder does: it loads the ledger the holder saved before publishing the
// pass. Before it has, a commit it never met counts every route through it, which fails
// closed. With nothing saved, or what was saved being what it holds, it keeps what it has;
// a state that does not decode is reported and changes nothing.
func TestAReplicaResumesTheLedgerTheHolderSaved(t *testing.T) {
	ctx := context.Background()
	saved := newMemStore()
	holder := newLive(t, estate(t))
	holder.ledger.WithStore(saved)
	holder.pass()
	must(t, holder.ledger.RecordPass(ctx, tenant))
	holder.ingest(scan(
		[]ontology.Node{node("cve-new", ontology.LabelCVE, nil)},
		[]ontology.Edge{edge("lib", "cve-new", ontology.EdgeAffects, 0.5), edge("cve-new", "ledger", ontology.EdgeExploits, 0.9)},
	))
	paths := holder.pass()
	must(t, holder.ledger.RecordPass(ctx, tenant))
	counted, preexisting, changes := holder.judged(paths)

	follower := &live{t: t, ledger: NewLedger().WithStore(saved)}
	if c, pre, _ := follower.judged(paths); c != counted+preexisting || pre != 0 {
		t.Fatalf("before resuming, the follower counted %d (%d preexisting), want every route by the per-commit rule", c, pre)
	}
	must(t, follower.ledger.ResumePass(ctx, tenant))
	if c, pre, ch := follower.judged(paths); c != counted || pre != preexisting || !reflect.DeepEqual(ch, changes) {
		t.Fatalf("after resuming, the follower counted %d (%d preexisting) %v, the holder %d (%d) %v", c, pre, ch, counted, preexisting, changes)
	}

	// Nothing saved for a tenant: it keeps what it has.
	must(t, follower.ledger.ResumePass(ctx, "nobody"))
	if _, ok := follower.ledger.tenants["nobody"]; ok {
		t.Fatal("resuming a tenant with nothing saved created it")
	}
	unsaved := newLive(t, estate(t))
	unsaved.ledger.WithStore(newMemStore())
	unsaved.pass()
	own := unsaved.ledger.tenants[tenant]
	must(t, unsaved.ledger.ResumePass(ctx, tenant))
	if own == nil || unsaved.ledger.tenants[tenant] != own {
		t.Fatal("resuming a tenant with nothing saved dropped the state of the passes it had seen")
	}
	// What was saved is what it holds: not decoded again.
	before := follower.ledger.tenants[tenant]
	must(t, follower.ledger.ResumePass(ctx, tenant))
	if follower.ledger.tenants[tenant] != before {
		t.Fatal("resuming the state already held replaced it")
	}
	// A state that does not decode is reported, and the tenant keeps what it had.
	saved.states[tenant] = []byte(`{"format":99}`)
	if err := follower.ledger.ResumePass(ctx, tenant); err == nil {
		t.Fatal("a state of another format resumed silently")
	}
	if follower.ledger.tenants[tenant] != before {
		t.Fatal("a state that does not decode replaced the tenant's")
	}
	saved.failing = errors.New("the database is away")
	if err := follower.ledger.ResumePass(ctx, tenant); err == nil {
		t.Fatal("a store that cannot be read resumed silently")
	}
	var none *Ledger
	if none.ResumePass(ctx, tenant) != nil || NewLedger().ResumePass(ctx, tenant) != nil {
		t.Fatal("a ledger with no store resumes")
	}
}

// One state is always the same bytes, however its maps iterate: the commits are sorted and
// the maps marshal sorted, so a pass that changes nothing saves nothing.
func TestASavedStateIsAlwaysTheSameBytes(t *testing.T) {
	ctx := context.Background()
	saved := newMemStore()
	l := NewLedger().WithStore(saved)
	var nodes []ontology.Node
	var paths []analyzer.AttackPath
	for _, c := range []string{"a1", "b2", "c3", "d4", "e5", "f6"} {
		n := ontology.Node{ID: "img-" + c, Properties: map[string]any{ontology.PropRepoSlug: "acme/" + c, ontology.PropCommitSHA: c}}
		nodes = append(nodes, n)
		paths = append(paths, analyzer.AttackPath{Score: 0.5, Nodes: []ontology.Node{{ID: "lb-" + c}, n, {ID: "admin"}}})
	}
	l.ObservePass(tenant, graph.Snapshot{}, nil)
	for i := 0; i < 20; i++ {
		l.ObservePass(tenant, graph.Snapshot{Nodes: nodes}, paths)
		must(t, l.RecordPass(ctx, tenant))
	}
	if saved.saves != 1 {
		t.Fatalf("%d saves of one state, want 1", saved.saves)
	}
}

// The state that is restored is the state that was saved: the routes and their scores, and
// every commit with how each route counts against it, or that none does.
func TestARestoredLedgerIsTheSavedOne(t *testing.T) {
	ctx := context.Background()
	l := NewLedger().WithStore(newMemStore())
	imgNode := ontology.Node{ID: "img", Properties: stamp}
	at := func(score float64) analyzer.AttackPath {
		return analyzer.AttackPath{Score: score, Nodes: []ontology.Node{{ID: "lb"}, imgNode, {ID: "admin"}}}
	}
	other := ontology.Node{ID: "other", Properties: map[string]any{ontology.PropRepoSlug: "acme/other", ontology.PropCommitSHA: "beef"}}
	l.ObservePass(tenant, graph.Snapshot{Nodes: []ontology.Node{other}}, []analyzer.AttackPath{at(0.5)})
	l.ObservePass(tenant, graph.Snapshot{Nodes: []ontology.Node{imgNode, other}}, []analyzer.AttackPath{at(0.8), pathOf("vpn", "db", 0.3)})
	must(t, l.RecordPass(ctx, tenant))

	r := NewLedger().WithStore(l.store)
	if _, err := r.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.tenants[tenant], l.tenants[tenant]) {
		t.Fatalf("restored %+v, saved %+v", r.tenants[tenant], l.tenants[tenant])
	}
	if v := r.Judge(tenant, slug, sha, at(0.8)); !v.Counts || v.Change != Worsened || v.PreviousScore != 0.5 {
		t.Errorf("the worsened route after a restore: %+v", v)
	}
	if v := r.Judge(tenant, "acme/other", "beef", at(0.8)); !v.Counts || v.Change != Recorded {
		t.Errorf("a commit in the graph before the ledger watched, after a restore: %+v, want the per-commit rule", v)
	}
}

// The leader writes when the ledger changed and only then: a pass that finds the graph as
// it was saves nothing, and neither does the first pass after a restore that finds it as
// it was saved. A failed save is tried again by the next pass.
func TestTheLedgerIsSavedOnlyWhenItChanged(t *testing.T) {
	ctx := context.Background()
	saved := newMemStore()
	l := NewLedger().WithStore(saved)
	route := pathOf("lb", "admin", 0.5)

	must(t, l.RecordPass(ctx, tenant))
	if saved.saves != 0 {
		t.Fatalf("a tenant never observed was saved")
	}
	l.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{route})
	must(t, l.RecordPass(ctx, tenant))
	l.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{route})
	must(t, l.RecordPass(ctx, tenant))
	if saved.saves != 1 {
		t.Fatalf("%d saves for one state, want 1", saved.saves)
	}

	r := NewLedger().WithStore(saved)
	_, err := r.Restore(ctx)
	must(t, err)
	r.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{route})
	must(t, r.RecordPass(ctx, tenant))
	if saved.saves != 1 {
		t.Fatalf("the first pass after a restore saved the state it restored (%d saves)", saved.saves)
	}

	saved.failing = errors.New("the database is away")
	r.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{pathOf("lb", "admin", 0.7)})
	if err := r.RecordPass(ctx, tenant); err == nil {
		t.Fatal("a failed save reported success")
	}
	saved.failing = nil
	must(t, r.RecordPass(ctx, tenant))
	if saved.saves != 2 {
		t.Fatalf("the state a failed save left was not saved by the next pass (%d saves)", saved.saves)
	}
}

// A state the build cannot read is skipped, and its tenant starts from nothing - the
// per-commit rule - while the others load. A tenant the ledger already observed keeps what
// it observed. A store that cannot be read is an error, the ledger left as it was.
func TestRestoreSkipsWhatItCannotRead(t *testing.T) {
	ctx := context.Background()
	good := NewLedger().WithStore(newMemStore())
	good.ObservePass("good", graph.Snapshot{}, nil)
	must(t, good.RecordPass(ctx, "good"))
	store := good.store.(*memStore)
	store.states["observed"] = store.states["good"]
	for name, state := range map[string]string{
		"not-json":       `{"format": 1, "routes": `,
		"newer-format":   `{"format": 2, "routes": {}, "commits": []}`,
		"no-sha":         `{"format": 1, "routes": {}, "commits": [{"repo": "acme/x", "commit": "", "known": true}]}`,
		"recorded-route": `{"format": 1, "routes": {}, "commits": [{"repo": "acme/x", "commit": "c1", "known": true, "routes": {"a\u0000b": {"change": "recorded"}}}]}`,
	} {
		store.states[name] = []byte(state)
	}

	l := NewLedger().WithStore(store)
	l.ObservePass("observed", graph.Snapshot{}, []analyzer.AttackPath{pathOf("lb", "admin", 0.5)})
	observed := *l.tenants["observed"]
	n, err := l.Restore(ctx)
	must(t, err)
	if n != 1 || l.tenants["good"] == nil {
		t.Fatalf("restored %d (good: %v), want only the good state", n, l.tenants["good"] != nil)
	}
	if !reflect.DeepEqual(*l.tenants["observed"], observed) {
		t.Error("a restore replaced what the ledger had observed")
	}
	for _, name := range []string{"not-json", "newer-format", "no-sha", "recorded-route"} {
		if l.tenants[name] != nil {
			t.Errorf("%s was restored", name)
		}
	}

	store.failing = errors.New("the database is away")
	if _, err := NewLedger().WithStore(store).Restore(ctx); err == nil {
		t.Error("a store that cannot be read restored nothing, silently")
	}
	var none *Ledger
	if n, err := none.Restore(ctx); n != 0 || err != nil || none.RecordPass(ctx, tenant) != nil {
		t.Error("a nil ledger restores or records")
	}
	if n, err := NewLedger().Restore(ctx); n != 0 || err != nil || NewLedger().RecordPass(ctx, tenant) != nil {
		t.Error("a ledger with no store restores or records")
	}
}

// A node id is ingested text, and the state keeps it whatever it holds - a NUL included,
// which jsonb would refuse. The Postgres store round-trips what it is given and replaces a
// tenant's state on each save.
func TestThePGStoreKeepsEachTenantsLatestState(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	s := NewPGStore(db)

	l := NewLedger().WithStore(s)
	weird := pathOf("lb\x00\"}", "ad min", 0.25)
	l.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{weird})
	must(t, l.RecordPass(ctx, tenant))
	l.ObservePass("other", graph.Snapshot{}, nil)
	must(t, l.RecordPass(ctx, "other"))
	l.ObservePass(tenant, graph.Snapshot{}, []analyzer.AttackPath{weird, pathOf("vpn", "db", 0.5)})
	must(t, l.RecordPass(ctx, tenant))

	r := NewLedger().WithStore(s)
	n, err := r.Restore(ctx)
	must(t, err)
	if n != 2 {
		t.Fatalf("restored %d tenants, want 2", n)
	}
	if !reflect.DeepEqual(r.tenants[tenant], l.tenants[tenant]) {
		t.Fatalf("restored %+v, saved %+v", r.tenants[tenant], l.tenants[tenant])
	}
	var rows int
	must(t, db.QueryRowContext(ctx, `SELECT count(*) FROM impact_ledger`).Scan(&rows))
	if rows != 2 {
		t.Errorf("%d rows for two tenants", rows)
	}

	// One tenant's state, as a replica that follows it loads it.
	f := NewLedger().WithStore(s)
	must(t, f.ResumePass(ctx, tenant))
	if !reflect.DeepEqual(f.tenants[tenant], l.tenants[tenant]) || f.tenants["other"] != nil {
		t.Fatalf("resumed %+v, saved %+v; other: %+v", f.tenants[tenant], l.tenants[tenant], f.tenants["other"])
	}
	if state, found, err := s.LoadLedger(ctx, "never-saved"); found || state != nil || err != nil {
		t.Fatalf("a tenant never saved: %q found=%v err=%v", state, found, err)
	}
}

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_MIGRATE_DSN")
	if dsn == "" {
		dsn = "postgres://pg:pg@localhost:5433/pgtest?sslmode=disable"
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("no test database (%v)", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Skipf("no test database at %s (%v)", dsn, err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := pgmigrate.Apply(context.Background(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM impact_ledger`); err != nil {
		t.Fatalf("reset impact_ledger: %v", err)
	}
	return db
}
