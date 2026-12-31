package history

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
)

func pgStore(t *testing.T) *PGStore {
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
	for _, tbl := range []string{"history_paths", "history_repairs", "history_posture", "history_calibration"} {
		if _, err := db.Exec("DELETE FROM " + tbl); err != nil {
			t.Fatalf("reset %s: %v", tbl, err)
		}
	}
	s, err := NewPG(db, time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// THE reason this store had to move. The analyzer is leader-gated, so only one replica
// ever writes - but a replica that is NOT the leader holds an empty in-memory history,
// so the trend chart is full or blank depending on which pod answered the request.
func TestANonLeaderReplicaSeesTheSameHistory(t *testing.T) {
	leader := pgStore(t)
	follower, err := NewPG(leader.db, time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}

	leader.ObservePass("acme", []Observation{{ID: "ap-1", Route: "lb -> db", Score: 0.7}}, 42)

	if _, ok, _ := follower.Get("acme", "ap-1"); !ok {
		t.Fatal("the follower cannot see the path the leader recorded - the panel is blank on half the pods")
	}
	if got := follower.Trend("acme", 10); len(got) == 0 {
		t.Error("the follower's trend chart is empty while the leader's is not")
	}
	if st := follower.Stats("acme"); st.OpenPaths != 1 {
		t.Errorf("follower stats show %d open paths, want 1", st.OpenPaths)
	}
}

// A path that vanishes from a pass is resolved, which is what MTTR averages over. Get
// this wrong and a number people plan work against is silently invented.
func TestVanishedPathIsResolvedAndFeedsMTTR(t *testing.T) {
	s := pgStore(t)
	s.ObservePass("acme", []Observation{{ID: "ap-1"}, {ID: "ap-2"}}, 10)
	time.Sleep(20 * time.Millisecond)
	s.ObservePass("acme", []Observation{{ID: "ap-2"}}, 5)

	rec, ok, _ := s.Get("acme", "ap-1")
	if !ok {
		t.Fatal("the resolved path disappeared entirely")
	}
	if rec.Open || rec.ResolvedAt == nil {
		t.Fatalf("ap-1 vanished from the pass but is still open: %+v", rec)
	}
	if other, _, _ := s.Get("acme", "ap-2"); !other.Open {
		t.Error("ap-2 was still present but got resolved")
	}

	st := s.Stats("acme")
	if st.OpenPaths != 1 || st.ResolvedPaths != 1 || st.MTTRCount != 1 {
		t.Errorf("stats = %+v, want 1 open / 1 resolved / 1 MTTR sample", st)
	}
	if st.MTTRSeconds <= 0 {
		t.Error("MTTR is zero for a path that was open then resolved")
	}
}

// A path that comes back is a REGRESSION, not a continuation: first_seen restarts so
// "open for" describes this occurrence rather than the original one, and the reopen is
// counted. Treating it as continuous would make a recurring problem look like one long
// unattended one.
func TestAReturningPathCountsAsAReopen(t *testing.T) {
	s := pgStore(t)
	s.ObservePass("acme", []Observation{{ID: "ap-1"}}, 10)
	first, _, _ := s.Get("acme", "ap-1")

	time.Sleep(20 * time.Millisecond)
	s.ObservePass("acme", nil, 0) // resolved
	time.Sleep(20 * time.Millisecond)
	s.ObservePass("acme", []Observation{{ID: "ap-1"}}, 10) // back

	back, ok, _ := s.Get("acme", "ap-1")
	if !ok {
		t.Fatal("the path did not come back")
	}
	if back.Reopens != 1 {
		t.Errorf("reopens = %d, want 1", back.Reopens)
	}
	if !back.FirstSeen.After(first.FirstSeen) {
		t.Error("first_seen did not restart, so 'open for' would report the original occurrence")
	}
	if !back.Open || back.ResolvedAt != nil {
		t.Errorf("the returned path is not open again: %+v", back)
	}
}

// The trend coalesces to one point per window, anchored to the window's start. Sliding
// the anchor forward on each refresh would mean a busy tenant never appends at all, and
// the chart would be a single perpetually-updated point instead of a line.
func TestTrendCoalescesWithinTheWindow(t *testing.T) {
	s := pgStore(t)
	s.sampleEvery = time.Hour // everything falls in one window

	s.SampleTrend("acme", 5, 10)
	s.SampleTrend("acme", 9, 20)
	s.SampleTrend("acme", 12, 30)

	pts := s.Trend("acme", 100)
	if len(pts) != 1 {
		t.Fatalf("%d points inside one window, want 1 coalesced", len(pts))
	}
	if pts[0].CriticalPaths != 12 || pts[0].RiskPct != 30 {
		t.Errorf("the coalesced point kept stale values: %+v", pts[0])
	}
}

// Tenants must not see each other's trend or lifecycle.
func TestHistoryTenantsAreIsolated(t *testing.T) {
	s := pgStore(t)
	s.ObservePass("acme", []Observation{{ID: "ap-1"}}, 10)
	s.ObservePass("globex", []Observation{{ID: "ap-2"}}, 20)

	if _, ok, err := s.Get("acme", "ap-2"); ok || err != nil {
		t.Errorf("globex's path record is there for acme (%v, %v), want none, and no failure", ok, err)
	}
	if st := s.Stats("acme"); st.OpenPaths != 1 {
		t.Errorf("acme sees %d open paths, want its own 1", st.OpenPaths)
	}
}

// A database that an earlier release filled does not say which tenants had a pass. Those with a path or a
// point of the trend had one: there it recorded both together.
func TestTheTenantsInTheDatabaseOfAnEarlierReleaseAreKnown(t *testing.T) {
	s := pgStore(t)
	ctx := context.Background()
	// All at once: the tests of other packages migrate the same database, and one of them can be first.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version = 19`,
		`INSERT INTO history_paths (tenant, id, first_seen, last_seen, open) VALUES ('acme', 'p1', now(), now(), true), ('acme', 'p2', now(), now(), false)`,
		`INSERT INTO history_posture (tenant, at, critical_paths, risk_pct) VALUES ('acme', now(), 1, 1), ('globex', now(), 0, 0)`,
		`INSERT INTO history_calibration (tenant, at, brier, ece, samples) VALUES ('initech', now(), 0.2, 0.1, 5)`,
		`INSERT INTO history_repairs (tenant, repairs, seconds) VALUES ('acme', 3, 3600)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := pgmigrate.Apply(ctx, s.db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for tenant, want := range map[string]bool{"acme": true, "globex": true, "initech": false} {
		if known, err := s.Known(tenant); err != nil || known != want {
			t.Errorf("%s is known: %v (%v), want %v", tenant, known, err, want)
		}
	}
	if st := s.Stats("acme"); st.ResolvedPaths != 3 || st.MTTRSeconds != 1200 {
		t.Errorf("%+v, want the 3 repairs that were counted before", st)
	}
}

// An engine of an earlier release records passes after one of this release: during a rolling upgrade, or when
// somebody went back to it. It does not look behind a path that was decided on, so what comes into the list
// there after its pass is no news. It leaves the column that it does not know as it was.
func TestAPassOfAnEarlierReleaseSaysThatNobodyHadDecided(t *testing.T) {
	s := pgStore(t)
	decided := func(when string, want bool) {
		t.Helper()
		if recs, err := s.Open("acme"); err != nil || len(recs) != 1 || recs[0].Decided != want {
			t.Errorf("%s: %+v (%v), want one path, and decided on: %v", when, recs, err, want)
		}
	}
	if err := s.ObservePass("acme", []Observation{{ID: "p1", Decided: true}}, RiskLater); err != nil {
		t.Fatal(err)
	}
	decided("a pass of this release", true)
	if _, err := s.db.Exec(`UPDATE history_paths SET route = 'a → b', score = 0.5, last_seen = last_seen + interval '1 minute' WHERE tenant = 'acme'`); err != nil {
		t.Fatal(err)
	}
	decided("one of an earlier release", false)
}

// A database that does not answer has not said that there is no such path. A verdict on a path that
// is closed would be kept as one on a path that nobody has heard of. Nor has it said that there was no
// pass yet: what is new would be taken for what was open all along.
func TestALookupThatFailsIsNotAPathNotFound(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://nobody@localhost/none")
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close() // nothing is asked of any database
	s, err := NewPG(db, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rec, ok, err := s.Get("acme", "ap-1"); ok || err == nil {
		t.Errorf("the path is %+v (%v, %v), want an error", rec, ok, err)
	}
	if known, err := s.Known("acme"); err == nil {
		t.Errorf("the tenant is known: %v, want an error", known)
	}
}

// The calibration trend is the same shape, and it is what an operator watches while a
// calibration programme accumulates evidence.
func TestCalibrationTrendIsRecorded(t *testing.T) {
	s := pgStore(t)
	s.SampleCalibration("acme", 0.21, 0.09, 14)
	pts := s.CalibrationTrend("acme", 10)
	if len(pts) != 1 {
		t.Fatalf("%d calibration points, want 1", len(pts))
	}
	if pts[0].Samples != 14 || pts[0].Brier != 0.21 {
		t.Errorf("point = %+v", pts[0])
	}
}

// A pass is recorded in one statement, however many paths it has, and a path listed
// twice is one row with its last copy's score. Upserted one path at a time, a pass of a
// few thousand paths ran past the write timeout against a database a few milliseconds
// away, and went unrecorded without a word.
func TestALargePassIsRecordedInOneGo(t *testing.T) {
	s := pgStore(t)
	const n = 3000
	open := make([]Observation, 0, n+1)
	for i := 0; i < n; i++ {
		open = append(open, Observation{ID: fmt.Sprintf("p-%04d", i), Route: "a→b", Score: float64(i) / n})
	}
	open = append(open, Observation{ID: "p-0007", Route: "a→c", Score: 0.99})
	start := time.Now()
	if err := s.observe(context.Background(), "big", open, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > writeTimeout/2 {
		t.Errorf("recording %d paths took %v, near the %v write timeout", n, took, writeTimeout)
	}
	if st := s.Stats("big"); st.OpenPaths != n {
		t.Errorf("%d paths open, want %d", st.OpenPaths, n)
	}
	rec, ok, _ := s.Get("big", "p-0007")
	if !ok || rec.Score != 0.99 || rec.Route != "a→c" {
		t.Errorf("the path listed twice was recorded as %+v, want its last copy", rec)
	}
}

// Nobody is told what a pass found that the database did not take, so the analyzer has to hear
// of it. It needs no database: the handle is closed.
func TestAPassTheDatabaseDoesNotTakeIsAnError(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://localhost/closed")
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	s, err := NewPG(db, time.Millisecond, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ObservePass("acme", obs("a"), 5); err == nil {
		t.Error("the pass is not recorded, and no error says so")
	}
}
