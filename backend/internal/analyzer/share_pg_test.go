package analyzer

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/leader"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// governanceDB opens the governance test database, migrated, with no shared pass of the
// given tenants left from an earlier run. Like the other governance tests, the tests skip
// when the database cannot be reached.
func governanceDB(t *testing.T, tenants ...string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_MIGRATE_DSN")
	if dsn == "" {
		t.Skip("set PERSPECTIVE_TEST_MIGRATE_DSN to run the shared-pass integration tests")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ping, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := db.PingContext(ping); err != nil {
		t.Skipf("no test database at PERSPECTIVE_TEST_MIGRATE_DSN (%v)", err)
	}
	ctx := context.Background()
	if _, err := pgmigrate.Apply(ctx, db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	clear := func() {
		for _, tenant := range tenants {
			if _, err := db.ExecContext(ctx, `DELETE FROM analysis_passes WHERE tenant = $1`, tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	clear()
	t.Cleanup(clear)
	return db
}

// The PostgreSQL store's rules: a pass's number is larger than any the tenant had, whoever
// saved it; a pass that read the graph earlier than a saved one is refused; a completed
// pass drops the ones before it; heads and loads see what is there, and nothing of another
// tenant.
func TestPGPassStore(t *testing.T) {
	tenant, other := fmt.Sprintf("pgpass_%d", time.Now().UnixNano()), fmt.Sprintf("pgother_%d", time.Now().UnixNano())
	db := governanceDB(t, tenant, other)
	ctx := context.Background()
	s := NewPGPassStore(db)
	t0 := time.Now().UTC().Truncate(time.Microsecond)

	save := func(tenant string, at time.Time, gate string) int64 {
		t.Helper()
		seq, err := s.SaveGate(ctx, tenant, SavedPass{GraphVersion: 7, AnalyzedAt: at, Gate: []byte(gate)})
		if err != nil {
			t.Fatal(err)
		}
		return seq
	}
	if seq := save(tenant, t0, "one"); seq != 1 {
		t.Fatalf("first pass numbered %d", seq)
	}
	if seq := save(other, t0, "other"); seq != 1 {
		t.Fatalf("another tenant's first pass numbered %d", seq)
	}
	if seq := save(tenant, t0.Add(-time.Second), "older"); seq != 0 {
		t.Fatalf("a pass that read the graph earlier was saved as %d", seq)
	}
	if seq := save(tenant, t0.Add(time.Second), "two"); seq != 2 {
		t.Fatalf("second pass numbered %d", seq)
	}

	heads, err := s.Heads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if heads[tenant] != (PassHeads{Gate: 2}) || heads[other] != (PassHeads{Gate: 1}) {
		t.Fatalf("heads %+v / %+v", heads[tenant], heads[other])
	}

	if err := s.Complete(ctx, tenant, 2, []byte("rest")); err != nil {
		t.Fatal(err)
	}
	heads, err = s.Heads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if heads[tenant] != (PassHeads{Gate: 2, Complete: 2}) {
		t.Fatalf("heads after completing pass 2: %+v", heads[tenant])
	}
	if _, found, err := s.Load(ctx, tenant, 1, true); found || err != nil {
		t.Fatalf("pass 1 should be gone once pass 2 completed: found %v, %v", found, err)
	}
	p, found, err := s.Load(ctx, tenant, 2, true)
	if err != nil || !found || string(p.Gate) != "two" || string(p.Rest) != "rest" || p.GraphVersion != 7 || !p.AnalyzedAt.Equal(t0.Add(time.Second)) {
		t.Fatalf("load pass 2: %+v found=%v err=%v", p, found, err)
	}
	if p, _, _ := s.Load(ctx, tenant, 2, false); p.Gate != nil || string(p.Rest) != "rest" {
		t.Fatalf("a load without the gate payload: %+v", p)
	}
	// Completing a pass that is gone is no error, and drops nothing.
	if err := s.Complete(ctx, tenant, 1, []byte("late")); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.Load(ctx, tenant, 2, false); !found {
		t.Fatal("completing a pass that was gone dropped a later one")
	}
	if _, found, _ := s.Load(ctx, other, 1, true); !found {
		t.Fatal("another tenant's pass was dropped")
	}
}

// Two replicas on one database, as deployed: real leases, an Apache AGE graph and the
// governance database. One replica analyses the tenant and the other serves its passes;
// when the holder goes, the other takes the tenant over at its next tick and carries on.
func TestReplicasShareTheAnalysisOnPostgres(t *testing.T) {
	ageDSN := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if ageDSN == "" {
		t.Skip("set PERSPECTIVE_TEST_POSTGRES_DSN to run the replica integration test")
	}
	stamp := time.Now().UnixNano()
	tenant := fmt.Sprintf("share_%d", stamp)
	db := governanceDB(t, tenant)
	ctx := context.Background()
	graphName := "share_test_" + fmt.Sprint(stamp)
	t.Cleanup(func() { dropGraph(t, ageDSN, graphName) })

	role := fmt.Sprintf("test-share-%d", stamp)
	type rep struct {
		svc    *Service
		leases *leader.Leases
		store  *graph.VersionedStore
	}
	start := func() rep {
		t.Helper()
		mgr, err := graph.NewManager(ctx, func(ctx context.Context, name string) (graph.Store, error) {
			if name == tenant {
				return age.OpenOrCreate(ctx, ageDSN, graphName)
			}
			return memory.New(), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		store, err := mgr.For(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		leases, err := leader.NewLeases(ageDSN, role)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = leases.Close() })
		svc := NewService(mgr, time.Minute, nil).WithPartition(leases).WithPassStore(NewPGPassStore(db))
		return rep{svc, leases, store}
	}
	a, b := start(), start()
	seedOnePath(t, a.store)

	// The first to look takes both tenants - its own default one and the shared one -
	// alone as it is; the second finds them held.
	a.svc.runOnce(ctx)
	b.svc.runOnce(ctx)
	if !a.leases.Holds(ctx, tenant) || b.leases.Holds(ctx, tenant) {
		t.Fatalf("a holds %v, b holds %v: want a alone", a.leases.Holds(ctx, tenant), b.leases.Holds(ctx, tenant))
	}
	if st := b.svc.Status(tenant); st.Passes != 0 {
		t.Fatalf("b computed a pass of a tenant it does not hold: %+v", st)
	}
	b.svc.followOnce(ctx)
	sa, sb := a.svc.Status(tenant), b.svc.Status(tenant)
	if sb.Fingerprint != sa.Fingerprint || sb.Passes != 1 || sb.Paths != 1 || jsonOf(t, b.svc.Latest(tenant)) != jsonOf(t, a.svc.Latest(tenant)) {
		t.Fatalf("b serves %+v, a %+v", sb, sa)
	}
	// The same instant, written alike: a date one replica serves later than another would let
	// a merge gate take the pass for newer than an ingest it missed.
	if got, want := b.svc.Pass(tenant).AnalyzedAt, a.svc.Pass(tenant).AnalyzedAt; !got.Equal(want) || got.Format(time.RFC3339Nano) != want.Format(time.RFC3339Nano) {
		t.Fatalf("the gate's pass is dated %v on b, %v on a", got, want)
	}

	// a goes. The route closes meanwhile; b takes the tenant over and analyses it.
	if err := a.leases.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: false}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		b.svc.runOnce(ctx)
		return b.leases.Holds(ctx, tenant)
	})
	if st := b.svc.Status(tenant); st.Passes != 2 || st.Paths != 0 {
		t.Fatalf("b, holding the tenant, should serve its own second pass: %+v", st)
	}
	heads, err := NewPGPassStore(db).Heads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if heads[tenant] != (PassHeads{Gate: 2, Complete: 2}) {
		t.Fatalf("shared passes %+v, want b's pass numbered after a's", heads[tenant])
	}
	if !slices.Contains(b.svc.manager.Tenants(), tenant) {
		t.Fatal("tenant lost")
	}
}

func dropGraph(t *testing.T, dsn, name string) {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.ExecContext(ctx, `LOAD 'age'`)
	_, _ = conn.ExecContext(ctx, `SET search_path = ag_catalog, "$user", public`)
	if _, err := conn.ExecContext(ctx, `SELECT drop_graph($1, true)`, name); err != nil {
		t.Logf("drop graph %s: %v", name, err)
	}
}
