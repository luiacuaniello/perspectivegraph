package validation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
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
	if _, err := db.Exec(`DELETE FROM validations`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	s, err := NewPG(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func verdict(tenant, pathID string, o Outcome) Record {
	return Record{Tenant: tenant, PathID: pathID, Outcome: o, Source: "bas-tool"}
}

// THE reason this store had to move, and why it matters more than the others. On the
// file backend these live in an append-only log one process owns and periodically
// compacts. A second replica writing that file interleaves events into it, and the
// compaction then resolves them in an order neither process chose. What comes out is not
// a corrupted file - it is a plausible one with the wrong evidence in it, and every
// calibration number computed afterwards is quietly wrong.
func TestVerdictsFromTwoReplicasBothSurvive(t *testing.T) {
	a := pgStore(t)
	b, err := NewPG(a.db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := a.Put(ctx, verdict("acme", "ap-1", Confirmed)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Put(ctx, verdict("acme", "ap-2", Refuted)); err != nil {
		t.Fatal(err)
	}

	for name, s := range map[string]*PGStore{"replica A": a, "replica B": b} {
		list, err := s.List(ctx, "acme")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(list) != 2 {
			t.Errorf("%s sees %d verdicts, want both - evidence recorded elsewhere is missing", name, len(list))
		}
	}
}

// Precision and recall must come out of the database exactly as the file backend
// computes them. A precision that moved when a deployment changed where it stores its
// evidence would be indistinguishable from the engine getting better.
func TestMetricsMatchTheFileBackend(t *testing.T) {
	ctx := context.Background()
	pg := pgStore(t)
	file, err := New("")
	if err != nil {
		t.Fatal(err)
	}

	recs := []Record{
		verdict("acme", "ap-1", Confirmed),
		verdict("acme", "ap-2", Confirmed),
		verdict("acme", "ap-3", Refuted),
		{Tenant: "acme", Outcome: Missed, Source: "tester", Route: "lb -> db"},
		{Tenant: "acme", PathID: "ap-tpyo", Outcome: Confirmed, Source: "tester", PredictedBy: PredictedBySender, PredictedScore: 0.9},
		// Fixed, and tested again: the engine does not list it any more.
		{Tenant: "acme", PathID: "ap-1", Outcome: Refuted, Source: "tester", PredictedBy: PredictedBySender},
	}
	for _, r := range append(recs, repeatedRuns()...) {
		if _, err := pg.Put(ctx, r); err != nil {
			t.Fatalf("pg put: %v", err)
		}
		if _, err := file.Put(ctx, r); err != nil {
			t.Fatalf("file put: %v", err)
		}
	}

	pgM, err := pg.Metrics(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	fileM, err := file.Metrics(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if pgM != fileM {
		t.Fatalf("metrics differ by backend:\n  postgres %+v\n  file     %+v", pgM, fileM)
	}
	if pgM.Precision == 0 || pgM.Recall == 0 {
		t.Errorf("precision/recall came out zero: %+v", pgM)
	}
	if pgM.Tested != 10 || pgM.Missed != 3 || pgM.Unlisted != 2 {
		t.Errorf("tested %d, missed %d and %d unlisted, want 10, 3 and 2: a repeated test counts once, one on a route the engine does not list apart", pgM.Tested, pgM.Missed, pgM.Unlisted)
	}
	// Each run stays in the table.
	if rows, err := pg.List(ctx, "acme"); err != nil || len(rows) != len(recs)+len(repeatedRuns()) {
		t.Errorf("the table holds %d verdicts (%v), want every one that was recorded", len(rows), err)
	}
}

// The verdict on a route does not depend on where the evidence lives.
func TestTheVerdictOfARouteMatchesTheFileBackend(t *testing.T) {
	ctx := context.Background()
	pg := pgStore(t)
	recs, want := testsOfRoutes()
	for _, r := range recs {
		if _, err := pg.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	list, err := pg.List(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	current := Current(list)
	for id, o := range want {
		if r, ok, err := pg.Get(ctx, "acme", id); err != nil || r.Outcome != o || ok != (o != "") || current[id].Outcome != o {
			t.Errorf("verdict on %s: by itself %q (%v, %v), in the list %q, want %q", id, r.Outcome, ok, err, current[id].Outcome, o)
		}
	}
}

// The calibration verdict itself must not depend on where the evidence lives.
func TestCalibrationMatchesTheFileBackend(t *testing.T) {
	ctx := context.Background()
	pg := pgStore(t)
	file, err := New("")
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 12; i++ {
		r := verdict("acme", "ap-"+string(rune('a'+i)), Confirmed)
		r.PredictedScore = 0.6
		if i%3 == 0 {
			r.Outcome = Refuted
		}
		if _, err := pg.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
		if _, err := file.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	for _, r := range repeatedRuns() {
		if _, err := pg.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
		if _, err := file.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	pgCal, err := pg.Calibration(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	fileCal, err := file.Calibration(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if pgCal.Samples != 18 || pgCal.Target == nil || pgCal.Target.Samples != 1 || pgCal.Edge == nil || pgCal.Edge.Samples != 4 {
		t.Errorf("postgres graded %d routes, target %+v, edge %+v; want 18, 1 and 4: a repeated test counts once", pgCal.Samples, pgCal.Target, pgCal.Edge)
	}
	if pgCal.Brier != fileCal.Brier || pgCal.ECE != fileCal.ECE || pgCal.Samples != fileCal.Samples {
		t.Fatalf("calibration differs by backend:\n  postgres brier=%v ece=%v n=%d\n  file     brier=%v ece=%v n=%d",
			pgCal.Brier, pgCal.ECE, pgCal.Samples, fileCal.Brier, fileCal.ECE, fileCal.Samples)
	}
}

// "Not recorded" and "recorded as not detected" are different claims, and the detection
// diagnostics distinguish them - so a NULL must survive the round trip as nil rather
// than collapsing to false.
func TestUnrecordedDetectionStaysNil(t *testing.T) {
	ctx := context.Background()
	s := pgStore(t)

	no := false
	unset := verdict("acme", "ap-unset", Confirmed)
	recorded := verdict("acme", "ap-recorded", Confirmed)
	recorded.Detected = &no

	for _, r := range []Record{unset, recorded} {
		if _, err := s.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	list, err := s.List(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		switch r.PathID {
		case "ap-unset":
			if r.Detected != nil {
				t.Error("an unrecorded detection came back as recorded - absent evidence became evidence of absence")
			}
		case "ap-recorded":
			if r.Detected == nil || *r.Detected {
				t.Errorf("a recorded 'not detected' came back as %v", r.Detected)
			}
		}
	}
}

// A captured Priority of 0.0 and an uncaptured one are different claims: the first is the
// bottom of the order, the second is no evidence at all. A NOT NULL DEFAULT 0 column would
// fold them together, and the calibration would then have to drop both.
func TestUncapturedPriorityStaysNil(t *testing.T) {
	ctx := context.Background()
	s := pgStore(t)

	zero, some := 0.0, 42.5
	unset := verdict("acme", "ap-unset", Refuted)
	atZero := verdict("acme", "ap-zero", Refuted)
	atZero.PredictedPriority = &zero
	set := verdict("acme", "ap-set", Confirmed)
	set.PredictedPriority = &some

	for _, r := range []Record{unset, atZero, set} {
		if _, err := s.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		switch r.PathID {
		case "ap-unset":
			if r.PredictedPriority != nil {
				t.Errorf("an uncaptured priority came back as %v", *r.PredictedPriority)
			}
		case "ap-zero":
			if r.PredictedPriority == nil || *r.PredictedPriority != 0 {
				t.Errorf("a captured 0.0 priority came back as %v - the bottom of the order became no evidence", r.PredictedPriority)
			}
		case "ap-set":
			if r.PredictedPriority == nil || *r.PredictedPriority != 42.5 {
				t.Errorf("priority 42.5 came back as %v", r.PredictedPriority)
			}
		}
	}
}

// Who made the prediction, what the route was called and which asset it leads to come back as they
// were kept. The names are ingested strings: PostgreSQL refuses a NUL in a text, and a verdict must
// not be lost over one. A verdict that an earlier release writes beside this one has none of the three.
func TestProvenanceComesBack(t *testing.T) {
	ctx := context.Background()
	s := pgStore(t)
	kept := verdict("acme", "ap-1", Confirmed)
	kept.PredictedBy, kept.RouteNames = PredictedByEngine, []string{"edge \"alb\"", "pod\x00", "база"}
	kept.AssetID = "Database:база"
	bare := verdict("acme", "ap-2", Confirmed)
	for _, r := range []Record{kept, bare} {
		if _, err := s.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO validations (tenant, id, path_id, outcome, source, tested_at) VALUES ('acme', 'vd-old', 'ap-3', 'confirmed', 'old', now())`); err != nil {
		t.Fatalf("as an earlier release records it: %v", err)
	}
	comeBack := func(wants map[string]Record) {
		t.Helper()
		for pathID, want := range wants {
			got, ok, err := s.Get(ctx, "acme", pathID)
			if err != nil || !ok {
				t.Fatalf("%s: %v %v", pathID, ok, err)
			}
			if got.PredictedBy != want.PredictedBy || !slices.Equal(got.RouteNames, want.RouteNames) || got.AssetID != want.AssetID {
				t.Errorf("%s: predicted by %q, names %q, asset %q; want %q, %q and %q", pathID, got.PredictedBy, got.RouteNames, got.AssetID, want.PredictedBy, want.RouteNames, want.AssetID)
			}
		}
	}
	comeBack(map[string]Record{"ap-1": kept, "ap-2": bare, "ap-3": {}})

	// Under an id that is there, the later record takes the place of the earlier, whole.
	again := verdict("acme", "ap-3", Confirmed)
	again.ID, again.PredictedBy, again.RouteNames, again.AssetID = "vd-old", PredictedBySender, []string{"alb", "db"}, "Database:db"
	if _, err := s.Put(ctx, again); err != nil {
		t.Fatal(err)
	}
	comeBack(map[string]Record{"ap-3": again})
}

// The order is graded from evidence held in either backend, and the backends return it in
// different orders. The AUC and its interval must still be the same bits in both.
func TestDiscriminationMatchesTheFileBackend(t *testing.T) {
	ctx := context.Background()
	pg := pgStore(t)
	file, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 24; i++ {
		r := verdict("acme", fmt.Sprintf("ap-%02d", i), Confirmed)
		if i%2 == 0 {
			r.Outcome = Refuted
		}
		r.PredictedScore = 0.1 + float64(i%7)/10
		pr := float64((i * 37) % 100)
		r.PredictedPriority = &pr
		if _, err := pg.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
		if _, err := file.Put(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	pgCal, err := pg.Calibration(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	fileCal, err := file.Calibration(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if pgCal.Discrimination != fileCal.Discrimination {
		t.Fatalf("score discrimination differs by backend:\n  postgres %+v\n  file     %+v", pgCal.Discrimination, fileCal.Discrimination)
	}
	if pgCal.PriorityDiscrimination == nil || fileCal.PriorityDiscrimination == nil ||
		*pgCal.PriorityDiscrimination != *fileCal.PriorityDiscrimination {
		t.Fatalf("priority discrimination differs by backend:\n  postgres %+v\n  file     %+v", pgCal.PriorityDiscrimination, fileCal.PriorityDiscrimination)
	}
}

// Deleting evidence changes what the calibration is computed from, so removing
// something that is not there must be reported rather than shrugged off.
func TestDeletingAnAbsentVerdictIsReported(t *testing.T) {
	s := pgStore(t)
	if err := s.Delete(context.Background(), "acme", "vd-nope"); err == nil {
		t.Fatal("deleting a verdict that does not exist reported success")
	}
}

// Validation is shared with the file backend: evidence one accepts cannot be evidence
// the other would have refused, or the dataset differs by deployment.
func TestVerdictValidationMatchesTheFileBackend(t *testing.T) {
	s := pgStore(t)
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Put(context.Background(), tc.rec); !errors.Is(err, tc.want) {
				t.Errorf("Put = %v, want %v", err, tc.want)
			}
		})
	}
}

// Tenants must not read each other's evidence: a shared calibration dataset would mix
// two estates' outcomes into one accuracy claim.
func TestVerdictTenantsAreIsolated(t *testing.T) {
	s := pgStore(t)
	ctx := context.Background()
	for _, tenant := range []string{"acme", "globex"} {
		if _, err := s.Put(ctx, verdict(tenant, "ap-1", Confirmed)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.List(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Tenant != "acme" {
		t.Errorf("acme sees %d verdicts: %+v", len(list), list)
	}
}
