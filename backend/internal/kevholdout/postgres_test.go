package kevholdout

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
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
	if _, err := db.Exec(`DELETE FROM kev_holdout`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	s, err := NewPGStore(db)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func snap(tenant, cve string, at time.Time) Snapshot {
	return Snapshot{CVE: cve, Predicted: 0.4, EPSS: 0.12, Basis: "epss", SealedAt: at, Tenant: tenant}
}

// The property the whole holdout rests on: a seal is made ONCE, and re-sealing must not
// move its grading date. If it did, a restart would push the window forward every time
// and the forecast would never come due - the holdout would quietly measure nothing
// while looking like it was working.
func TestResealingDoesNotMoveTheGradingDate(t *testing.T) {
	s := pgStore(t)
	original := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)

	if !s.seal(snap("acme", "CVE-2021-44228", original)) {
		t.Fatal("the first seal was rejected")
	}
	if s.seal(snap("acme", "CVE-2021-44228", time.Now())) {
		t.Error("a second seal was accepted, which would restart the window")
	}

	pending := s.Pending()
	if len(pending) != 1 {
		t.Fatalf("%d pending forecasts, want 1", len(pending))
	}
	if !pending[0].SealedAt.Equal(original) {
		t.Errorf("sealed_at moved from %s to %s - the forecast would never come due",
			original, pending[0].SealedAt)
	}
}

// A sealed forecast must survive the process that made it - that is the difference
// between evidence and a story told afterwards.
func TestSealsSurviveAcrossProcesses(t *testing.T) {
	first := pgStore(t)
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	first.seal(snap("acme", "CVE-2022-22965", at))

	second, err := NewPGStore(first.db)
	if err != nil {
		t.Fatal(err)
	}
	pending := second.Pending()
	if len(pending) != 1 || pending[0].CVE != "CVE-2022-22965" {
		t.Fatalf("a new process sees %d pending forecasts: %+v", len(pending), pending)
	}
	if pending[0].Predicted != 0.4 || pending[0].Basis != "epss" {
		t.Errorf("the sealed evidence changed in transit: %+v", pending[0])
	}
}

// Once graded, a forecast is dropped so it is not graded twice.
func TestDropRemovesAGradedForecast(t *testing.T) {
	s := pgStore(t)
	s.seal(snap("acme", "CVE-2023-1", time.Now()))
	s.drop("acme", "CVE-2023-1")
	if got := len(s.Pending()); got != 0 {
		t.Errorf("%d forecasts still pending after grading", got)
	}
}

// The same CVE sealed for two tenants is two forecasts: each estate's prediction is its
// own, and grading one must not remove the other's.
func TestTheSameCVEForTwoTenantsIsTwoForecasts(t *testing.T) {
	s := pgStore(t)
	at := time.Now().UTC()
	s.seal(snap("acme", "CVE-2024-1", at))
	s.seal(snap("globex", "CVE-2024-1", at))

	if got := len(s.Pending()); got != 2 {
		t.Fatalf("%d pending, want one per tenant", got)
	}
	s.drop("acme", "CVE-2024-1")
	pending := s.Pending()
	if len(pending) != 1 || pending[0].Tenant != "globex" {
		t.Errorf("grading acme's forecast disturbed globex's: %+v", pending)
	}
}

type sinkFunc func(context.Context, validation.Record) (validation.Record, error)

func (f sinkFunc) Put(ctx context.Context, r validation.Record) (validation.Record, error) {
	return f(ctx, r)
}

// Two replicas that grade one forecast at once - the second reads it before the first has
// filed its verdict and dropped it, as when the tenant changes hands during a pass - file one
// verdict between them, not two copies of one sample in the calibration.
func TestAForecastGradedTwiceAtOnceIsOneVerdict(t *testing.T) {
	holdout := pgStore(t)
	verdicts, err := validation.NewPG(holdout.db)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tenant := fmt.Sprintf("kevtwice_%d", time.Now().UnixNano())
	cves := []string{"CVE-2024-0001"}
	seal := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	at := seal.Add(DefaultWindow + time.Hour)
	intel := &fakeIntel{enabled: true, table: map[string]threatintel.Intel{"CVE-2024-0001": {EPSS: 0.3}}}

	second := NewRunner(intel, holdout, verdicts, DefaultWindow, nil)
	second.now = func() time.Time { return at }
	// The first replica's verdict reaches the store only after the second has graded the
	// same forecast.
	interleaved := sinkFunc(func(ctx context.Context, r validation.Record) (validation.Record, error) {
		res, err := second.Run(ctx, tenant, cves)
		if err != nil || res.Graded != 1 {
			t.Fatalf("the second replica graded %d forecasts (%v), want the one the first is grading", res.Graded, err)
		}
		return verdicts.Put(ctx, r)
	})
	first := NewRunner(intel, holdout, interleaved, DefaultWindow, nil)
	first.now = func() time.Time { return at }

	if !holdout.seal(snap(tenant, "CVE-2024-0001", seal)) {
		t.Fatal("the forecast was not sealed")
	}
	if res, err := first.Run(ctx, tenant, cves); err != nil || res.Graded != 1 {
		t.Fatalf("the first replica graded %d forecasts (%v)", res.Graded, err)
	}
	recs, err := verdicts.List(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("%d verdicts filed for one forecast graded twice, want 1: %+v", len(recs), recs)
	}
	t.Cleanup(func() { _ = verdicts.Delete(context.Background(), tenant, recs[0].ID) })
}

// A verdict is named by the forecast it grades: the same forecast gives the same name, and a
// forecast of another tenant, another CVE or another seal gives another.
func TestAVerdictIsNamedByItsForecast(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	id := verdictID("acme", snap("acme", "CVE-2024-1", at))
	if again := verdictID("acme", snap("acme", "CVE-2024-1", at.In(time.FixedZone("CET", 3600)))); again != id {
		t.Fatalf("one forecast named %s and %s", id, again)
	}
	for name, other := range map[string]string{
		"another tenant": verdictID("globex", snap("globex", "CVE-2024-1", at)),
		"another CVE":    verdictID("acme", snap("acme", "CVE-2024-2", at)),
		"another seal":   verdictID("acme", snap("acme", "CVE-2024-1", at.Add(time.Microsecond))),
	} {
		if other == id {
			t.Errorf("%s: same verdict name %s", name, id)
		}
	}
}
