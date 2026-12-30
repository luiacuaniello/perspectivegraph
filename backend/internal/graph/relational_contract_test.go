package graph_test

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
)

// The relational store - plain tables, GRAPH_STORE=tables (docs/adr/0001-graph-storage.md)
// - is held to the AGE store's contract, against the same database. It needs no extension:
// any PostgreSQL will do. It skips when there is none.
//
// Two of the AGE store's checks do not apply. The relational store finds no paths in the
// database (graph.PathStore), and it records provenance from a graph's first write, so it
// has no elements from before provenance to protect from a sweep - a graph copied over from
// AGE brings its provenance with it, or is given the legacy origin (graphcopy).
func TestRelationalStoreContract(t *testing.T) {
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	const schema = "perspective_contract_relational"
	drop := func() {
		if _, err := db.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`); err != nil {
			t.Errorf("drop the test graph: %v", err)
		}
	}
	drop() // whatever an interrupted earlier run left
	t.Cleanup(drop)
	store, err := relational.Open(ctx, db, schema)
	if err != nil {
		t.Fatalf("open the relational store: %v", err)
	}

	assertAGuessNeverReplacesAFact(t, store)
	runStoreContract(t, store)
	assertDeltaHoldsWhatWasSeenSince(t, store)
	assertConcurrentWritersDoNotDuplicate(t, store)
	assertSweepContract(t, store)
	assertAnOlderReportComesSecond(t, store)
	assertAPartialReadIsRetractedByTheNextFullOne(t, store)
	assertASourceTakesBackOnlyWhatItSaid(t, store)
	assertAClaimLastsAsLongAsItsSourceStandsByIt(t, store)
	assertAFlagIsWhatTheRulesSay(t, store, 12)
	assertTheOrderOfDeliveryDecidesNothing(t, store, 30)
	assertANoIsRememberedOnlyAfterAYes(t, store)
	assertALateYesOfAChangeAddsNothing(t, store)
	assertAnAlertCountsForAWhile(t, store)
	assertValuesComeBackAsWritten(t, store)
	assertEveryShapeOfNodeLands(t, store)
	assertAmendCorrectsWhatIsThere(t, store)
	assertWritesKeepTheVersion(t, store)
	assertAnExpiredParkedEdgeIsDropped(t, store, func(ctx context.Context) error {
		_, err := db.ExecContext(ctx, `UPDATE `+schema+`.pending_edges SET parked_at = now() - interval '8 days' WHERE dst = 'ttl-ghost'`)
		return err
	})
	assertNoEdgeRowOutlivesItsEnds(t, db, `SELECT count(*) FROM `+schema+`.edges e
		WHERE NOT EXISTS (SELECT 1 FROM `+schema+`.nodes n WHERE n.id = e.src)
			OR NOT EXISTS (SELECT 1 FROM `+schema+`.nodes n WHERE n.id = e.dst)`)
}
