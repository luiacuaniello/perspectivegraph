package audit

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/lib/pq"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
	"github.com/luiacuaniello/perspectivegraph/internal/reqid"
)

func pgLog(t *testing.T) (*PGLog, *sql.DB) {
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
	// The retention checkpoints say where the chains start, so leaving one behind would
	// make the next test's fresh chain look like it had records removed.
	for _, table := range []string{"audit_chain", "audit_chain_checkpoint", "audit_log", "audit_log_checkpoint"} {
		if _, err := db.Exec(`DELETE FROM ` + table); err != nil {
			t.Fatalf("reset %s: %v", table, err)
		}
	}
	l, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	return l, db
}

// settled drains the queue and stops the writer. Appends are asynchronous - deliberately,
// see PGLog.queue - so a test that verified the chain without this would be reading a log
// that is still being written, and would fail on timing rather than on behaviour.
func settled(t *testing.T, l *PGLog) {
	t.Helper()
	l.drainTimeout = drainBudget(t)
	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// drainBudget is how long a test lets Close drain: until shortly before the test binary's
// own -timeout, instead of production's 15 s.
//
// These tests ask Close to prove that it DRAINS. How long 200 serial transactions take is
// the host's load, not the code's: 2 s idle, over 15 s with the rest of `go test ./...`
// and a build sharing the machine - and then Close gave up, the writers it left running
// kept appending into the next test's chain, and three tests failed for one slow host.
// A writer that really is stuck still fails here, with Close's own message, before the
// binary's timeout panic.
func drainBudget(t *testing.T) time.Duration {
	t.Helper()
	deadline, ok := t.Deadline()
	if !ok {
		return 10 * time.Minute // -timeout 0: wait as long as go test would by default
	}
	if left := time.Until(deadline) - 10*time.Second; left > defaultDrainTimeout {
		return left
	}
	return defaultDrainTimeout
}

// slowSealer makes each append take a controllable amount of time, standing in for a
// database that is not keeping up.
type slowSealer struct{ per time.Duration }

func (s slowSealer) Seal(b []byte) ([]byte, error) { time.Sleep(s.per); return b, nil }
func (slowSealer) Open(b []byte) ([]byte, error)   { return b, nil }
func (slowSealer) Enabled() bool                   { return true }

// countingSealer is slowSealer that counts what it seals - one record per append - so a
// test can tell how far the writer has got.
type countingSealer struct {
	per    time.Duration
	sealed atomic.Int64
}

func (s *countingSealer) Seal(b []byte) ([]byte, error) {
	time.Sleep(s.per)
	s.sealed.Add(1)
	return b, nil
}
func (*countingSealer) Open(b []byte) ([]byte, error) { return b, nil }
func (*countingSealer) Enabled() bool                 { return true }

// blockingSealer holds every append until released, standing in for a database that has
// stopped answering altogether.
type blockingSealer struct{ release chan struct{} }

func (s blockingSealer) Seal(b []byte) ([]byte, error) { <-s.release; return b, nil }
func (blockingSealer) Open(b []byte) ([]byte, error)   { return b, nil }
func (blockingSealer) Enabled() bool                   { return true }

// THE problem this store could not solve by repeating the earlier pattern. Each record
// carries the hash of the one before it, so two replicas appending at once would both
// read the same tail, both claim it as prev_hash, and fork the chain - after which
// verification reports tampering on a log nobody touched. That is worse than no audit
// log: it destroys trust in the one control whose job is to be trustworthy.
func TestConcurrentAppendsProduceOneUnbrokenChain(t *testing.T) {
	_, db := pgLog(t)
	ctx := context.Background()

	// Several "replicas" over the same database, appending at once.
	const writers, each = 8, 25
	budget := drainBudget(t) // settled's budget: its t.Fatalf cannot run off the test goroutine
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			other, err := OpenPG(db)
			if err != nil {
				t.Error(err)
				return
			}
			other.drainTimeout = budget
			for i := 0; i < each; i++ {
				other.Record(ctx, "api", fmt.Sprintf("user-%d", w), "admin", "acme",
					map[string]any{"i": i})
			}
			// Closing drains this replica's queue, so wg.Wait below means every append
			// has actually reached the database rather than merely been accepted.
			if err := other.Close(); err != nil {
				t.Error(err)
			}
		}(w)
	}
	wg.Wait()

	n, err := VerifyPG(ctx, db)
	if err != nil {
		t.Fatalf("the chain is broken after concurrent appends: %v", err)
	}
	if n != writers*each {
		t.Fatalf("verified %d records, want %d - appends were lost", n, writers*each)
	}
}

// Altering a record must be visible. This is the entire point of the chain.
func TestAlteringARecordIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		l.Record(ctx, "auth.deny", "mallory", "", "acme", map[string]any{"i": i})
	}
	settled(t, l)
	if _, err := VerifyPG(ctx, db); err != nil {
		t.Fatalf("a clean chain failed verification: %v", err)
	}

	if _, err := db.Exec(`UPDATE audit_chain SET subject = 'alice' WHERE tenant = 'acme' AND seq = 3`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil {
		t.Fatal("an altered record passed verification")
	}
}

// Deleting a record must be visible too - and it is a different signature from an
// alteration: the sequence jumps, which no legitimate append can produce.
func TestDeletingARecordIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)
	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme' AND seq = 3`); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyPG(ctx, db)
	if err == nil {
		t.Fatal("a deletion passed verification")
	}
	if !strings.Contains(err.Error(), "removed") {
		t.Errorf("the error does not name the deletion: %v", err)
	}
}

// A failed append must not consume a sequence number - a gap is indistinguishable from a
// deletion, so it would make an honest log look tampered with. That is why seq is assigned
// inside the transaction rather than by a Postgres sequence, which does not roll back.
//
// But "no gap" alone means a dropped record is INVISIBLE: the chain re-links over it and
// the verifier certifies a log that is missing an event. So the event is tombstoned
// instead - the action and subject survive, the unstorable detail is replaced, and an
// auditor sees an acknowledged loss rather than a log that lies about being whole.
func TestAFailedAppendIsTombstonedNotDropped(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	l.Record(ctx, "api", "alice", "admin", "acme", nil)

	// A field that cannot be marshalled fails the append after the tail was read.
	l.Record(ctx, "api", "bob", "admin", "acme", map[string]any{"bad": make(chan int)})

	l.Record(ctx, "api", "carol", "admin", "acme", nil)
	settled(t, l)

	n, err := VerifyPG(ctx, db)
	if err != nil {
		t.Fatalf("a failed append left the chain unverifiable: %v", err)
	}
	if n != 3 {
		t.Fatalf("verified %d records, want 3 - the event whose detail failed must still be chained", n)
	}

	var subject, marker string
	if err := db.QueryRow(
		`SELECT subject, coalesce(fields->>'audit_error','') FROM audit_chain WHERE tenant = 'acme' AND seq = 2`).
		Scan(&subject, &marker); err != nil {
		t.Fatal(err)
	}
	if subject != "bob" {
		t.Errorf("tombstone subject = %q, want the subject of the event that failed", subject)
	}
	if marker == "" {
		t.Error("the tombstone does not say the detail could not be stored")
	}
}

// An empty log verifies: a deployment that has recorded nothing yet is not tampered
// with, and reporting an error there would cry wolf on every fresh install.
func TestAnEmptyChainVerifies(t *testing.T) {
	_, db := pgLog(t)
	n, err := VerifyPG(context.Background(), db)
	if err != nil || n != 0 {
		t.Fatalf("empty log: n=%d err=%v", n, err)
	}
}

// The reason the appends are asynchronous at all.
//
// Record is called by the auth middleware on EVERY denied request, and every denial goes to
// the system chain, whose lock an append takes. Inline, that would serialise every
// replica's request path on one lock - hardest during a credential-stuffing run, when
// denials spike. The control meant to be watching the attack would become the thing that
// amplifies it.
func TestRecordDoesNotBlockOnASlowDatabase(t *testing.T) {
	_, db := pgLog(t)
	sealer := &countingSealer{per: 5 * time.Millisecond}
	l, err := OpenPG(db, WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 200 denials against a backend that needs ~1s to absorb them. Judged by what the writer
	// had absorbed when the calls returned, not by a deadline: a request path waiting on the
	// database could only return once every denial was written, while a loaded machine
	// slows the calls and the writer alike.
	for i := 0; i < 200; i++ {
		l.Record(ctx, "auth.deny", "mallory", "", "acme", map[string]any{"i": i})
	}
	if absorbed := sealer.sealed.Load(); absorbed >= 100 {
		t.Fatalf("the writer had absorbed %d of 200 denials when the calls returned - the request path is waiting for the database", absorbed)
	} else {
		t.Logf("200 denials recorded while the writer had absorbed %d", absorbed)
	}

	settled(t, l)
	// Verified with the same sealer it was written with: sealed fields are base64 inside
	// the jsonb column, so a verifier without the key cannot read them - which is the
	// point of sealing them.
	n, err := VerifyPG(ctx, db, WithSealer(slowSealer{}))
	if err != nil {
		t.Fatalf("the chain is broken: %v", err)
	}
	// Asynchronous must not mean lossy on a clean shutdown: Close drains.
	if n != 200 {
		t.Fatalf("verified %d records, want all 200 - a graceful shutdown dropped some", n)
	}
}

// The other half of Close's contract, and the reason production keeps a deadline the tests
// lift. Draining must not become hanging: a replica whose database has stopped answering
// still has to exit inside its grace period - and must say it left records behind rather
// than report a clean shutdown, which is all Close used to do.
func TestCloseGivesUpOnAWedgedDatabaseAndSaysSo(t *testing.T) {
	_, db := pgLog(t)
	release := make(chan struct{})
	l, err := OpenPG(db, WithSealer(blockingSealer{release}))
	if err != nil {
		t.Fatal(err)
	}
	if l.drainTimeout != defaultDrainTimeout {
		t.Fatalf("drain timeout = %s, want production's %s", l.drainTimeout, defaultDrainTimeout)
	}
	// Whatever happens below, let the writer finish before the pool closes under it.
	defer func() { close(release); <-l.done }()

	ctx := context.Background()
	l.Record(ctx, "auth.deny", "mallory", "", "acme", nil) // wedges the writer
	l.Record(ctx, "auth.deny", "mallory", "", "acme", nil) // stays queued behind it

	l.drainTimeout = 50 * time.Millisecond
	start := time.Now()
	err = l.Close()
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("Close took %v on a wedged database - shutdown is not bounded", took)
	}
	if err == nil {
		t.Fatal("Close reported a clean drain while records were still queued")
	}
}

// Close must be safe to call more than once: it is wired to a defer in main, and a second
// call from a shutdown path must not panic on an already-closed channel.
func TestCloseIsIdempotent(t *testing.T) {
	l, _ := pgLog(t)
	l.Record(context.Background(), "api", "alice", "admin", "acme", nil)
	settled(t, l)
	if err := l.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
}

// After Close the log must refuse loudly rather than panic. A send on the queue is still
// possible from an in-flight request during shutdown.
func TestRecordAfterCloseDoesNotPanic(t *testing.T) {
	l, _ := pgLog(t)
	settled(t, l)
	l.Record(context.Background(), "auth.deny", "mallory", "", "acme", nil)
}

// The bug a Linux CI run caught and this Mac hid.
//
// The hash covers the record's timestamp. Go's clock carries nanoseconds on Linux;
// PostgreSQL's timestamptz keeps microseconds. Hashing the untruncated value produced
// records that could never re-verify - every one of them came back "contents do not
// match its hash - it was altered", on a log nobody had touched.
//
// The clock is pinned rather than read, so this fails on any host: on a platform whose
// clock is already microsecond-granular (macOS) the defect is otherwise invisible, which
// is exactly how it reached CI.
func TestNanosecondTimestampsStillVerify(t *testing.T) {
	l, db := pgLog(t)
	// A time with nanoseconds Postgres cannot keep: ...123456789 truncates to ...123456.
	pinned := time.Date(2026, 8, 9, 12, 0, 0, 123456789, time.UTC)
	l.now = func() time.Time { return pinned }

	l.Record(context.Background(), "auth.deny", "mallory", "", "acme", map[string]any{"i": 1})
	settled(t, l)

	if _, err := VerifyPG(context.Background(), db); err != nil {
		t.Fatalf("a record written with a nanosecond clock does not verify: %v", err)
	}

	// And the stored instant must be the truncated one, not a rounded or shifted one.
	var got time.Time
	if err := db.QueryRow(`SELECT at FROM audit_chain WHERE tenant = 'acme' AND seq = 1`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := pinned.Truncate(time.Microsecond); !got.UTC().Equal(want) {
		t.Errorf("stored %s, want %s", got.UTC().Format(time.RFC3339Nano), want.Format(time.RFC3339Nano))
	}
}

// A NUL byte in an attacker-reachable field must not be able to delete the record.
//
// The audit fields carry r.URL.Path, recorded by RequireRole on a denial BEFORE
// authentication succeeds, and Go's ServeMux passes a percent-encoded NUL straight into a
// wildcard segment. Go marshals it as a JSON escape that jsonb rejects (22P05), so the
// INSERT failed - and because a rolled-back append consumes no sequence number, the next
// record took the seq the dropped one would have had and the chain re-linked over the
// hole. VerifyPG then certified a log an unauthenticated attacker had edited.
func TestNULInFieldsCannotDeleteARecord(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()

	l.Record(ctx, "auth.deny", "unknown", "", "acme", map[string]any{"path": "/suppressions/a"})
	l.Record(ctx, "auth.deny", "unknown", "", "acme", map[string]any{"path": "/suppressions/b\x00"})
	l.Record(ctx, "auth.deny", "unknown", "", "acme", map[string]any{"path": "/suppressions/c"})
	settled(t, l)

	n, err := VerifyPG(ctx, db)
	if err != nil {
		t.Fatalf("chain broken: %v", err)
	}
	if n != 3 {
		t.Fatalf("verified %d records, want 3 - the attacker's request erased its own audit entry", n)
	}

	// The surviving record must still name the path, minus the byte that cannot be stored.
	var stored string
	if err := db.QueryRow(
		`SELECT fields->>'path' FROM audit_chain WHERE tenant = 'acme' AND seq = 2`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "/suppressions/b" {
		t.Errorf("stored path %q, want the sanitised path", stored)
	}
}

// A NUL in the subject or tenant is the same attack through a different field.
func TestNULInSubjectAndTenantIsSanitised(t *testing.T) {
	l, db := pgLog(t)
	l.Record(context.Background(), "api", "alice\x00", "admin", "acme\x00", nil)
	settled(t, l)
	if _, err := VerifyPG(context.Background(), db); err != nil {
		t.Fatalf("chain broken: %v", err)
	}
	var subject, tenant string
	if err := db.QueryRow(`SELECT subject, tenant FROM audit_chain WHERE seq = 1`).Scan(&subject, &tenant); err != nil {
		t.Fatal(err)
	}
	if subject != "alice" || tenant != "acme" {
		t.Errorf("stored subject=%q tenant=%q, want them sanitised", subject, tenant)
	}
}

// Encryption at rest must not silently disable the audit log.
//
// The sealer returns raw AES-GCM output - binary, nonce and tag included - and the column
// is jsonb. Storing those bytes directly made every append fail as malformed JSON, so a
// deployment with STORE_ENCRYPTION_KEY plus the Postgres backend recorded NOTHING, and by
// the no-gap property the empty chain still verified clean.
func TestSealedFieldsRoundTripThroughJSONB(t *testing.T) {
	_, db := pgLog(t)
	sealer, err := cryptostore.New(strings.Repeat("ab", 32)) // 64 hex chars = 32-byte key
	if err != nil {
		t.Fatalf("sealer: %v", err)
	}
	l, err := OpenPG(db, WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	l.Record(ctx, "auth.deny", "mallory", "", "acme", map[string]any{"path": "/graphql", "remote": "203.0.113.9"})
	settled(t, l)

	n, err := VerifyPG(ctx, db, WithSealer(sealer))
	if err != nil {
		t.Fatalf("a sealed chain does not verify: %v", err)
	}
	if n != 1 {
		t.Fatalf("verified %d records, want 1 - encryption at rest silently dropped the audit trail", n)
	}

	// And the plaintext must genuinely not be in the column.
	var raw string
	if err := db.QueryRow(`SELECT fields::text FROM audit_chain WHERE tenant = 'acme' AND seq = 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "203.0.113.9") {
		t.Errorf("the remote address is stored in clear despite a configured key: %s", raw)
	}
}

// The request id ties an entry to the HTTP call that caused it. This backend ignored its
// context and dropped it.
func TestRequestIDReachesThePostgresLog(t *testing.T) {
	l, db := pgLog(t)
	ctx := reqid.NewContext(context.Background(), "req-abc123")
	l.Record(ctx, "api", "alice", "admin", "acme", map[string]any{"path": "/graphql"})
	settled(t, l)

	var got string
	if err := db.QueryRow(`SELECT fields->>'request_id' FROM audit_chain WHERE tenant = 'acme' AND seq = 1`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "req-abc123" {
		t.Errorf("request_id = %q, want it carried onto the record", got)
	}
	if _, err := VerifyPG(context.Background(), db); err != nil {
		t.Fatalf("chain broken: %v", err)
	}
}

// Retention has to remove records without removing the reason to trust what is left. This
// is the whole design in one test: prune a prefix, and the survivors still verify.
func TestPrunedChainStillVerifies(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 6; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", map[string]any{"i": i})
	}
	settled(t, l)

	// Everything written so far is "old"; the cutoff is in the future.
	pruner, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := pruner.PruneBefore(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	settled(t, pruner) // drains the audit.prune record the prune itself chains
	if removed != 6 {
		t.Fatalf("removed %d records, want 6", removed)
	}

	// What survives is the prune's own record, in the system chain, and the tenant's
	// chain verifies against its checkpoint.
	reports, err := VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("a pruned chain failed verification: %v", err)
	}
	if n := countRecords(reports); n != 1 {
		t.Errorf("verified %d records, want the 1 that was written after the prune", n)
	}
	cp := reportOf(t, reports, "acme").Pruned
	if cp == nil {
		t.Fatal("no checkpoint after a prune")
	}
	if cp.PrunedThroughSeq != 6 || cp.PrunedRecords != 6 {
		t.Errorf("checkpoint says through=%d total=%d, want 6 and 6", cp.PrunedThroughSeq, cp.PrunedRecords)
	}
}

// reportOf is the report of the tenant's chain.
func reportOf(t *testing.T, reports []ChainReport, tenant string) ChainReport {
	t.Helper()
	for _, r := range reports {
		if !r.Legacy && r.Tenant == tenant {
			return r
		}
	}
	t.Fatalf("no report of chain %q in %+v", tenant, reports)
	return ChainReport{}
}

// The danger of allowing any deletion at all is that it becomes a way to hide one. After
// retention has run, tampering inside the RETAINED window must still be caught.
func TestTamperingAfterAPruneIsStillDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", map[string]any{"i": i})
	}
	settled(t, l)

	pruner, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pruner.PruneBefore(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("prune: %v", err)
	}
	settled(t, pruner)
	// Records written after the prune, inside the retained window.
	l2, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		l2.Record(ctx, "api", "mallory", "admin", "acme", map[string]any{"i": i})
	}
	settled(t, l2)

	var seq int64
	if err := db.QueryRow(`SELECT max(seq) FROM audit_chain WHERE tenant = 'acme'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE audit_chain SET subject = 'nobody' WHERE tenant = 'acme' AND seq = $1`, seq); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil {
		t.Fatal("an altered record inside the retained window passed verification")
	}
}

// A checkpoint is not a licence to lose records: it says the chain starts later, and the
// survivors must still link to the hash it names. Deleting the first retained record - the
// obvious way to abuse retention - has to fail.
func TestAGapAfterTheCheckpointIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)

	pruner, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pruner.PruneBefore(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("prune: %v", err)
	}
	settled(t, pruner)
	l2, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		l2.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l2)

	var first int64
	if err := db.QueryRow(`SELECT min(seq) FROM audit_chain WHERE tenant = 'acme'`).Scan(&first); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme' AND seq = $1`, first); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil {
		t.Fatal("deleting the first retained record passed verification - retention became a way to hide a deletion")
	}
}

// Retention must not touch records inside the window, and must be a no-op when nothing is
// old enough - otherwise a misconfigured window silently empties the log.
func TestPruneLeavesRecordsInsideTheWindow(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)

	pruner, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := pruner.PruneBefore(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if removed != 0 {
		t.Fatalf("pruned %d records that were inside the window", removed)
	}
	reports, err := VerifyChainsPG(ctx, db, nil)
	if n := countRecords(reports); err != nil || n != 4 {
		t.Fatalf("verified %d records (err=%v), want the 4 still inside the window", n, err)
	}
	if reportOf(t, reports, "acme").Pruned != nil {
		t.Error("a no-op prune moved the checkpoint")
	}
}
