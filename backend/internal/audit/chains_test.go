package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"
)

// openLog opens another log on db - another replica, or the same one later - closed, its
// queue drained, when the test ends.
func openLog(t *testing.T, db *sql.DB) *PGLog {
	t.Helper()
	l, err := OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	l.drainTimeout = drainBudget(t)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// appendLegacy appends to the legacy chain as the replicas of an earlier release still do
// during a rolling upgrade: audit_log, one chain for every tenant.
func appendLegacy(t *testing.T, db *sql.DB, at time.Time, subject, tenant string) {
	t.Helper()
	var (
		seq  int64
		prev string
	)
	err := db.QueryRow(`SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.QueryRow(`SELECT pruned_through_seq, pruned_through_hash FROM audit_log_checkpoint`).Scan(&seq, &prev)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{Seq: seq + 1, Time: at.UTC().Truncate(storedPrecision), Action: "api", Subject: subject,
		Role: "admin", Tenant: tenant, PrevHash: prev}
	rec.Hash = hashRecord(rec)
	if _, err := db.Exec(`
		INSERT INTO audit_log (seq, at, action, subject, role, tenant, fields, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,'null',$7,$8)`,
		rec.Seq, rec.Time, rec.Action, rec.Subject, rec.Role, rec.Tenant, rec.PrevHash, rec.Hash); err != nil {
		t.Fatal(err)
	}
}

// chainSizes is how many records each chain verified, the legacy one under "legacy".
func chainSizes(reports []ChainReport) map[string]int {
	got := map[string]int{}
	for _, r := range reports {
		if r.Legacy {
			got["legacy"] = r.Records
			continue
		}
		got[r.Tenant] = r.Records
	}
	return got
}

// Each tenant's records form a chain of their own, numbered from 1, and what belongs to no
// tenant forms the system's: a tenant's trail verifies, and is reported, apart.
func TestEachTenantHasAChainOfItsOwn(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "view.graph", "alice", "viewer", "acme", map[string]any{"i": i})
		l.Record(ctx, "view.graph", "bob", "viewer", "globex", map[string]any{"i": i})
	}
	l.Record(ctx, "auth.deny", "unknown", "", "", map[string]any{"path": "/graphql"})
	settled(t, l)

	reports, err := VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got, want := chainSizes(reports), map[string]int{"legacy": 0, "": 1, "acme": 3, "globex": 3}; !maps.Equal(got, want) {
		t.Fatalf("chains %v, want %v", got, want)
	}
	var first, last int64
	if err := db.QueryRow(`SELECT min(seq), max(seq) FROM audit_chain WHERE tenant = 'globex'`).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if first != 1 || last != 3 {
		t.Errorf("globex's chain runs %d..%d, want 1..3 - its own numbering", first, last)
	}
}

// Several replicas appending to several tenants at once extend each chain unbroken.
func TestConcurrentAppendsToSeveralChainsKeepEachUnbroken(t *testing.T) {
	_, db := pgLog(t)
	ctx := context.Background()
	tenants := []string{"acme", "globex", "initech", ""}
	const writers, each = 4, 20
	done := make(chan struct{})
	for w := 0; w < writers; w++ {
		other := openLog(t, db)
		go func() {
			defer func() { done <- struct{}{} }()
			for i := 0; i < each; i++ {
				other.Record(ctx, "api", "user", "admin", tenants[i%len(tenants)], map[string]any{"i": i})
			}
			_ = other.Close()
		}()
	}
	for w := 0; w < writers; w++ {
		<-done
	}
	reports, err := VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("the chains are broken after concurrent appends: %v", err)
	}
	per := writers * each / len(tenants)
	if got, want := chainSizes(reports), map[string]int{"legacy": 0, "": per, "acme": per, "globex": per, "initech": per}; !maps.Equal(got, want) {
		t.Fatalf("chains %v, want %v", got, want)
	}
}

// A record's tenant is part of its hash: a chain moved under another tenant's name no
// longer verifies, though every link in it still holds.
func TestAChainMovedToAnotherTenantDoesNotVerify(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", map[string]any{"i": i})
	}
	settled(t, l)
	if _, err := db.Exec(`UPDATE audit_chain SET tenant = 'globex' WHERE tenant = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), "altered") {
		t.Fatalf("a chain moved under another tenant's name: %v, want it reported altered", err)
	}
}

// An append waits for the appends to its own chain, and to no other: a tenant's audit
// trail no longer queues behind every other tenant's.
func TestAnAppendLocksItsOwnChainOnly(t *testing.T) {
	_, db := pgLog(t)
	l := openLog(t, db)
	ctx := context.Background()

	// Another replica, in the middle of an append to globex's chain.
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if err := lockChain(ctx, holder, "globex"); err != nil {
		t.Fatal(err)
	}

	rec := func(tenant string) Record {
		return Record{Time: time.Now().UTC().Truncate(storedPrecision), Action: "api", Subject: "alice", Tenant: tenant}
	}
	free, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := l.appendTo(free, rec("acme")); err != nil {
		t.Fatalf("an append to acme's chain waited for globex's: %v", err)
	}
	held, cancelHeld := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancelHeld()
	if _, err := l.appendTo(held, rec("globex")); err == nil {
		t.Fatal("an append to globex's chain went through while another append held it")
	}
}

// Replicas of an earlier release append to the one chain they know, audit_log, during a
// rolling upgrade. That chain is verified with the others, tampering inside it shows, and
// retention prunes it as it prunes every chain - recording once, in the system chain, what
// it pruned of each.
func TestRetentionPrunesEveryChainTheLegacyOneIncluded(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		appendLegacy(t, db, time.Now(), "carol", "acme")
	}
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", map[string]any{"i": i})
	}
	l.Record(ctx, "api", "bob", "admin", "globex", nil)
	l.Record(ctx, "auth.deny", "unknown", "", "", nil)
	settled(t, l)

	reports, err := VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !reports[0].Legacy {
		t.Fatalf("the legacy chain is not reported first: %+v", reports)
	}
	if got, want := chainSizes(reports), map[string]int{"legacy": 2, "": 1, "acme": 3, "globex": 1}; !maps.Equal(got, want) {
		t.Fatalf("chains %v, want %v", got, want)
	}
	if _, err := db.Exec(`UPDATE audit_log SET subject = 'eve' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), "legacy chain") {
		t.Fatalf("a record altered in the legacy chain: %v, want it reported there", err)
	}
	if _, err := db.Exec(`UPDATE audit_log SET subject = 'carol' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}

	pruner := openLog(t, db)
	removed, err := pruner.PruneBefore(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	settled(t, pruner)
	if removed != 7 {
		t.Fatalf("pruned %d records, want all 7", removed)
	}
	reports, err = VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("the pruned chains: %v", err)
	}
	through := map[string]int64{}
	for _, r := range reports {
		if r.Pruned == nil {
			t.Fatalf("%+v was not pruned", r)
		}
		name := r.Tenant
		if r.Legacy {
			name = "legacy"
		}
		through[name] = r.Pruned.PrunedThroughSeq
	}
	if want := map[string]int64{"legacy": 2, "": 1, "acme": 3, "globex": 1}; !maps.Equal(through, want) {
		t.Fatalf("pruned through %v, want %v", through, want)
	}

	// One record says what went, chain by chain; it is all the system chain now holds.
	var raw []byte
	if err := db.QueryRow(`SELECT fields FROM audit_chain WHERE tenant = '' AND action = 'audit.prune'`).Scan(&raw); err != nil {
		t.Fatalf("the prune is not in the system chain: %v", err)
	}
	var prune struct {
		Removed int64 `json:"removed"`
		Chains  []struct {
			Tenant  string `json:"tenant"`
			Removed int64  `json:"removed"`
		} `json:"chains"`
		Legacy struct {
			Removed    int64 `json:"removed"`
			ThroughSeq int64 `json:"through_seq"`
		} `json:"legacy"`
	}
	if err := json.Unmarshal(raw, &prune); err != nil {
		t.Fatal(err)
	}
	if prune.Removed != 7 || len(prune.Chains) != 3 || prune.Legacy.Removed != 2 || prune.Legacy.ThroughSeq != 2 {
		t.Fatalf("the prune's record says %s", raw)
	}

	// An earlier release's replica appending after the prune continues the legacy chain.
	appendLegacy(t, db, time.Now(), "carol", "acme")
	if n, err := VerifyPG(ctx, db); err != nil || n != 2 {
		t.Fatalf("after the prune: %d records, %v; want the prune's record and the new legacy one", n, err)
	}
}

// An anchor records where the chains end - those that moved since the last, the legacy
// one included - and nothing when none did.
func TestAnAnchorRecordsTheHeadsThatMoved(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
		l.Record(ctx, "api", "bob", "admin", "globex", nil)
	}
	appendLegacy(t, db, time.Now(), "carol", "acme")
	settled(t, l)

	anchorer := openLog(t, db)
	if n, err := anchorer.Anchor(ctx); err != nil || n != 3 {
		t.Fatalf("first anchor: %d heads, %v; want acme's, globex's and the legacy chain's", n, err)
	}
	if n, err := anchorer.Anchor(ctx); err != nil || n != 0 {
		t.Fatalf("an anchor with no chain moved recorded %d heads (%v)", n, err)
	}
	more := openLog(t, db)
	more.Record(ctx, "api", "alice", "admin", "acme", nil)
	settled(t, more)
	if n, err := anchorer.Anchor(ctx); err != nil || n != 1 {
		t.Fatalf("after acme moved: %d heads, %v; want acme's alone", n, err)
	}

	var raw []byte
	if err := db.QueryRow(`SELECT fields FROM audit_chain WHERE tenant = '' ORDER BY seq DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var head3 string
	if err := db.QueryRow(`SELECT hash FROM audit_chain WHERE tenant = 'acme' AND seq = 3`).Scan(&head3); err != nil {
		t.Fatal(err)
	}
	var anchor struct {
		Chains []struct {
			Tenant string `json:"tenant"`
			Seq    int64  `json:"seq"`
			Hash   string `json:"hash"`
		} `json:"chains"`
	}
	if err := json.Unmarshal(raw, &anchor); err != nil {
		t.Fatal(err)
	}
	if len(anchor.Chains) != 1 || anchor.Chains[0].Tenant != "acme" || anchor.Chains[0].Seq != 3 || anchor.Chains[0].Hash != head3 {
		t.Fatalf("the last anchor says %s, want acme's record 3, %s", raw, head3)
	}
	reports, err := VerifyChainsPG(ctx, db, nil)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r := reportOf(t, reports, ""); r.Records != 2 {
		t.Fatalf("the system chain holds %d records, want the 2 anchors", r.Records)
	}
}

// What a chain cannot show by itself an anchor shows: records cut off its end. The records
// written after the last anchor are not covered - the most an anchor interval leaves.
func TestAChainCutShortOfItsAnchorIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		l.Record(ctx, "view.attack_paths", "alice", "viewer", "acme", map[string]any{"i": i})
	}
	settled(t, l)
	if _, err := openLog(t, db).Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	more := openLog(t, db)
	for i := 5; i < 7; i++ {
		more.Record(ctx, "view.attack_paths", "alice", "viewer", "acme", map[string]any{"i": i})
	}
	settled(t, more)

	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme' AND seq > 5`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err != nil {
		t.Fatalf("records cut after the last anchor: %v - no anchor covers them yet", err)
	}
	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme' AND seq = 5`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), "cut off its end") {
		t.Fatalf("a chain cut short of its anchor: %v, want it reported", err)
	}
}

// A chain deleted whole leaves nothing to walk; the anchor naming it is what is left.
func TestAChainDeletedWholeIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	l.Record(ctx, "api", "bob", "admin", "globex", nil)
	settled(t, l)
	if _, err := openLog(t, db).Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme'`); err != nil {
		t.Fatal(err)
	}
	for _, only := range [][]string{nil, {"acme"}} {
		if _, err := VerifyChainsPG(ctx, db, only); err == nil || !strings.Contains(err.Error(), "deleted") {
			t.Fatalf("verifying %v: a chain deleted whole: %v, want it reported", only, err)
		}
	}
}

// A chain rewritten under its anchor - its last record changed and re-hashed, so every link
// still holds - does not match what the anchor recorded.
func TestAChainRewrittenUnderItsAnchorIsDetected(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)
	if _, err := openLog(t, db).Anchor(ctx); err != nil {
		t.Fatal(err)
	}

	rec := Record{Seq: 3, Action: "api", Subject: "eve", Role: "admin", Tenant: "acme"}
	if err := db.QueryRow(`SELECT at, prev_hash FROM audit_chain WHERE tenant = 'acme' AND seq = 3`).Scan(&rec.Time, &rec.PrevHash); err != nil {
		t.Fatal(err)
	}
	rec.Time = rec.Time.UTC()
	rec.Hash = hashRecord(rec)
	if _, err := db.Exec(`UPDATE audit_chain SET subject = $1, hash = $2 WHERE tenant = 'acme' AND seq = 3`, rec.Subject, rec.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), "rewritten") {
		t.Fatalf("a chain rewritten under its anchor: %v, want it reported", err)
	}
}

// Retention is not tampering: a chain pruned through its anchored record, or past it, still
// verifies. A checkpoint that claims the anchored record with another hash does not.
func TestRetentionThroughAnAnchorIsNotTampering(t *testing.T) {
	_, db := pgLog(t)
	ctx := context.Background()
	// Written two hours ago, anchored now, pruned an hour back: the anchor stays, as it
	// always outlives the records it names.
	old := func() *PGLog {
		l := openLog(t, db)
		l.now = func() time.Time { return time.Now().Add(-2 * time.Hour) }
		return l
	}
	l := old()
	for i := 0; i < 3; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)
	if _, err := openLog(t, db).Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	prune := func() {
		t.Helper()
		pruner := openLog(t, db)
		if _, err := pruner.PruneBefore(ctx, time.Now().Add(-time.Hour)); err != nil {
			t.Fatalf("prune: %v", err)
		}
		settled(t, pruner)
	}

	prune() // through record 3, the one anchored
	if _, err := VerifyPG(ctx, db); err != nil {
		t.Fatalf("a chain pruned through its anchored record: %v", err)
	}
	var honest string
	if err := db.QueryRow(`SELECT pruned_through_hash FROM audit_chain_checkpoint WHERE tenant = 'acme'`).Scan(&honest); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE audit_chain_checkpoint SET pruned_through_hash = 'forged' WHERE tenant = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), "an anchor names") {
		t.Fatalf("a checkpoint claiming the anchored record with another hash: %v, want it reported", err)
	}
	if _, err := db.Exec(`UPDATE audit_chain_checkpoint SET pruned_through_hash = $1 WHERE tenant = 'acme'`, honest); err != nil {
		t.Fatal(err)
	}

	l = old()
	for i := 0; i < 2; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
	}
	settled(t, l)
	prune() // through record 5, past the one anchored
	if _, err := VerifyPG(ctx, db); err != nil {
		t.Fatalf("a chain pruned past its anchored record: %v", err)
	}
}

// A tenant's chain verifies on its own, with the system chain whose anchors say where it
// ends: another tenant's broken chain fails that tenant's verification, not this one's.
func TestOneTenantsChainVerifiesOnItsOwn(t *testing.T) {
	l, db := pgLog(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		l.Record(ctx, "api", "alice", "admin", "acme", nil)
		l.Record(ctx, "api", "bob", "admin", "globex", nil)
	}
	appendLegacy(t, db, time.Now(), "carol", "acme")
	settled(t, l)
	if _, err := openLog(t, db).Anchor(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE audit_chain SET subject = 'eve' WHERE tenant = 'globex' AND seq = 1`); err != nil {
		t.Fatal(err)
	}

	reports, err := VerifyChainsPG(ctx, db, []string{"acme"})
	if err != nil {
		t.Fatalf("acme's chain: %v", err)
	}
	if got, want := chainSizes(reports), map[string]int{"": 1, "acme": 2}; !maps.Equal(got, want) {
		t.Fatalf("verified %v, want acme's chain and the system chain alone", got)
	}
	if _, err := VerifyPG(ctx, db); err == nil || !strings.Contains(err.Error(), `chain "globex"`) {
		t.Fatalf("every chain: %v, want globex's reported", err)
	}
}
