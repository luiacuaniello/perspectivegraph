package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
)

// testSchema keeps this package's audit tables out of everyone else's way. The governance
// stores' own Postgres tests share this database and `go test ./...` runs the packages in
// parallel, so the tables below must not be the ones they are reading - one test here
// renames audit_log to prove a missing chain is not reported as tampering, and in the
// shared schema that briefly made the table vanish underneath another package's test.
const testSchema = "verifyaudit_test"

// govDB is the governance database the Postgres-backed tests need. Same env var and same
// skip as internal/audit's own suite, so these run in the AGE-integration CI job and stay
// out of the way of a laptop with no database. It returns a DSN scoped to testSchema,
// which is what the subcommand under test reads through POSTGRES_DSN.
func govDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_MIGRATE_DSN")
	if dsn == "" {
		dsn = "postgres://pg:pg@localhost:5433/pgtest?sslmode=disable"
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("no test database (%v)", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		_ = admin.Close()
		t.Skipf("no test database at %s (%v)", dsn, err)
	}
	t.Cleanup(func() { _ = admin.Close() })

	// Each test starts from an empty schema of its own, so nothing leaks between tests
	// here either - including the retention checkpoint, which declares where the chain
	// starts and would make a fresh chain look truncated.
	if _, err := admin.Exec(`DROP SCHEMA IF EXISTS ` + testSchema + ` CASCADE`); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + testSchema); err != nil {
		t.Fatalf("reset: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(`DROP SCHEMA IF EXISTS ` + testSchema + ` CASCADE`) })

	scoped := withSearchPath(t, dsn, testSchema)
	db, err := sql.Open("postgres", scoped)
	if err != nil {
		t.Fatalf("scoped pool: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var current string
	if err := db.QueryRow(`SELECT current_schema()`).Scan(&current); err != nil {
		t.Fatalf("scoped pool: %v", err)
	}
	if current != testSchema {
		t.Fatalf("scoped pool landed in schema %q - it would migrate the shared one", current)
	}
	if _, err := pgmigrate.Apply(context.Background(), db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db, scoped
}

// withSearchPath returns dsn with the connection pinned to schemas, in whichever of the
// two DSN forms the caller used.
func withSearchPath(t *testing.T, dsn, schemas string) string {
	t.Helper()
	opt := "-c search_path=" + schemas
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return dsn + " options='" + opt + "'"
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	q := u.Query()
	q.Set("options", opt)
	u.RawQuery = q.Encode()
	return u.String()
}

// recordPG appends n records and drains the queue. PGLog appends asynchronously, so a
// test that verified without closing would read a chain still being written and fail on
// timing rather than on behaviour.
func recordPG(t *testing.T, db *sql.DB, n int) {
	t.Helper()
	log, err := audit.OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		log.Record(context.Background(), "view.attack_paths", "token:abc123", "viewer", "acme", map[string]any{"n": i})
	}
	if err := log.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// The whole point of the subcommand: under GOVERNANCE_BACKEND=postgres the chain is in
// the database, and until this existed the documented verification could not reach it.
func TestVerifyAuditReadsThePostgresChain(t *testing.T) {
	db, dsn := govDB(t)
	recordPG(t, db, 3)
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("STORE_ENCRYPTION_KEY", "")

	var out bytes.Buffer
	if err := runVerifyAudit([]string{"-postgres"}, &out); err != nil {
		t.Fatalf("verify: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "audit chain OK: 3 records verified") {
		t.Errorf("got %q, want the 3-record OK line", got)
	}
	if !strings.Contains(got, `tenant "acme": 3 record(s)`) {
		t.Errorf("got %q, want the chain the records are in", got)
	}
}

// One tenant's chain verifies on its own - with the system chain, whose anchors say where
// it ends - and the tenant is spelt as the engine spells it. Another tenant's broken chain
// fails the whole verification, not this one.
func TestVerifyAuditChecksOneTenantsChain(t *testing.T) {
	db, dsn := govDB(t)
	log, err := audit.OpenPG(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"acme", "acme", "globex"} {
		log.Record(context.Background(), "view.graph", "token:abc123", "viewer", tenant, nil)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE audit_chain SET subject = 'eve' WHERE tenant = 'globex'`); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("STORE_ENCRYPTION_KEY", "")

	var out bytes.Buffer
	if err := runVerifyAudit([]string{"-postgres", "-tenant", "ACME"}, &out); err != nil {
		t.Fatalf("acme's chain: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, `tenant "acme": 2 record(s)`) || !strings.Contains(got, "system chain") || strings.Contains(got, "globex") {
		t.Errorf("got %q, want acme's chain and the system chain alone", got)
	}
	if !strings.Contains(got, "legacy chain") {
		t.Errorf("got %q, want it to say where the records before the chains are", got)
	}
	if err := runVerifyAudit([]string{"-postgres"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), `chain "globex"`) {
		t.Errorf("every chain: %v, want globex's reported", err)
	}
	if err := runVerifyAudit([]string{"-tenant", "acme", "audit.log"}, &bytes.Buffer{}); err == nil {
		t.Error("-tenant was accepted for a file, which is one chain")
	}
}

// A verifier that reports OK on a mutilated chain is worse than none, so this asserts the
// command actually reaches VerifyPG rather than merely returning nil.
func TestVerifyAuditReportsPostgresTampering(t *testing.T) {
	db, dsn := govDB(t)
	recordPG(t, db, 4)
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("STORE_ENCRYPTION_KEY", "")

	// Delete a record in the middle: the one after it now points at a hash that is no
	// longer there, which is exactly what a chain exists to make visible.
	if _, err := db.Exec(`DELETE FROM audit_chain WHERE tenant = 'acme' AND seq = 2`); err != nil {
		t.Fatalf("tamper: %v", err)
	}

	var out bytes.Buffer
	err := runVerifyAudit([]string{"-postgres"}, &out)
	if err == nil {
		t.Fatal("a chain with a deleted record verified clean")
	}
	if !strings.Contains(err.Error(), "audit chain INVALID") {
		t.Errorf("got %q, want it to name the chain as invalid", err)
	}
	if out.Len() != 0 {
		t.Errorf("printed %q on a tampered chain - nothing may look like success", out.String())
	}
}

// Pointing at a database the backend never ran against must not read as tampering: a
// mistyped DSN and a forged audit log are opposite problems.
func TestVerifyAuditSeparatesAMissingChainFromATamperedOne(t *testing.T) {
	db, dsn := govDB(t)
	if _, err := db.Exec(`ALTER TABLE audit_log RENAME TO audit_log_hidden`); err != nil {
		t.Fatalf("hide table: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`ALTER TABLE audit_log_hidden RENAME TO audit_log`) })
	t.Setenv("POSTGRES_DSN", dsn)

	err := runVerifyAudit([]string{"-postgres"}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("a database with no audit chain verified clean")
	}
	if strings.Contains(err.Error(), "INVALID") {
		t.Errorf("got %q - a missing chain must not be reported as tampering", err)
	}
	if !strings.Contains(err.Error(), "audit_log") {
		t.Errorf("got %q, want it to name the missing table", err)
	}
}

// The file path is the one operators already use; it must keep working unchanged.
func TestVerifyAuditStillReadsAFileChain(t *testing.T) {
	t.Setenv("STORE_ENCRYPTION_KEY", "")
	path := filepath.Join(t.TempDir(), "audit.log")
	log, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log.Record(context.Background(), "view.graph", "token:abc123", "viewer", "acme", nil)
	log.Record(context.Background(), "export.oscal", "token:abc123", "admin", "acme", nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := runVerifyAudit([]string{path}, &out); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "audit chain OK: 2 records verified") {
		t.Errorf("got %q, want the 2-record OK line", got)
	}
}

// "audit chain OK" is said of records that were read. A file that is not there - a mistyped
// path, a deleted log, or the file of a deployment that keeps its log in the database - and
// an empty one are errors, or a scheduled check would stay green after somebody removed the
// log. Neither is called INVALID: nothing in the chain was found altered.
func TestVerifyAuditRefusesALogThatIsNotThere(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "audti.log")
	for _, tc := range []struct {
		path, backend string
		want          []string
	}{
		{missing, "file", []string{missing, "no such file"}},
		{missing, "postgres", []string{missing, "verify-audit -postgres"}},
		{empty, "file", []string{empty, "no records"}},
		{dir, "file", []string{"could not be checked", "is a directory"}},
	} {
		t.Setenv("GOVERNANCE_BACKEND", tc.backend)
		var out bytes.Buffer
		err := runVerifyAudit([]string{tc.path}, &out)
		if err == nil {
			t.Errorf("%s, GOVERNANCE_BACKEND=%s: accepted, saying %q", tc.path, tc.backend, out.String())
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("GOVERNANCE_BACKEND=%s: got %q, want it to say %q", tc.backend, err, want)
			}
		}
		if strings.Contains(err.Error(), "INVALID") || out.Len() > 0 {
			t.Errorf("GOVERNANCE_BACKEND=%s: got %q and printed %q, want neither a verdict nor a report", tc.backend, err, out.String())
		}
	}
}

// The same for the log in the database: its chains are there from the first start, and hold
// nothing until the first record. Chains that all hold nothing are no log in order.
func TestVerifyAuditRefusesADatabaseWithNoRecords(t *testing.T) {
	var out bytes.Buffer
	err := reportChains(&out, []audit.ChainReport{{Legacy: true}, {}}, nil, false)
	if err == nil || !strings.Contains(err.Error(), "no records") || strings.Contains(err.Error(), "INVALID") || out.Len() > 0 {
		t.Errorf("got %v and printed %q, want an error that says there are no records, and no report", err, out.String())
	}
	if err := reportChains(&out, []audit.ChainReport{{Legacy: true}, {}, {Tenant: "acme", Records: 1}}, nil, false); err != nil {
		t.Errorf("one record in one chain: %v", err)
	}

	// Somebody who asks about one tenant is told of that one: the system chain has records all the
	// same, for a name mistyped too. A chain that retention emptied is there.
	system := audit.ChainReport{Records: 40}
	out.Reset()
	err = reportChains(&out, []audit.ChainReport{system, {Tenant: "acmee"}}, nil, true)
	if err == nil || !strings.Contains(err.Error(), `no records of tenant "acmee"`) || strings.Contains(err.Error(), "INVALID") || out.Len() > 0 {
		t.Errorf("got %v and printed %q, want an error that names the tenant, and no report", err, out.String())
	}
	for _, r := range []audit.ChainReport{{Tenant: "acme", Records: 1}, {Tenant: "acme", Pruned: &audit.Checkpoint{}}} {
		if err := reportChains(&out, []audit.ChainReport{system, r}, nil, true); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}

	// Nor is a chain altered because the connection broke in the middle of it.
	broken := fmt.Errorf("system chain: %w", &audit.NotRead{Err: io.ErrUnexpectedEOF})
	err = reportChains(&out, []audit.ChainReport{{Records: 3}}, broken, false)
	if err == nil || !strings.Contains(err.Error(), "could not be checked") || strings.Contains(err.Error(), "INVALID") {
		t.Errorf("a connection that broke: %v, want an error that says the chain could not be checked", err)
	}
}

// The key comes from where the server takes it, STORE_ENCRYPTION_KEY_FILE included: the
// single-machine recipe hands it over as a file, and without it a sound sealed log would be
// called INVALID. When the key is missing, the answer is about the key.
func TestVerifyAuditReadsTheKeyAsTheServerDoes(t *testing.T) {
	key := strings.Repeat("ab", 32)
	sealer, err := cryptostore.New(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path, keyFile := filepath.Join(dir, "audit.log"), filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(path, audit.WithSealer(sealer))
	if err != nil {
		t.Fatal(err)
	}
	log.Record(context.Background(), "view.graph", "token:abc123", "viewer", "acme", nil)
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STORE_ENCRYPTION_KEY", "")
	for _, tc := range []struct{ file, want string }{
		{keyFile, ""},
		{filepath.Join(dir, "nowhere"), "STORE_ENCRYPTION_KEY_FILE is set to"},
		{"", "set STORE_ENCRYPTION_KEY"},
	} {
		t.Setenv("STORE_ENCRYPTION_KEY_FILE", tc.file)
		var out bytes.Buffer
		err := runVerifyAudit([]string{path}, &out)
		if tc.want == "" {
			if err != nil || !strings.Contains(out.String(), "audit chain OK: 1 records verified") {
				t.Errorf("STORE_ENCRYPTION_KEY_FILE=%s: %v, printed %q; want the log verified", tc.file, err, out.String())
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "INVALID") {
			t.Errorf("STORE_ENCRYPTION_KEY_FILE=%q: %v; want an error that says %q and does not call the chain INVALID", tc.file, err, tc.want)
		}
	}
}

// `verify-audit` with nothing after it used to fall through the dispatch and start the
// server. It must now say what it wanted instead.
func TestVerifyAuditWithNoTargetAsksForOne(t *testing.T) {
	err := runVerifyAudit(nil, &bytes.Buffer{})
	if err == nil {
		t.Fatal("no target was accepted")
	}
	if !strings.Contains(err.Error(), "-postgres") {
		t.Errorf("got %q, want it to name both ways to point the command at a chain", err)
	}
}
