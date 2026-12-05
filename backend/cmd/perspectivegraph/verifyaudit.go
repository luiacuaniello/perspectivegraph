package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// runVerifyAudit re-walks the tamper-evident audit log and reports how many records held,
// failing at the first one that does not. A file is one chain; the database holds a chain
// per tenant, and the check walks each of them, or with -tenant one.
//
// The log lives in one of two places, and the check has to follow it there. Under
// GOVERNANCE_BACKEND=postgres the backend writes the log to the database instead of to
// AUDIT_LOG_PATH - that is what lets replicas exceed 1 - and a file-only verifier left
// exactly that deployment with no way to run the check the threat model names as its
// non-repudiation control. The control existed; the way to exercise it did not.
//
// The database is addressed through the environment (POSTGRES_DSN, or the discrete
// POSTGRES_* keys, read exactly as the server reads them, `_FILE` variants included)
// rather than through a flag, because a DSN carries a password and an argument is
// visible to every process on the host.
func runVerifyAudit(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	postgres := fs.Bool("postgres", false,
		"verify the chains in the governance database (addressed by POSTGRES_DSN / POSTGRES_*) instead of a file")
	only := fs.String("tenant", "",
		"with -postgres, verify only this tenant's chain - and the system chain, whose anchors say where it ends")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *only != "" && !*postgres {
		return errors.New("verify-audit: -tenant needs -postgres: a file-backed log is one chain")
	}

	sealer, err := cryptostore.New(os.Getenv("STORE_ENCRYPTION_KEY"))
	if err != nil {
		return fmt.Errorf("verify-audit: %w", err)
	}

	if !*postgres {
		if fs.NArg() == 0 {
			return errors.New("verify-audit: need a log file path, or -postgres to read the chain from the governance database")
		}
		records, invalid := audit.Verify(fs.Arg(0), audit.WithSealer(sealer))
		if invalid != nil {
			return fmt.Errorf("audit chain INVALID after %d records: %w", records, invalid)
		}
		fmt.Fprintf(out, "audit chain OK: %d records verified\n", records)
		return nil
	}

	db, err := openGovernanceDB("verify-audit")
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	// Every chain, one row at a time, over a network: generous but bounded, so a wedged
	// connection ends as an error rather than a command that never returns.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var tenants []string
	if *only != "" {
		// As the engine spells it: the chains are keyed by the tenant's one spelling.
		tenants = []string{tenant.Normalize(*only)}
	}
	reports, invalid := audit.VerifyChainsPG(ctx, db, tenants, audit.WithSealer(sealer))
	records := 0
	for _, r := range reports {
		records += r.Records
	}
	if invalid != nil {
		return fmt.Errorf("audit chain INVALID after %d records: %w", records, invalid)
	}

	fmt.Fprintf(out, "audit chain OK: %d records verified, in %d chain(s)\n", records, len(reports))
	// Say what the verification actually covered, chain by chain. "N records verified"
	// reads as "the whole log", and under a retention policy it is not - the operator should
	// learn that here rather than from a compliance question later.
	for _, r := range reports {
		fmt.Fprintf(out, "  %s: %d record(s)%s\n", chainName(r), r.Records, prunedNote(r.Pruned))
	}
	if *only != "" {
		fmt.Fprintln(out, "  the records written before the chains were per tenant are in the legacy chain: verify-audit -postgres covers it")
	}
	return nil
}

// chainName is how verify-audit names a chain.
func chainName(r audit.ChainReport) string {
	switch {
	case r.Legacy:
		return "legacy chain (every tenant, before the chains were per tenant)"
	case r.Tenant == "":
		return "system chain"
	}
	return fmt.Sprintf("tenant %q", r.Tenant)
}

// prunedNote says what retention has removed from a chain, and so where its verification
// started.
func prunedNote(cp *audit.Checkpoint) string {
	if cp == nil {
		return ""
	}
	return fmt.Sprintf(" - retention: %d older record(s) pruned through seq %d, last on %s - verified from seq %d",
		cp.PrunedRecords, cp.PrunedThroughSeq, cp.PrunedAt.UTC().Format(time.RFC3339), cp.PrunedThroughSeq+1)
}

// openGovernanceDB connects to the database the governance stores use, and refuses early
// if the audit chain is not in it.
//
// Without that check, a DSN pointing at the wrong database - or at one the backend has
// never run against - surfaces as a query failure from the verifier, which the caller
// would then report as "audit chain INVALID". Telling an operator their audit log has
// been tampered with because they mistyped a database name is the one wrong answer this
// command must never give. cmd names the command in the errors (verify-audit,
// seal-stores).
func openGovernanceDB(cmd string) (*sql.DB, error) {
	db, err := sql.Open("postgres", config.Load().PostgresDSN)
	if err != nil {
		return nil, fmt.Errorf("%s: open the governance database: %w", cmd, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: reach the governance database: %w", cmd, err)
	}

	var table sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('audit_log')::text`).Scan(&table); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: look for the audit chain: %w", cmd, err)
	}
	if !table.Valid {
		_ = db.Close()
		return nil, errors.New(cmd + ": this database has no audit_log table - check POSTGRES_DSN, or the backend has never run against it with GOVERNANCE_BACKEND=postgres")
	}
	return db, nil
}
