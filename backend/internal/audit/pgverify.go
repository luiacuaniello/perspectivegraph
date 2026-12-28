package audit

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
)

// Checkpoint records how far retention has pruned a chain, and the hash of the last record
// it removed. A chain that has never been pruned has none.
type Checkpoint struct {
	PrunedThroughSeq  int64
	PrunedThroughHash string
	PrunedRecords     int64
	PrunedAt          time.Time
}

// ChainReport is what verifying one chain covered.
type ChainReport struct {
	// Tenant is the tenant whose records the chain holds: "" for the system chain, which
	// holds what belongs to no tenant, and for the legacy chain.
	Tenant string
	// Legacy marks the chain earlier releases wrote every tenant's records to, audit_log.
	// Their replicas may still append to it during a rolling upgrade; nothing else does.
	Legacy bool
	// Records is how many of the chain's records verified.
	Records int
	// Pruned is how far retention has pruned the chain, nil if it never has: "N records
	// verified" means something different when M older ones were deliberately removed.
	Pruned *Checkpoint
}

// NotRead is what kept a verifier from reading a chain to its end: a file that may not be
// opened, a connection that broke. It says nothing of the chain, so it is no sign that a
// record was altered.
type NotRead struct{ Err error }

func (e *NotRead) Error() string { return e.Err.Error() }
func (e *NotRead) Unwrap() error { return e.Err }

// VerifyPG walks every audit chain in the database, as VerifyChainsPG does, and reports how
// many records held.
func VerifyPG(ctx context.Context, db *sql.DB, opts ...Option) (records int, err error) {
	reports, err := VerifyChainsPG(ctx, db, nil, opts...)
	return countRecords(reports), err
}

// VerifyChainsPG walks the audit chains in the database and reports what each covered: the
// legacy chain, the system chain and every tenant's - or, given tenants, those tenants'
// chains and the system chain, whose anchors say where theirs end. It stops at the first
// record that does not hold, and returns the reports of the chains walked until then.
//
// Each record's hash is recomputed from its contents, and every link must point at the
// record before it, which is what makes a deletion inside a chain visible: removing a
// record leaves the next one pointing at a hash that is no longer there.
//
// Retention is the one deletion that is allowed, and it is not taken on trust: a chain is
// expected to start at record 1 unless its checkpoint says a prefix was pruned, in which
// case it must resume exactly where the checkpoint left off, at the hash it recorded. A
// forged checkpoint therefore cannot hide a deletion - it can only move where the chain is
// expected to start, and the survivors still have to link to the hash it names.
//
// What a chain cannot show on its own is that it was cut short, or deleted whole: what is
// left still links up. The anchors in the system chain show that (PGLog.Anchor): every
// chain must still reach the last record an anchor names in it, or have been pruned past it.
func VerifyChainsPG(ctx context.Context, db *sql.DB, tenants []string, opts ...Option) ([]ChainReport, error) {
	sealer := sealerFrom(opts)
	return verifyChains(ctx, db, tenants, func(fields []byte) ([]byte, error) { return openFields(fields, sealer) })
}

// verifyChains is VerifyChainsPG with the opening of each record's fields handed in:
// seal-stores walks the chains with one that also reads the fields written before the key,
// before it seals them.
func verifyChains(ctx context.Context, db *sql.DB, only []string, open func([]byte) ([]byte, error)) ([]ChainReport, error) {
	if db == nil {
		return nil, errors.New("audit: nil database handle")
	}
	// One snapshot for the whole walk. Retention pruning a chain between the read of its
	// checkpoint and the read of its records would otherwise show records missing from a
	// chain nobody touched.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, &NotRead{Err: err}
	}
	defer func() { _ = tx.Rollback() }()

	var reports []ChainReport
	done := func(err error) ([]ChainReport, error) {
		slices.SortFunc(reports, func(a, b ChainReport) int {
			if a.Legacy != b.Legacy {
				if a.Legacy {
					return -1
				}
				return 1
			}
			return strings.Compare(a.Tenant, b.Tenant)
		})
		return reports, err
	}

	chained, err := hasChains(ctx, tx)
	if err != nil {
		return nil, &NotRead{Err: err}
	}
	// The system chain first: its anchors say where every other chain must reach.
	anchors := anchorsRead{chains: map[string]*head{}}
	if chained {
		rep, err := walk(ctx, tx, chainRef{}, open, anchors.read)
		reports = append(reports, rep)
		if err != nil {
			return done(err)
		}
	}
	if only == nil {
		rep, err := walkToAnchor(ctx, tx, chainRef{legacy: true}, open, anchors.legacy)
		reports = append(reports, rep)
		if err != nil {
			return done(err)
		}
	}
	if !chained {
		return done(nil)
	}
	tenants := only
	if tenants == nil {
		if tenants, err = everyChain(ctx, tx, anchors); err != nil {
			return done(fmt.Errorf("list the audit chains: %w", &NotRead{Err: err}))
		}
	}
	for _, tenant := range tenants {
		if tenant == "" {
			continue // the system chain, walked first
		}
		rep, err := walkToAnchor(ctx, tx, chainRef{tenant: tenant}, open, anchors.chains[tenant])
		reports = append(reports, rep)
		if err != nil {
			return done(err)
		}
	}
	return done(nil)
}

// hasChains reports whether the database has the per-tenant chains. One the release that
// brought them has not migrated yet holds the legacy chain alone.
func hasChains(ctx context.Context, q queryer) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT to_regclass('audit_chain') IS NOT NULL`).Scan(&ok)
	return ok, err
}

// countRecords is how many records the reports verified.
func countRecords(reports []ChainReport) int {
	n := 0
	for _, r := range reports {
		n += r.Records
	}
	return n
}

// chainRef names one chain: the legacy one, or a tenant's - "" being the system chain.
type chainRef struct {
	legacy bool
	tenant string
}

func (c chainRef) String() string {
	switch {
	case c.legacy:
		return "legacy chain"
	case c.tenant == "":
		return "system chain"
	}
	return fmt.Sprintf("chain %q", c.tenant)
}

// checkpoint reads how far retention has pruned the chain, nil if it never has.
func (c chainRef) checkpoint(ctx context.Context, q queryer) (*Checkpoint, error) {
	var row *sql.Row
	if c.legacy {
		row = q.QueryRowContext(ctx, `
			SELECT pruned_through_seq, pruned_through_hash, pruned_records, pruned_at
			FROM audit_log_checkpoint`)
	} else {
		row = q.QueryRowContext(ctx, `
			SELECT pruned_through_seq, pruned_through_hash, pruned_records, pruned_at
			FROM audit_chain_checkpoint WHERE tenant = $1`, c.tenant)
	}
	var cp Checkpoint
	err := row.Scan(&cp.PrunedThroughSeq, &cp.PrunedThroughHash, &cp.PrunedRecords, &cp.PrunedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &cp, nil
}

// records reads the chain's records in order.
func (c chainRef) records(ctx context.Context, q queryer) (*sql.Rows, error) {
	if c.legacy {
		return q.QueryContext(ctx, `
			SELECT seq, at, action, subject, role, tenant, fields, prev_hash, hash
			FROM audit_log ORDER BY seq`)
	}
	return q.QueryContext(ctx, `
		SELECT seq, at, action, subject, role, tenant, fields, prev_hash, hash
		FROM audit_chain WHERE tenant = $1 ORDER BY seq`, c.tenant)
}

// walk verifies one chain record by record, and hands each with every record that held.
func walk(ctx context.Context, q queryer, c chainRef, open func([]byte) ([]byte, error), each func(Record) error) (ChainReport, error) {
	rep := ChainReport{Tenant: c.tenant, Legacy: c.legacy}
	cp, err := c.checkpoint(ctx, q)
	if err != nil {
		return rep, fmt.Errorf("%s: read the retention checkpoint: %w", c, &NotRead{Err: err})
	}
	prev := ""
	var expectSeq int64 = 1
	if cp != nil {
		rep.Pruned = cp
		expectSeq = cp.PrunedThroughSeq + 1
		prev = cp.PrunedThroughHash
	}

	rows, err := c.records(ctx, q)
	if err != nil {
		return rep, fmt.Errorf("%s: %w", c, &NotRead{Err: err})
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			rec    Record
			fields []byte
		)
		if err := rows.Scan(&rec.Seq, &rec.Time, &rec.Action, &rec.Subject, &rec.Role,
			&rec.Tenant, &fields, &rec.PrevHash, &rec.Hash); err != nil {
			return rep, fmt.Errorf("%s: %w", c, err)
		}
		// A gap is indistinguishable from a deletion, so it is one.
		if rec.Seq != expectSeq {
			return rep, fmt.Errorf("%s: record %d: sequence jumps to %d - %d record(s) removed",
				c, expectSeq, rec.Seq, rec.Seq-expectSeq)
		}
		if rec.PrevHash != prev {
			return rep, fmt.Errorf("%s: record %d: prev_hash does not match the record before it", c, rec.Seq)
		}

		opened, err := open(fields)
		if err != nil {
			return rep, fmt.Errorf("%s: record %d: %w", c, rec.Seq, err)
		}
		if len(opened) > 0 && string(opened) != "null" {
			if err := json.Unmarshal(opened, &rec.Fields); err != nil {
				return rep, fmt.Errorf("%s: record %d: decode fields: %w", c, rec.Seq, err)
			}
		}

		want := rec.Hash
		rec.Time = rec.Time.UTC()
		if got := hashRecord(rec); got != want {
			return rep, fmt.Errorf("%s: record %d: contents do not match its hash - it was altered", c, rec.Seq)
		}
		if each != nil {
			if err := each(rec); err != nil {
				return rep, fmt.Errorf("%s: record %d: %w", c, rec.Seq, err)
			}
		}
		prev = want
		expectSeq++
		rep.Records++
	}
	if err := rows.Err(); err != nil {
		return rep, fmt.Errorf("%s: %w", c, &NotRead{Err: err})
	}
	return rep, nil
}

// walkToAnchor walks a chain, then checks that it still reaches a - the last record an
// anchor names in it, if one does.
func walkToAnchor(ctx context.Context, q queryer, c chainRef, open func([]byte) ([]byte, error), a *head) (ChainReport, error) {
	var (
		found string // the hash of the anchored record, once walked past
		last  int64  // the last record walked
	)
	rep, err := walk(ctx, q, c, open, func(rec Record) error {
		if a != nil && rec.Seq == a.seq {
			found = rec.Hash
		}
		last = rec.Seq
		return nil
	})
	if err != nil || a == nil {
		return rep, err
	}
	return rep, reaches(c, *a, rep.Pruned, found, last)
}

// reaches checks a chain against the last record an anchor names in it: given what retention
// pruned, the hash found at that record (empty if none was) and the last record walked.
func reaches(c chainRef, a head, pruned *Checkpoint, found string, last int64) error {
	switch {
	case pruned != nil && pruned.PrunedThroughSeq > a.seq:
		return nil // retention pruned past it
	case pruned != nil && pruned.PrunedThroughSeq == a.seq:
		if pruned.PrunedThroughHash != a.hash {
			return fmt.Errorf("%s: retention pruned record %d, but not the one an anchor names - the chain was rewritten", c, a.seq)
		}
		return nil
	case found == a.hash:
		return nil
	case found != "":
		return fmt.Errorf("%s: record %d does not match the anchor that names it - the chain was rewritten", c, a.seq)
	case last == 0 && pruned == nil:
		return fmt.Errorf("%s: an anchor names its record %d, and the chain is gone - it was deleted", c, a.seq)
	}
	end := last
	if end == 0 {
		end = pruned.PrunedThroughSeq
	}
	return fmt.Errorf("%s: the chain ends at record %d, before record %d an anchor names - records were cut off its end", c, end, a.seq)
}

// anchorsRead is what the anchors of the system chain say: the last head each names of
// every chain, and of the legacy one.
type anchorsRead struct {
	chains map[string]*head
	legacy *head
}

// read takes in a record of the system chain; only the anchors say anything.
func (a *anchorsRead) read(rec Record) error {
	if rec.Action != anchorAction {
		return nil
	}
	if v, ok := rec.Fields["chains"]; ok {
		list, ok := v.([]any)
		if !ok {
			return errAnchor
		}
		for _, e := range list {
			h, err := headOf(e)
			if err != nil {
				return err
			}
			if h.tenant != "" {
				a.chains[h.tenant] = h
			}
		}
	}
	if v, ok := rec.Fields["legacy"]; ok {
		h, err := headOf(v)
		if err != nil {
			return err
		}
		a.legacy = h
	}
	return nil
}

var errAnchor = errors.New("an anchor that cannot be read")

// headOf reads one head an anchor names: {"tenant", "seq", "hash"}, the tenant absent for
// the legacy chain's.
func headOf(v any) (*head, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errAnchor
	}
	seq, okSeq := m["seq"].(float64)
	hash, okHash := m["hash"].(string)
	tenant, _ := m["tenant"].(string)
	if !okSeq || !okHash || seq < 1 || seq != math.Trunc(seq) {
		return nil, errAnchor
	}
	return &head{tenant: tenant, seq: int64(seq), hash: hash}, nil
}

// everyChain lists the tenants with a chain to walk: records, a retention checkpoint, or
// an anchor naming one - all that is left of a chain deleted whole.
func everyChain(ctx context.Context, q queryer, anchors anchorsRead) ([]string, error) {
	listed := map[string]bool{}
	for tenant := range anchors.chains {
		listed[tenant] = true
	}
	tenants, err := chainTenants(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, tenant := range tenants {
		listed[tenant] = true
	}
	rows, err := q.QueryContext(ctx, `SELECT tenant FROM audit_chain_checkpoint`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return nil, err
		}
		listed[tenant] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	delete(listed, "")
	return slices.Sorted(maps.Keys(listed)), nil
}

func openFields(b []byte, sealer sealerLike) ([]byte, error) {
	if sealer == nil || !sealer.Enabled() {
		if sealedFields(b) {
			return nil, cryptostore.ErrSealed
		}
		return b, nil
	}
	// Fields written before the key are the record's own JSON - an object, or null for a
	// record that had none - and never the string a sealed blob is wrapped in. They get
	// the refusal the file log gives, so that seal-stores is what the operator is pointed
	// at rather than a parse error.
	if !sealedFields(b) {
		return nil, fmt.Errorf("%w (the fields are not a sealed string)", cryptostore.ErrPlaintext)
	}
	var encoded string
	if err := json.Unmarshal(b, &encoded); err != nil {
		return nil, fmt.Errorf("sealed fields are not a JSON string: %w", err)
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("sealed fields are not base64: %w", err)
	}
	return sealer.Open(sealed)
}
