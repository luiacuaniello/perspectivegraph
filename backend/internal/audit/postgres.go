package audit

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/reqid"
)

// chainLockClass namespaces the lock an append takes on its chain: the two-key form of the
// advisory lock, keyed by hashtext(tenant), so an append waits for the appends to its own
// chain and no other. Transaction-scoped, so it is released by COMMIT or ROLLBACK - a
// replica that dies mid-append cannot wedge a chain for everyone else. The value spells
// "PAUD": neither the graph write lock's class nor one of the leases' (leader.NewLeases).
const chainLockClass = 0x50415544

// legacyLockKey is the lock the legacy chain is appended under: audit_log, one chain for
// every tenant, which replicas of earlier releases still append to during a rolling
// upgrade. Retention takes it to prune that chain.
const legacyLockKey int64 = 8_040_192_255_102

// anchorAction is the system chain's record of where the other chains end (PGLog.Anchor).
const anchorAction = "audit.anchor"

// PGLog is the tamper-evident audit log, in PostgreSQL: a hash chain per tenant, and one
// for the system - what belongs to no tenant, such as a denied credential, an alert or the
// retention.
//
// A hash chain is only evidence if each record's predecessor is settled before the next
// one is written. Two replicas appending to one chain at once would both read the same
// tail, both claim it as prev_hash, and fork the chain - after which verification reports
// tampering on a log nobody touched. That failure is worse than having no audit log: it
// destroys trust in the one control whose whole job is to be trustworthy.
//
// So an append takes a transaction-scoped advisory lock on its chain, reads the chain's
// tail, and writes inside that same transaction. The lock is the chain's, not the log's:
// one tenant's appends do not queue behind another's. They still run through a queue and
// a single writer per replica rather than inline on the request that caused them - see the
// queue field for why that matters more than it looks.
//
// A tenant's trail is what gets asked for, checked and kept, so it is a chain of its own:
// it verifies without walking every other tenant's, and since a record's tenant is part of
// its hash, a record moved into another tenant's chain no longer verifies.
type PGLog struct {
	db     *sql.DB
	sealer sealerLike

	// queue decouples the append from the request that caused it.
	//
	// Record is called synchronously by the auth middleware on every denied request, and
	// every denial goes to one chain, the system's. Appending here takes that chain's lock,
	// so doing it inline would serialise every replica's request path on one lock - and it
	// would do so hardest during a credential-stuffing run, when denials spike. A security
	// tool must not become a denial-of-service amplifier at the exact moment it is under
	// attack.
	//
	// The cost is that a crash can lose what is still queued. That is why a full queue
	// is NOT a silent drop: it is counted and logged at error level, because an audit
	// record that vanishes without trace is worse than one that arrives late.
	queue     chan Record
	done      chan struct{}
	closed    chan struct{}
	closeOnce sync.Once

	// now exists so a test can pin the clock. The platform's clock granularity is
	// load-bearing here (see storedPrecision), and on a host whose clock is already
	// coarse the bug this guards against is invisible.
	now func() time.Time

	// drainTimeout is how long Close waits for the queue to empty: defaultDrainTimeout,
	// except in a test. A test's budget is the test binary's own deadline, not a pod's
	// grace period, and draining a few hundred serial transactions takes whatever the
	// host's load makes it - a fixed 15 s made the suite fail on a busy machine.
	drainTimeout time.Duration

	// anchored is the hash of each chain's head as this log last anchored it, so that an
	// anchor records only the chains that moved since (Anchor). The legacy chain's is
	// apart: its name is no tenant's.
	anchorMu       sync.Mutex
	anchored       map[string]string
	anchoredLegacy string
}

// defaultDrainTimeout bounds how long a graceful shutdown waits for the audit queue. The
// chart leaves Kubernetes' 30 s termination grace period at its default, and the HTTP
// server and the other stores drain inside that same window, so a database that has
// stopped answering must not hold the process until it is killed mid-write.
const defaultDrainTimeout = 15 * time.Second

// storedPrecision is the resolution PostgreSQL keeps in a timestamptz column.
//
// The record's hash covers its timestamp, so the hash MUST be computed over the value
// the database will actually return - not the one Go happened to read from the clock.
// Go's time.Now() carries nanoseconds on Linux; timestamptz keeps microseconds. Hashing
// the untruncated value therefore produced a record that could never re-verify: every
// entry came back reporting "contents do not match its hash - it was altered", on a log
// nobody had touched. A tamper-evident log that cries wolf on every record is worse than
// none, because the one time it is right, nobody is listening.
//
// It was invisible on macOS, whose clock is already microsecond-granular, and it took a
// Linux CI run to surface it.
const storedPrecision = time.Microsecond

// queueDepth bounds the buffer. Deep enough to absorb a burst of denials, shallow enough
// that a database outage surfaces as loud drops within seconds rather than as unbounded
// memory growth.
const queueDepth = 4096

// sealerLike is the encryption hook the file log already has. Sealing is applied to the
// FIELDS only here: the chain columns must stay readable for the database to order and
// verify them, and the fields are where anything sensitive would be.
type sealerLike interface {
	Seal([]byte) ([]byte, error)
	Open([]byte) ([]byte, error)
	Enabled() bool
}

// OpenPG builds a Postgres-backed audit log.
func OpenPG(db *sql.DB, opts ...Option) (*PGLog, error) {
	if db == nil {
		return nil, errors.New("audit: nil database handle")
	}
	l := &PGLog{
		db:           db,
		now:          time.Now,
		sealer:       sealerFrom(opts),
		queue:        make(chan Record, queueDepth),
		done:         make(chan struct{}),
		closed:       make(chan struct{}),
		drainTimeout: defaultDrainTimeout,
		anchored:     map[string]string{},
	}
	// ONE writer per replica. The advisory lock is then almost always uncontended
	// within a process, and contention across replicas is bounded by their count
	// rather than by their request rate.
	go l.drain()
	return l, nil
}

// drain is the single writer. It holds the chain's ordering for this replica and takes
// the cross-replica lock once per record.
//
// The queue is never closed. Closing it would race with Record: a concurrent send on a
// closed channel panics, and doing that on the audit path during shutdown would take the
// process down while recording why it was going down. Shutdown is signalled on its own
// channel instead, after which the drainer empties what is buffered and stops.
func (l *PGLog) drain() {
	defer close(l.done)
	write := func(rec Record) {
		err := l.append(rec)
		if err == nil {
			return
		}
		// A failed append consumes no sequence number, so the chain re-links over the
		// hole and the verifier cannot see that anything is missing. Rather than let a
		// record vanish invisibly, chain a tombstone in its place: the WHAT and WHO
		// survive, the detail is replaced by the reason it could not be stored, and an
		// auditor sees an acknowledged gap instead of a log that lies about being whole.
		tomb := Record{
			Time:    rec.Time,
			Action:  rec.Action,
			Subject: rec.Subject,
			Role:    rec.Role,
			Tenant:  rec.Tenant,
			// Fixed, known-encodable fields: whatever broke the original must not break
			// its tombstone too.
			Fields: map[string]any{"audit_error": "the detail of this event could not be stored"},
		}
		if terr := l.append(tomb); terr != nil {
			// Both failed - the store is unreachable, not the record malformed.
			metrics.AuditWriteFailures.WithLabelValues("postgres", "lost").Inc()
			slog.Error("audit: record NOT written and NOT tombstoned - the trail has a silent gap",
				"action", rec.Action, "subject", rec.Subject, "tenant", rec.Tenant,
				"fields", fmt.Sprint(rec.Fields), "err", err, "tombstone_err", terr)
			return
		}
		metrics.AuditWriteFailures.WithLabelValues("postgres", "tombstoned").Inc()
		slog.Error("audit: record detail could not be stored, a tombstone was chained in its place",
			"action", rec.Action, "subject", rec.Subject, "tenant", rec.Tenant,
			"fields", fmt.Sprint(rec.Fields), "err", err)
	}
	for {
		select {
		case rec := <-l.queue:
			write(rec)
		case <-l.closed:
			// Empty whatever is still buffered before giving up.
			for {
				select {
				case rec := <-l.queue:
					write(rec)
				default:
					return
				}
			}
		}
	}
}

// Record appends one entry, linking it to the previous one.
//
// Failures are logged rather than returned, exactly as the file log does: an audit write
// must never fail the request it is recording, or an attacker could suppress their own
// trail by making the log unwritable.
func (l *PGLog) Record(ctx context.Context, action, subject, role, tenant string, fields map[string]any) {
	if l == nil || l.db == nil {
		return
	}
	// The request id ties an audit entry back to the HTTP call that caused it, which the
	// threat model relies on. The file backend merges it in Record; this backend used to
	// ignore its context entirely and silently lost it.
	if id := reqid.FromContext(ctx); id != "" {
		merged := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			merged[k] = v
		}
		merged["request_id"] = id
		fields = merged
	}
	// Sanitised BEFORE hashing, so the hash covers exactly what the database will store.
	// See storable: an unsanitised NUL made the INSERT fail, and a failed append leaves no
	// gap, so an attacker could delete their own entries and still pass verification.
	rec := Record{
		Time:    l.now().UTC().Truncate(storedPrecision),
		Action:  action,
		Subject: stripNUL(subject),
		Role:    role,
		Tenant:  stripNUL(tenant),
		Fields:  storableFields(fields),
	}
	select {
	case <-l.closed:
		metrics.AuditWriteFailures.WithLabelValues("postgres", "lost").Inc()
		slog.Error("audit: record NOT written, the log is closed", "action", action, "subject", subject)
	case l.queue <- rec:
	default:
		// The queue is full: the database is not keeping up. Refusing loudly beats
		// blocking the request path, and beats dropping in silence.
		metrics.AuditWriteFailures.WithLabelValues("postgres", "lost").Inc()
		slog.Error("audit: queue full, record DROPPED - the audit trail is incomplete",
			"action", action, "subject", subject, "depth", queueDepth)
	}
}

func (l *PGLog) append(rec Record) error {
	// The writer owns its own context: the request that caused this record may be long
	// gone, and its cancellation must not abandon the record of what it did.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := l.appendTo(ctx, rec)
	return err
}

// appendTo chains rec onto the end of its tenant's chain, and returns it as written.
func (l *PGLog) appendTo(ctx context.Context, rec Record) (Record, error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return rec, err
	}
	defer func() { _ = tx.Rollback() }()

	// Serialise on the chain: without this two replicas read the same tail and fork it.
	if err := lockChain(ctx, tx, rec.Tenant); err != nil {
		return rec, err
	}
	var (
		lastSeq  int64
		lastHash string
	)
	err = tx.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_chain WHERE tenant = $1 ORDER BY seq DESC LIMIT 1`, rec.Tenant).
		Scan(&lastSeq, &lastHash)
	if errors.Is(err, sql.ErrNoRows) {
		// An empty chain is not necessarily a new one. Retention may have pruned every
		// record, and then the chain continues from its checkpoint rather than restarting
		// at 1 - restarting would leave the verifier expecting a sequence the chain no
		// longer has, and reporting the honest gap as tampering.
		err = tx.QueryRowContext(ctx,
			`SELECT pruned_through_seq, pruned_through_hash FROM audit_chain_checkpoint WHERE tenant = $1`,
			rec.Tenant).Scan(&lastSeq, &lastHash)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil // a new chain
		}
	}
	if err != nil {
		return rec, fmt.Errorf("read the chain's tail: %w", err)
	}

	// Seq and the chain link are assigned HERE, not when the record was queued: the
	// chain's order is the order it was written in, which is the only order the
	// verifier can check.
	rec.Seq = lastSeq + 1
	rec.PrevHash = lastHash
	// The hash covers the record as the file log hashes it, tenant included, so a log
	// migrated from one backend to the other still verifies.
	rec.Hash = hashRecord(rec)

	raw, err := json.Marshal(rec.Fields)
	if err != nil {
		return rec, fmt.Errorf("encode fields: %w", err)
	}
	stored, err := l.sealFields(raw)
	if err != nil {
		return rec, err
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_chain (tenant, seq, at, action, subject, role, fields, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		rec.Tenant, rec.Seq, rec.Time, rec.Action, rec.Subject, rec.Role, stored,
		rec.PrevHash, rec.Hash); err != nil {
		return rec, fmt.Errorf("append record %d: %w", rec.Seq, err)
	}
	return rec, tx.Commit()
}

// lockChain takes the tenant's chain for the rest of the transaction.
func lockChain(ctx context.Context, tx *sql.Tx, tenant string) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, chainLockClass, tenant); err != nil {
		return fmt.Errorf("lock the audit chain: %w", err)
	}
	return nil
}

// sealFields encrypts the fields blob when a key is configured. The chain columns stay
// in the clear: the database has to order and compare them, and an operator verifying
// the chain must be able to do so without the key.
//
// The ciphertext is base64'd into a JSON string because the column is jsonb, and AES-GCM
// output is arbitrary binary - nonce and tag included. Handing those bytes to jsonb
// directly made EVERY append fail as malformed JSON, so a deployment that set
// STORE_ENCRYPTION_KEY together with the Postgres backend wrote no audit records at all
// and, by the same no-gap property, still verified clean. The file backend already
// base64s its sealed lines; this matches it.
func (l *PGLog) sealFields(raw []byte) ([]byte, error) {
	if l.sealer == nil || !l.sealer.Enabled() {
		return raw, nil
	}
	sealed, err := l.sealer.Seal(raw)
	if err != nil {
		return nil, fmt.Errorf("seal fields: %w", err)
	}
	wrapped, err := json.Marshal(base64.StdEncoding.EncodeToString(sealed))
	if err != nil {
		return nil, fmt.Errorf("wrap sealed fields: %w", err)
	}
	return wrapped, nil
}

// Close stops accepting records and waits for the queue to drain, so a graceful
// shutdown does not discard what is already in flight. The pool itself is owned by the
// caller, which shares it with the other governance stores.
//
// It waits at most drainTimeout. Giving up is logged AND returned: it used to return nil,
// so a caller - a test included - could not tell an abandoned queue from a drained one,
// and the only symptom was a chain that came up short later.
func (l *PGLog) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() { close(l.closed) })
	select {
	case <-l.done:
		return nil
	case <-time.After(l.drainTimeout):
		queued := len(l.queue)
		slog.Error("audit: the queue did not drain before shutdown - records were lost",
			"still_queued", queued, "waited", l.drainTimeout)
		return fmt.Errorf("audit: the queue did not drain within %s - %d record(s) still queued",
			l.drainTimeout, queued)
	}
}

// PruneBefore deletes the records older than cutoff from every chain, the legacy one
// included, moves each chain's retention checkpoint, and reports how many records it
// removed.
//
// It prunes a PREFIX of each chain and nothing else. That restriction is the whole design:
// records leave in the order they arrived, the checkpoint keeps the hash of the last one
// removed, and what survives still verifies link-by-link back to that checkpoint. Deleting
// from the middle would be indistinguishable from an attacker erasing their own entry, so
// it is not offered.
//
// Each chain is pruned under the lock its appends take, so retention cannot run between an
// appender reading the tail and writing its record, and in a transaction of its own, so a
// chain's appends wait for its own prune alone.
func (l *PGLog) PruneBefore(ctx context.Context, cutoff time.Time) (removed int64, err error) {
	if l == nil || l.db == nil {
		return 0, nil
	}
	cutoff = cutoff.UTC()
	var (
		chains []any
		legacy map[string]any
	)
	// The prune is itself an auditable act, recorded in the system chain - after the
	// chains' commits, because Record queues and would otherwise deadlock on the system
	// chain's lock if a transaction here still held it. And recorded even when a chain
	// fails: what the others pruned is gone all the same.
	defer func() {
		if removed == 0 {
			return
		}
		fields := map[string]any{"removed": removed, "cutoff": cutoff.Format(time.RFC3339)}
		if len(chains) > 0 {
			fields["chains"] = chains
		}
		if legacy != nil {
			fields["legacy"] = legacy
		}
		l.Record(ctx, "audit.prune", "retention", "", "", fields)
	}()

	n, through, err := pruneLegacy(ctx, l.db, cutoff)
	if err != nil {
		return removed, fmt.Errorf("prune the legacy chain: %w", err)
	}
	if n > 0 {
		removed += n
		legacy = map[string]any{"removed": n, "through_seq": through}
	}
	tenants, err := chainTenants(ctx, l.db)
	if err != nil {
		return removed, fmt.Errorf("list the audit chains: %w", err)
	}
	for _, tenant := range tenants {
		n, through, err := pruneChain(ctx, l.db, tenant, cutoff)
		if err != nil {
			return removed, fmt.Errorf("prune %s: %w", chainRef{tenant: tenant}, err)
		}
		if n > 0 {
			removed += n
			chains = append(chains, map[string]any{"tenant": tenant, "removed": n, "through_seq": through})
		}
	}
	return removed, nil
}

// pruneChain prunes the prefix of a tenant's chain older than cutoff.
func pruneChain(ctx context.Context, db *sql.DB, tenant string, cutoff time.Time) (removed, through int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockChain(ctx, tx, tenant); err != nil {
		return 0, 0, err
	}

	// The newest record that is old enough to go. Everything at or below its seq leaves,
	// and its hash becomes what the survivors chain back to.
	var throughHash string
	err = tx.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_chain WHERE tenant = $1 AND at < $2 ORDER BY seq DESC LIMIT 1`,
		tenant, cutoff).Scan(&through, &throughHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil // nothing old enough
	}
	if err != nil {
		return 0, 0, fmt.Errorf("find retention cutoff: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM audit_chain WHERE tenant = $1 AND seq <= $2`, tenant, through)
	if err != nil {
		return 0, 0, fmt.Errorf("prune: %w", err)
	}
	if removed, err = res.RowsAffected(); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_chain_checkpoint (tenant, pruned_through_seq, pruned_through_hash, pruned_records, pruned_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (tenant) DO UPDATE SET
			pruned_through_seq  = EXCLUDED.pruned_through_seq,
			pruned_through_hash = EXCLUDED.pruned_through_hash,
			pruned_records      = audit_chain_checkpoint.pruned_records + EXCLUDED.pruned_records,
			pruned_at           = EXCLUDED.pruned_at`,
		tenant, through, throughHash, removed); err != nil {
		return 0, 0, fmt.Errorf("move retention checkpoint: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return removed, through, nil
}

// pruneLegacy prunes the prefix of the legacy chain older than cutoff, under the lock the
// replicas of earlier releases append to it under.
func pruneLegacy(ctx context.Context, db *sql.DB, cutoff time.Time) (removed, through int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, legacyLockKey); err != nil {
		return 0, 0, fmt.Errorf("acquire audit lock: %w", err)
	}

	var throughHash string
	err = tx.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_log WHERE at < $1 ORDER BY seq DESC LIMIT 1`, cutoff).
		Scan(&through, &throughHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil // nothing old enough
	}
	if err != nil {
		return 0, 0, fmt.Errorf("find retention cutoff: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE seq <= $1`, through)
	if err != nil {
		return 0, 0, fmt.Errorf("prune: %w", err)
	}
	if removed, err = res.RowsAffected(); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log_checkpoint (id, pruned_through_seq, pruned_through_hash, pruned_records, pruned_at)
		VALUES (true, $1, $2, $3, now())
		ON CONFLICT (id) DO UPDATE SET
			pruned_through_seq  = EXCLUDED.pruned_through_seq,
			pruned_through_hash = EXCLUDED.pruned_through_hash,
			pruned_records      = audit_log_checkpoint.pruned_records + EXCLUDED.pruned_records,
			pruned_at           = EXCLUDED.pruned_at`,
		through, throughHash, removed); err != nil {
		return 0, 0, fmt.Errorf("move retention checkpoint: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return removed, through, nil
}

// Anchor records in the system chain where the other chains end - the head of every chain
// that moved since the last anchor this log wrote, every chain's at its first - and
// reports how many heads it recorded. It records nothing when no chain moved.
//
// A chain shows that nothing inside it was changed, not that it was cut short or deleted
// whole: what is left of it still links up. The anchors show that. A chain that no longer
// reaches the last record an anchor names fails verification - unless retention pruned it
// past that record, which its checkpoint says.
//
// The anchor is appended now rather than queued, so that its own seq and hash can be
// logged: copied off the database with the application log, they are what a rewrite of the
// database itself cannot follow.
func (l *PGLog) Anchor(ctx context.Context) (heads int, err error) {
	if l == nil || l.db == nil {
		return 0, nil
	}
	l.anchorMu.Lock()
	defer l.anchorMu.Unlock()
	chains, legacy, err := readHeads(ctx, l.db)
	if err != nil {
		return 0, fmt.Errorf("read the chains' heads: %w", err)
	}
	var moved []any
	for _, h := range chains {
		if l.anchored[h.tenant] != h.hash {
			moved = append(moved, map[string]any{"tenant": h.tenant, "seq": h.seq, "hash": h.hash})
		}
	}
	fields := map[string]any{}
	if len(moved) > 0 {
		fields["chains"] = moved
	}
	legacyMoved := legacy != nil && legacy.hash != l.anchoredLegacy
	if legacyMoved {
		fields["legacy"] = map[string]any{"seq": legacy.seq, "hash": legacy.hash}
	}
	if len(fields) == 0 {
		return 0, nil
	}
	rec, err := l.appendTo(ctx, Record{
		Time:    l.now().UTC().Truncate(storedPrecision),
		Action:  anchorAction,
		Subject: "audit",
		Fields:  fields,
	})
	if err != nil {
		return 0, err
	}
	for _, h := range chains {
		l.anchored[h.tenant] = h.hash
	}
	heads = len(moved)
	if legacyMoved {
		l.anchoredLegacy = legacy.hash
		heads++
	}
	slog.Info("audit: chain heads anchored", "heads", heads, "anchor_seq", rec.Seq, "anchor_hash", rec.Hash)
	return heads, nil
}

// chainsCTE lists the tenants that have a chain, with one index probe per chain rather than
// a read of every record, which is what DISTINCT would cost: PostgreSQL has no skip scan.
const chainsCTE = `
	WITH RECURSIVE chains(tenant) AS (
		(SELECT tenant FROM audit_chain ORDER BY tenant LIMIT 1)
		UNION ALL
		SELECT (SELECT c.tenant FROM audit_chain c WHERE c.tenant > chains.tenant ORDER BY c.tenant LIMIT 1)
		FROM chains WHERE chains.tenant IS NOT NULL
	)`

// queryer is a pool or a transaction.
type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// chainTenants lists the tenants that have records in a chain, the system chain's "" first.
func chainTenants(ctx context.Context, q queryer) ([]string, error) {
	rows, err := q.QueryContext(ctx, chainsCTE+` SELECT tenant FROM chains WHERE tenant IS NOT NULL ORDER BY tenant`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var tenants []string
	for rows.Next() {
		var tenant string
		if err := rows.Scan(&tenant); err != nil {
			return nil, err
		}
		tenants = append(tenants, tenant)
	}
	return tenants, rows.Err()
}

// head is where a chain ended: its last record's seq and hash.
type head struct {
	tenant string
	seq    int64
	hash   string
}

// readHeads returns the head of every tenant's chain - the system chain's apart, the one
// the anchors are written to - and the legacy chain's, nil if it has no records.
func readHeads(ctx context.Context, q queryer) (chains []head, legacy *head, err error) {
	rows, err := q.QueryContext(ctx, chainsCTE+`
		SELECT h.tenant, h.seq, h.hash FROM chains
		CROSS JOIN LATERAL (
			SELECT c.tenant, c.seq, c.hash FROM audit_chain c
			WHERE c.tenant = chains.tenant ORDER BY c.seq DESC LIMIT 1
		) h
		WHERE chains.tenant <> ''
		ORDER BY h.tenant`)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var h head
		if err := rows.Scan(&h.tenant, &h.seq, &h.hash); err != nil {
			return nil, nil, err
		}
		chains = append(chains, h)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var h head
	err = q.QueryRowContext(ctx, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&h.seq, &h.hash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return chains, nil, nil
	case err != nil:
		return nil, nil, err
	}
	return chains, &h, nil
}
