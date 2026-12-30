package history

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lib/pq"
)

// PGStore keeps the temporal state in PostgreSQL, so every replica reads the same
// series.
//
// The problem it solves is the reads, not the writes. The analyzer is leader-gated, so
// only one process ever observes a pass - but a replica that is NOT the leader holds an
// empty in-memory history, and the trend chart is therefore full or blank depending on
// which pod answered the request. From here, every replica sees the same history.
//
// Writes stay best-effort, as they were: history is observability, and an analyzer pass
// must never fail because a trend point could not be recorded. ObservePass alone says so: the
// analyzer tells nobody of a change that is not recorded.
type PGStore struct {
	db          *sql.DB
	now         func() time.Time
	sampleEvery time.Duration
	maxPoints   int
	maxClosed   int

	mu    sync.Mutex
	wrote map[string]time.Time // the date of this process's last write, by tenant, for clock
}

// NewPG builds a Postgres-backed history store, taking the same coalescing window and
// retention as the file store so a deployment that switches backends sees the same
// shaped series rather than a suddenly denser or sparser chart.
func NewPG(db *sql.DB, sampleEvery time.Duration, maxPoints int) (*PGStore, error) {
	if db == nil {
		return nil, errors.New("history: nil database handle")
	}
	if sampleEvery <= 0 {
		sampleEvery = defaultSampleEvery
	}
	if maxPoints <= 0 {
		maxPoints = defaultMaxPoints
	}
	return &PGStore{db: db, now: time.Now, sampleEvery: sampleEvery, maxPoints: maxPoints,
		maxClosed: defaultMaxClosed, wrote: map[string]time.Time{}}, nil
}

func (p *PGStore) Persistent() bool { return p != nil && p.db != nil }

// Shared reports that every replica reads and writes this one store. The analyzer then
// records passes from the leader only: a replica whose view of the graph lags the
// leader's by one write would otherwise resolve and reopen the leader's paths on every
// pass (analyzer.Service.recordsHistory).
func (p *PGStore) Shared() bool { return p != nil && p.db != nil }

// clock is Store.clock: the time that a write is dated by, once what was dated later than now
// is out of the way. What cannot be moved now is moved at the next write.
func (p *PGStore) clock(ctx context.Context, tenant string) time.Time {
	now := p.now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wrote[tenant].Sub(now) > p.sampleEvery {
		before := now.Add(-time.Microsecond)
		for _, q := range []string{
			`UPDATE history_paths SET first_seen = LEAST(first_seen, $2::timestamptz), last_seen = $2::timestamptz,
				decided_at = CASE WHEN decided_at = last_seen THEN $2::timestamptz END
			 WHERE tenant = $1 AND open AND last_seen > $2::timestamptz`,
			`DELETE FROM history_posture WHERE tenant = $1 AND at > $2::timestamptz`,
			`DELETE FROM history_calibration WHERE tenant = $1 AND at > $2::timestamptz`,
		} {
			if _, err := p.db.ExecContext(ctx, q, tenant, before); err != nil {
				slog.Warn("history: the clock was set back, and what is dated later than now could not be corrected; the next write tries again",
					"tenant", tenant, "err", err)
				return now
			}
		}
	}
	p.wrote[tenant] = now
	return now
}

// ObservePass records one analyzer pass: every path listed is upserted, and anything that
// was open and is not in this pass, not even as hidden, is resolved.
//
// It runs in one transaction because a half-recorded pass is worse than an unrecorded
// one - a path marked resolved while its peers were not would contribute a bogus
// resolution to the MTTR, which is a number people plan work against.
func (p *PGStore) ObservePass(tenant string, open []Observation, riskPct float64) error {
	if p == nil || p.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	tenant = tenantKey(tenant)
	now := p.clock(ctx, tenant)

	if err := p.observe(ctx, tenant, open, now); err != nil {
		return err
	}
	if riskPct != RiskLater {
		p.samplePosture(ctx, tenant, PosturePoint{At: now, CriticalPaths: exposure(open), RiskPct: riskPct})
	}
	p.forget(ctx, tenant)
	return nil
}

func (p *PGStore) observe(ctx context.Context, tenant string, open []Observation, now time.Time) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// One statement for the whole pass. It was one round trip per path, inside a five-second
	// write timeout: a pass of a few thousand paths against a database a couple of
	// milliseconds away ran out of time, and the pass went unrecorded - silently, since a
	// history write never fails a pass. A path listed twice is upserted once, with its last
	// copy: ON CONFLICT DO UPDATE refuses to touch one row twice in a statement, and the
	// second of two upserts in a row left the row as the last copy said.
	ids := make([]string, 0, len(open))
	routes := make([]string, 0, len(open))
	scores := make([]float64, 0, len(open))
	legs := make([]string, 0, len(open))
	decided := make([]bool, 0, len(open))
	at := make(map[string]int, len(open))
	var hidden []string
	for _, o := range open {
		if o.Hidden {
			hidden = append(hidden, o.ID)
			continue
		}
		if i, dup := at[o.ID]; dup {
			routes[i], scores[i], legs[i], decided[i] = o.Route, o.Score, o.Legs, o.Decided
			continue
		}
		at[o.ID] = len(ids)
		ids, routes, scores, legs = append(ids, o.ID), append(routes, o.Route), append(scores, o.Score), append(legs, o.Legs)
		decided = append(decided, o.Decided)
	}
	if len(ids) > 0 {
		// A path that was resolved and is back is a REGRESSION, not a continuation:
		// first_seen restarts so "open for" reflects this occurrence rather than the
		// original one months ago, and the reopen is counted. decided_at is last_seen where the
		// path was decided on (selectPaths).
		const q = `
			INSERT INTO history_paths (tenant, id, route, score, legs, decided_at, first_seen, last_seen, open, resolved_at, reopens)
			SELECT $1, u.id, u.route, u.score, u.legs, CASE WHEN u.decided THEN $7::timestamptz END, $7, $7, true, NULL, 0
			FROM unnest($2::text[], $3::text[], $4::double precision[], $5::text[], $6::boolean[]) AS u(id, route, score, legs, decided)
			ON CONFLICT (tenant, id) DO UPDATE SET
				route = EXCLUDED.route,
				score = EXCLUDED.score,
				legs = EXCLUDED.legs,
				decided_at = EXCLUDED.decided_at,
				last_seen = EXCLUDED.last_seen,
				open = true,
				resolved_at = NULL,
				first_seen = CASE WHEN history_paths.open THEN history_paths.first_seen ELSE EXCLUDED.first_seen END,
				reopens = history_paths.reopens + CASE WHEN history_paths.open THEN 0 ELSE 1 END`
		if _, err := tx.ExecContext(ctx, q, tenant, pq.Array(ids), pq.Array(routes), pq.Array(scores), pq.Array(legs), pq.Array(decided), now); err != nil {
			return fmt.Errorf("upsert %d paths: %w", len(ids), err)
		}
	}

	// Anything open last pass and absent now is resolved, which is what feeds MTTR. One that a
	// clock that was ahead opened is not resolved before that.
	const resolve = `
		UPDATE history_paths SET open = false, resolved_at = GREATEST(first_seen, $2::timestamptz), legs = NULL, decided_at = NULL
		WHERE tenant = $1 AND open AND NOT (id = ANY($3))
		RETURNING first_seen, resolved_at`
	done, err := repaired(tx.QueryContext(ctx, resolve, tenant, now, pq.Array(append(ids, hidden...))))
	if err != nil {
		return fmt.Errorf("resolve closed paths: %w", err)
	}
	// Without a repair too: the tenant's row says that a pass of it was recorded (Known).
	const count = `
		INSERT INTO history_repairs (tenant, repairs, seconds) VALUES ($1, $2, $3)
		ON CONFLICT (tenant) DO UPDATE SET
			repairs = history_repairs.repairs + EXCLUDED.repairs,
			seconds = history_repairs.seconds + EXCLUDED.seconds`
	if _, err := tx.ExecContext(ctx, count, tenant, done.Count, done.Seconds); err != nil {
		return fmt.Errorf("count %d repairs: %w", done.Count, err)
	}
	return tx.Commit()
}

// repaired counts the repairs in the rows of a query that returns the first_seen and the
// resolved_at of each.
func repaired(rows *sql.Rows, err error) (done repairs, _ error) {
	if err != nil {
		return done, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var opened, resolved time.Time
		if err := rows.Scan(&opened, &resolved); err != nil {
			return done, err
		}
		done.add(resolved.Sub(opened))
	}
	return done, rows.Err()
}

// forget deletes the closed paths resolved before the last maxClosed of them: what their
// repairs took is in history_repairs. A database that has kept every one of them since long ago
// loses them a part at each pass, so that no pass runs out of time.
func (p *PGStore) forget(ctx context.Context, tenant string) {
	const q = `
		DELETE FROM history_paths WHERE tenant = $1 AND id IN (
			SELECT id FROM history_paths WHERE tenant = $1 AND resolved_at < (
				SELECT min(resolved_at) FROM (
					SELECT resolved_at FROM history_paths
					WHERE tenant = $1 AND resolved_at IS NOT NULL ORDER BY resolved_at DESC LIMIT $2
				) keep
			) LIMIT $2
		)`
	if _, err := p.db.ExecContext(ctx, q, tenant, p.maxClosed); err != nil {
		slog.Warn("history: forgetting the oldest closed paths failed", "tenant", tenant, "err", err)
	}
}

// Open returns the paths recorded as open, by id.
func (p *PGStore) Open(tenant string) ([]PathRecord, error) {
	if p == nil || p.db == nil {
		return nil, nil
	}
	recs, err := p.records(selectPaths+` AND open ORDER BY id`, tenantKey(tenant))
	if err != nil {
		return nil, fmt.Errorf("history: read the open paths: %w", err)
	}
	return recs, nil
}

// Known reports whether a pass of the tenant was ever recorded.
func (p *PGStore) Known(tenant string) (bool, error) {
	if p == nil || p.db == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	var known bool
	err := p.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM history_repairs WHERE tenant = $1)`,
		tenantKey(tenant)).Scan(&known)
	if err != nil {
		return false, fmt.Errorf("history: look for a recorded pass: %w", err)
	}
	return known, nil
}

// SampleTrend records a posture point without touching the path lifecycle, so the
// exposure line stays continuous across passes that change-detection skipped: a steady
// "12 paths for the last hour" is itself information.
func (p *PGStore) SampleTrend(tenant string, criticalPaths int, riskPct float64) {
	if p == nil || p.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	tenant = tenantKey(tenant)
	p.samplePosture(ctx, tenant, PosturePoint{At: p.clock(ctx, tenant), CriticalPaths: criticalPaths, RiskPct: riskPct})
}

// samplePosture appends a point, or refreshes the current one when it is still inside
// the sampling window.
//
// The window is anchored to the LAST point's timestamp rather than moved forward on each
// refresh. Sliding it would mean a busy tenant never appends at all, and the trend would
// be one perpetually-updated point instead of a line.
func (p *PGStore) samplePosture(ctx context.Context, tenant string, pt PosturePoint) {
	var lastAt time.Time
	err := p.db.QueryRowContext(ctx,
		`SELECT at FROM history_posture WHERE tenant = $1 ORDER BY at DESC LIMIT 1`, tenant).Scan(&lastAt)
	switch {
	case err == nil && pt.At.Sub(lastAt.UTC()) < p.sampleEvery:
		if _, uerr := p.db.ExecContext(ctx,
			`UPDATE history_posture SET critical_paths = $3, risk_pct = $4 WHERE tenant = $1 AND at = $2`,
			tenant, lastAt, pt.CriticalPaths, pt.RiskPct); uerr != nil {
			slog.Warn("history: coalescing a trend point failed", "err", uerr)
		}
		return
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		slog.Warn("history: reading the last trend point failed", "err", err)
		return
	}

	if _, err := p.db.ExecContext(ctx,
		`INSERT INTO history_posture (tenant, at, critical_paths, risk_pct) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (tenant, at) DO UPDATE SET critical_paths = EXCLUDED.critical_paths, risk_pct = EXCLUDED.risk_pct`,
		tenant, pt.At, pt.CriticalPaths, pt.RiskPct); err != nil {
		slog.Warn("history: appending a trend point failed", "err", err)
		return
	}
	p.trim(ctx, tenant, seriesPosture)
}

// SampleCalibration records a point of the calibration trend, coalesced like the posture
// one so an operator can watch evidence accumulate without flooding the series.
func (p *PGStore) SampleCalibration(tenant string, brier, ece float64, samples int) {
	if p == nil || p.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), writeTimeout)
	defer cancel()
	tenant = tenantKey(tenant)
	now := p.clock(ctx, tenant)

	var lastAt time.Time
	err := p.db.QueryRowContext(ctx,
		`SELECT at FROM history_calibration WHERE tenant = $1 ORDER BY at DESC LIMIT 1`, tenant).Scan(&lastAt)
	if err == nil && now.Sub(lastAt.UTC()) < p.sampleEvery {
		if _, uerr := p.db.ExecContext(ctx,
			`UPDATE history_calibration SET brier = $3, ece = $4, samples = $5 WHERE tenant = $1 AND at = $2`,
			tenant, lastAt, brier, ece, samples); uerr != nil {
			slog.Warn("history: coalescing a calibration point failed", "err", uerr)
		}
		return
	}
	if _, err := p.db.ExecContext(ctx,
		`INSERT INTO history_calibration (tenant, at, brier, ece, samples) VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (tenant, at) DO NOTHING`, tenant, now, brier, ece, samples); err != nil {
		slog.Warn("history: appending a calibration point failed", "err", err)
		return
	}
	p.trim(ctx, tenant, seriesCalibration)
}

// series names a trimmable table.
//
// It is an enumerated type, and the queries below are whole literals, because the
// alternative - formatting the table name into the statement - builds SQL by string
// concatenation. Every caller today passes a constant, so it is safe today; that safety
// lives in a comment rather than in the compiler, and the first caller to pass a variable
// inherits an injection point in the one tool whose job is to find them. Written this way
// it cannot happen, and the security scanner has nothing to triage.
type series int

const (
	seriesPosture series = iota
	seriesCalibration
)

func (s series) String() string {
	if s == seriesPosture {
		return "history_posture"
	}
	return "history_calibration"
}

// trim keeps a series bounded, so a long-lived tenant's chart does not grow without end.
func (p *PGStore) trim(ctx context.Context, tenant string, s series) {
	const trimPosture = `
		DELETE FROM history_posture WHERE tenant = $1 AND at < (
			SELECT min(at) FROM (
				SELECT at FROM history_posture WHERE tenant = $1 ORDER BY at DESC LIMIT $2
			) keep
		)`
	const trimCalibration = `
		DELETE FROM history_calibration WHERE tenant = $1 AND at < (
			SELECT min(at) FROM (
				SELECT at FROM history_calibration WHERE tenant = $1 ORDER BY at DESC LIMIT $2
			) keep
		)`

	q := trimCalibration
	if s == seriesPosture {
		q = trimPosture
	}
	if _, err := p.db.ExecContext(ctx, q, tenant, p.maxPoints); err != nil {
		slog.Warn("history: trimming a series failed", "table", s.String(), "err", err)
	}
}

// Get returns one path's lifecycle record.
func (p *PGStore) Get(tenant, id string) (PathRecord, bool, error) {
	if p == nil || p.db == nil {
		return PathRecord{}, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()

	rec, err := scanPath(p.db.QueryRowContext(ctx, selectPaths+` AND id = $2`, tenantKey(tenant), id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PathRecord{}, false, nil
		}
		slog.Warn("history: reading a path record failed", "id", id, "err", err)
		return PathRecord{}, false, fmt.Errorf("history: get %s: %w", id, err)
	}
	return rec, true, nil
}

// Trend returns the most recent posture points, oldest first, capped at limit.
func (p *PGStore) Trend(tenant string, limit int) []PosturePoint {
	if p == nil || p.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	if limit <= 0 || limit > p.maxPoints {
		limit = p.maxPoints
	}

	const q = `
		SELECT at, critical_paths, risk_pct FROM (
			SELECT at, critical_paths, risk_pct FROM history_posture
			WHERE tenant = $1 ORDER BY at DESC LIMIT $2
		) recent ORDER BY at ASC`
	rows, err := p.db.QueryContext(ctx, q, tenantKey(tenant), limit)
	if err != nil {
		slog.Warn("history: reading the trend failed", "err", err)
		return nil
	}
	defer func() { _ = rows.Close() }()

	var out []PosturePoint
	for rows.Next() {
		var pt PosturePoint
		if err := rows.Scan(&pt.At, &pt.CriticalPaths, &pt.RiskPct); err != nil {
			slog.Warn("history: reading the trend failed", "err", err)
			return nil
		}
		pt.At = pt.At.UTC()
		out = append(out, pt)
	}
	return out
}

// CalibrationTrend returns the most recent calibration points, oldest first.
func (p *PGStore) CalibrationTrend(tenant string, limit int) []CalibrationSample {
	if p == nil || p.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	if limit <= 0 || limit > p.maxPoints {
		limit = p.maxPoints
	}

	const q = `
		SELECT at, brier, ece, samples FROM (
			SELECT at, brier, ece, samples FROM history_calibration
			WHERE tenant = $1 ORDER BY at DESC LIMIT $2
		) recent ORDER BY at ASC`
	rows, err := p.db.QueryContext(ctx, q, tenantKey(tenant), limit)
	if err != nil {
		slog.Warn("history: reading the calibration trend failed", "err", err)
		return nil
	}
	defer func() { _ = rows.Close() }()

	var out []CalibrationSample
	for rows.Next() {
		var cs CalibrationSample
		if err := rows.Scan(&cs.At, &cs.Brier, &cs.ECE, &cs.Samples); err != nil {
			slog.Warn("history: reading the calibration trend failed", "err", err)
			return nil
		}
		cs.At = cs.At.UTC()
		out = append(out, cs)
	}
	return out
}

// Stats aggregates the MTTR panel.
//
// The aggregate is computed in Go over the tenant's open paths rather than in SQL, and so is
// the time of each repair (repaired), so it runs the SAME arithmetic as the file store. An
// MTTR that shifted when a deployment changed backend would be indistinguishable from the
// team getting faster.
func (p *PGStore) Stats(tenant string) Stats {
	if p == nil || p.db == nil {
		return Stats{}
	}
	open, err := p.Open(tenant)
	if err != nil {
		slog.Warn("history: reading stats failed", "err", err)
		return Stats{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	var done repairs
	err = p.db.QueryRowContext(ctx, `SELECT repairs, seconds FROM history_repairs WHERE tenant = $1`,
		tenantKey(tenant)).Scan(&done.Count, &done.Seconds)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		slog.Warn("history: reading stats failed", "err", err)
		return Stats{}
	}
	return statsOf(open, done)
}

// selectPaths reads a tenant's records as scanPath takes them. One an earlier release wrote
// has no legs, and one that it saw last was not decided on: it moves last_seen alone.
const selectPaths = `
	SELECT tenant, id, route, score, first_seen, last_seen, open, resolved_at, reopens, COALESCE(legs, ''), COALESCE(decided_at = last_seen, false)
	FROM history_paths WHERE tenant = $1`

func (p *PGStore) records(q, tenant string) ([]PathRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()

	rows, err := p.db.QueryContext(ctx, q, tenant)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var recs []PathRecord
	for rows.Next() {
		rec, err := scanPath(rows)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}
	return recs, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanPath(row rowScanner) (PathRecord, error) {
	var (
		rec      PathRecord
		resolved sql.NullTime
	)
	if err := row.Scan(&rec.Tenant, &rec.ID, &rec.Route, &rec.Score,
		&rec.FirstSeen, &rec.LastSeen, &rec.Open, &resolved, &rec.Reopens, &rec.Legs, &rec.Decided); err != nil {
		return PathRecord{}, err
	}
	rec.FirstSeen = rec.FirstSeen.UTC()
	rec.LastSeen = rec.LastSeen.UTC()
	if resolved.Valid {
		r := resolved.Time.UTC()
		rec.ResolvedAt = &r
	}
	return rec, nil
}
