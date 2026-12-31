package validation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq"
)

// PGStore keeps red-team and BAS verdicts in PostgreSQL.
//
// These are the records every calibration number is computed from, which is why this one
// matters more than the others. On the file backend they live in an append-only log that
// one process owns and periodically compacts; a second replica writing the same file
// would interleave events into it and the compaction would then resolve them in an order
// neither process chose. What comes out is not a corrupted file - it is a plausible one
// with the wrong evidence in it, and every Brier score and reliability diagram computed
// afterwards is quietly wrong with nothing to indicate it.
//
// The calibration arithmetic itself is NOT reimplemented here. Metrics and Calibration
// read the records and hand them to the same functions the file backend uses, so a
// deployment that changes backend cannot see its accuracy numbers move.
type PGStore struct {
	db    *sql.DB
	now   func() time.Time
	newID func() string
}

// NewPG builds a Postgres-backed verdict store.
func NewPG(db *sql.DB) (*PGStore, error) {
	if db == nil {
		return nil, errors.New("validation: nil database handle")
	}
	return &PGStore{db: db, now: time.Now, newID: newRecordID}, nil
}

func (p *PGStore) Persistent() bool { return p != nil && p.db != nil }

// Put records a verdict. Evidence is append-only in spirit: a verdict is an observation
// somebody made at a point in time, so re-recording the same id replaces it rather than
// creating a second copy of the same test. A later test of the same thing is a row of its
// own, and the earlier one stays as history: InForce leaves it out of every figure.
func (p *PGStore) Put(ctx context.Context, r Record) (Record, error) {
	if p == nil || p.db == nil {
		return Record{}, errors.New("validation: store not configured")
	}
	r, err := normalize(r, p.now, p.newID)
	if err != nil {
		return Record{}, err
	}

	const q = `
		INSERT INTO validations (tenant, id, path_id, outcome, source, evidence, route, tested_at,
			predicted_score, scope, predicted_compromise, hops, correlated_hops, weight_basis, detected,
			predicted_priority, predicted_by, route_names, asset_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		ON CONFLICT (tenant, id) DO UPDATE SET
			path_id = EXCLUDED.path_id, outcome = EXCLUDED.outcome, source = EXCLUDED.source,
			evidence = EXCLUDED.evidence, route = EXCLUDED.route, tested_at = EXCLUDED.tested_at,
			predicted_score = EXCLUDED.predicted_score, scope = EXCLUDED.scope,
			predicted_compromise = EXCLUDED.predicted_compromise, hops = EXCLUDED.hops,
			correlated_hops = EXCLUDED.correlated_hops, weight_basis = EXCLUDED.weight_basis,
			detected = EXCLUDED.detected, predicted_priority = EXCLUDED.predicted_priority,
			predicted_by = EXCLUDED.predicted_by, route_names = EXCLUDED.route_names,
			asset_id = EXCLUDED.asset_id`
	names, err := namesArg(r.RouteNames)
	if err != nil {
		return Record{}, fmt.Errorf("validation: put %s: %w", r.ID, err)
	}
	if _, err := p.db.ExecContext(ctx, q,
		r.Tenant, r.ID, r.PathID, string(r.Outcome), r.Source, r.Evidence, r.Route, r.TestedAt,
		r.PredictedScore, string(r.Scope), r.PredictedCompromise, r.Hops, r.CorrelatedHops,
		r.WeightBasis, detectedArg(r.Detected), priorityArg(r.PredictedPriority),
		sql.NullString{String: r.PredictedBy, Valid: r.PredictedBy != ""}, names,
		sql.NullString{String: r.AssetID, Valid: r.AssetID != ""}); err != nil {
		return Record{}, fmt.Errorf("validation: put %s: %w", r.ID, err)
	}
	return r, nil
}

// Delete removes a verdict. Deleting evidence is a real act - it changes what the
// calibration is computed from - so an absent record is reported rather than shrugged
// off: the caller asked to remove something and should know it was not there.
func (p *PGStore) Delete(ctx context.Context, tenant, id string) error {
	if p == nil || p.db == nil {
		return errors.New("validation: store not configured")
	}
	res, err := p.db.ExecContext(ctx,
		`DELETE FROM validations WHERE tenant = $1 AND id = $2`, tenantKey(tenant), id)
	if err != nil {
		return fmt.Errorf("validation: delete %s: %w", id, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

// Get returns the most recent verdict on a path, if the path itself was tested: the query
// asks for what testsRoute does.
func (p *PGStore) Get(ctx context.Context, tenant, pathID string) (Record, bool, error) {
	if p == nil || p.db == nil {
		return Record{}, false, errors.New("validation: store not configured")
	}
	const q = selectCols + `
		FROM validations WHERE tenant = $1 AND path_id = $2 AND outcome <> 'missed'
			AND scope IN ('', 'path')
			AND (outcome <> 'refuted' OR predicted_by IS DISTINCT FROM 'sender')
		ORDER BY tested_at DESC, id LIMIT 1`
	r, err := scanRecord(p.db.QueryRowContext(ctx, q, tenantKey(tenant), pathID))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Record{}, false, nil
	case err != nil:
		return Record{}, false, fmt.Errorf("validation: get %s: %w", pathID, err)
	}
	return r, true, nil
}

// List returns a tenant's verdicts, newest first.
func (p *PGStore) List(ctx context.Context, tenant string) ([]Record, error) {
	if p == nil || p.db == nil {
		return nil, errors.New("validation: store not configured")
	}
	return p.records(ctx, tenant)
}

// Mark reads one short row, however many verdicts there are: how many, a sum over their ids and one
// over their times. The first sum moves where one was deleted and another recorded in between, the
// second where one was written again under its id.
func (p *PGStore) Mark(ctx context.Context, tenant string) (string, error) {
	if p == nil || p.db == nil {
		return "", errors.New("validation: store not configured")
	}
	var (
		n          int64
		ids, times sql.NullString
	)
	const q = `
		SELECT count(*), sum(hashtext(id)), sum((extract(epoch FROM tested_at) * 1000000)::bigint)
		FROM validations WHERE tenant = $1`
	if err := p.db.QueryRowContext(ctx, q, tenantKey(tenant)).Scan(&n, &ids, &times); err != nil {
		return "", fmt.Errorf("validation: mark of %s: %w", tenant, err)
	}
	if n == 0 {
		return "", nil
	}
	return fmt.Sprintf("%d %s %s", n, ids.String, times.String), nil
}

// Metrics reports precision/recall over the recorded verdicts.
func (p *PGStore) Metrics(ctx context.Context, tenant string) (Metrics, error) {
	recs, err := p.records(ctx, tenant)
	if err != nil {
		return Metrics{}, err
	}
	return metricsOf(recs), nil
}

// Calibration reports the reliability of the engine's own scores.
//
// The arithmetic is the file backend's, run over the rows read here. Reimplementing it
// would let two deployments disagree about how well the engine is calibrated purely
// because of where they store their evidence.
func (p *PGStore) Calibration(ctx context.Context, tenant string) (Calibration, error) {
	recs, err := p.records(ctx, tenant)
	if err != nil {
		return Calibration{Bins: emptyBins(), Verdict: "insufficient-data"}, err
	}
	return calibrationOf(recs, true), nil
}

func (p *PGStore) records(ctx context.Context, tenant string) ([]Record, error) {
	// Ties broken on id, matching the file backend: without it the order among verdicts
	// recorded in the same instant is whatever the plan produces, and the calibration
	// sums computed from it move in their last bits.
	const q = selectCols + ` FROM validations WHERE tenant = $1 ORDER BY tested_at DESC, id`
	rows, err := p.db.QueryContext(ctx, q, tenantKey(tenant))
	if err != nil {
		return nil, fmt.Errorf("validation: read %s: %w", tenant, err)
	}
	defer func() { _ = rows.Close() }()

	var out []Record
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("validation: read %s: %w", tenant, err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

const selectCols = `
	SELECT tenant, id, path_id, outcome, source, evidence, route, tested_at,
	       predicted_score, scope, predicted_compromise, hops, correlated_hops,
	       weight_basis, detected, predicted_priority, predicted_by, route_names, asset_id`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	var (
		r        Record
		outcome  string
		scope    string
		detected sql.NullBool
		priority sql.NullFloat64
		by       sql.NullString
		names    sql.NullString
		asset    sql.NullString
	)
	if err := row.Scan(&r.Tenant, &r.ID, &r.PathID, &outcome, &r.Source, &r.Evidence, &r.Route,
		&r.TestedAt, &r.PredictedScore, &scope, &r.PredictedCompromise, &r.Hops,
		&r.CorrelatedHops, &r.WeightBasis, &detected, &priority, &by, &names, &asset); err != nil {
		return Record{}, err
	}
	r.Outcome = Outcome(outcome)
	r.Scope = Scope(scope)
	r.TestedAt = r.TestedAt.UTC()
	// NULL stays nil: "not recorded" and "recorded as not detected" are different
	// claims, and the detection diagnostics distinguish them.
	if detected.Valid {
		d := detected.Bool
		r.Detected = &d
	}
	// Same distinction for Priority: NULL is "not captured", and 0.0 is a real priority.
	if priority.Valid {
		v := priority.Float64
		r.PredictedPriority = &v
	}
	r.PredictedBy, r.AssetID = by.String, asset.String
	if names.Valid {
		if err := json.Unmarshal([]byte(names.String), &r.RouteNames); err != nil {
			return Record{}, fmt.Errorf("names of the route of %s: %w", r.ID, err)
		}
	}
	return r, nil
}

// namesArg is a route's names as the column holds them: a JSON list, or NULL for none.
func namesArg(names []string) (any, error) {
	if len(names) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(names)
	return string(b), err
}

func priorityArg(p *float64) any {
	if p == nil {
		return nil
	}
	return *p
}

func detectedArg(d *bool) any {
	if d == nil {
		return nil
	}
	return *d
}
