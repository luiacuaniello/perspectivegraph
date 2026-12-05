package analyzer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// PGPassStore keeps the shared passes in the governance database, a row per pass
// (analysis_passes).
type PGPassStore struct{ db *sql.DB }

// NewPGPassStore returns a store over db, whose schema pgmigrate.Apply has brought up to
// date.
func NewPGPassStore(db *sql.DB) *PGPassStore { return &PGPassStore{db: db} }

// SaveGate implements PassStore. The number and the check that no saved pass read the graph
// later are one statement: two writers of one tenant - the holder, and one that lost the
// lease during its pass - cannot both take the same number, and the later never goes under
// the earlier.
func (s *PGPassStore) SaveGate(ctx context.Context, tenant string, p SavedPass) (int64, error) {
	var seq int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO analysis_passes (tenant, seq, graph_version, analyzed_at, gate)
		SELECT $1, COALESCE(max(seq), 0) + 1, $2, $3, $4
		  FROM analysis_passes WHERE tenant = $1
		HAVING COALESCE(max(analyzed_at), '-infinity') <= $3
		RETURNING seq`, tenant, p.GraphVersion, p.AnalyzedAt, p.Gate).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("save pass of %s: %w", tenant, err)
	}
	return seq, nil
}

// Complete implements PassStore.
func (s *PGPassStore) Complete(ctx context.Context, tenant string, seq int64, rest []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE analysis_passes SET rest = $3 WHERE tenant = $1 AND seq = $2`, tenant, seq, rest)
	if err != nil {
		return fmt.Errorf("complete pass %d of %s: %w", seq, tenant, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return nil // gone: a later pass completed first, and dropped it
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM analysis_passes WHERE tenant = $1 AND seq < $2`, tenant, seq); err != nil {
		return fmt.Errorf("drop the passes of %s before %d: %w", tenant, seq, err)
	}
	return tx.Commit()
}

// Heads implements PassStore.
func (s *PGPassStore) Heads(ctx context.Context) (map[string]PassHeads, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT tenant, max(seq), COALESCE(max(seq) FILTER (WHERE rest IS NOT NULL), 0)
		  FROM analysis_passes GROUP BY tenant`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]PassHeads{}
	for rows.Next() {
		var tenant string
		var h PassHeads
		if err := rows.Scan(&tenant, &h.Gate, &h.Complete); err != nil {
			return nil, err
		}
		out[tenant] = h
	}
	return out, rows.Err()
}

// Load implements PassStore.
func (s *PGPassStore) Load(ctx context.Context, tenant string, seq int64, gate bool) (SavedPass, bool, error) {
	p := SavedPass{Seq: seq}
	query := `SELECT graph_version, analyzed_at, rest, NULL::bytea FROM analysis_passes WHERE tenant = $1 AND seq = $2`
	if gate {
		query = `SELECT graph_version, analyzed_at, rest, gate FROM analysis_passes WHERE tenant = $1 AND seq = $2`
	}
	err := s.db.QueryRowContext(ctx, query, tenant, seq).Scan(&p.GraphVersion, &p.AnalyzedAt, &p.Rest, &p.Gate)
	if errors.Is(err, sql.ErrNoRows) {
		return SavedPass{}, false, nil
	}
	if err != nil {
		return SavedPass{}, false, fmt.Errorf("load pass %d of %s: %w", seq, tenant, err)
	}
	return p, true, nil
}
