package impact

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
)

// LedgerStore keeps a ledger's state where every replica reads it. The leader saves a
// tenant's after each pass it observes; a replica that starts loads them all.
type LedgerStore interface {
	// LoadLedgers returns every tenant's saved state.
	LoadLedgers(ctx context.Context) (map[string][]byte, error)
	// SaveLedger replaces a tenant's saved state.
	SaveLedger(ctx context.Context, tenant string, state []byte) error
}

// stateFormat versions the saved state. A state of another format is not loaded, and its
// tenant starts from nothing: the commits already in its graph are judged by the
// per-commit rule, as with no store - a route counted that need not be, never one lost.
const stateFormat = 1

// savedLedger is a tenant's ledger as it is saved: the routes of the last pass and the
// commits it carried. Maps marshal with their keys sorted and the commits are sorted, so
// one state is always the same bytes and a save is skipped when nothing changed.
type savedLedger struct {
	Format  int                `json:"format"`
	Routes  map[string]float64 `json:"routes"`
	Commits []savedCommit      `json:"commits"`
}

type savedCommit struct {
	Repo   string                      `json:"repo"`
	Commit string                      `json:"commit"`
	Known  bool                        `json:"known"`
	Routes map[string]savedAttribution `json:"routes,omitempty"`
}

type savedAttribution struct {
	Change Change  `json:"change"`
	Before float64 `json:"before,omitempty"`
}

// WithStore keeps the ledger in s: Restore loads what s holds, RecordPass saves a
// tenant's state to it. Returns the ledger for chaining.
func (l *Ledger) WithStore(s LedgerStore) *Ledger {
	l.store = s
	return l
}

// Restore loads every tenant's saved state and reports how many it loaded. The engine
// calls it once, at startup and before the first pass, on every replica: one that starts -
// a restart, a deploy, a replica added - resumes the ledger where the leader last saved
// it, so the commits already in the graph keep the "before" they arrived against.
//
// A tenant this ledger has already observed keeps what it observed, which is newer. A
// state that does not decode is skipped, and its tenant starts from nothing.
func (l *Ledger) Restore(ctx context.Context) (int, error) {
	if l == nil || l.store == nil {
		return 0, nil
	}
	states, err := l.store.LoadLedgers(ctx)
	if err != nil {
		return 0, fmt.Errorf("impact ledger: load: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	loaded := 0
	for tenant, state := range states {
		if _, observed := l.tenants[tenant]; observed {
			continue
		}
		lt, err := decodeLedger(state)
		if err != nil {
			slog.Warn("impact ledger: a saved state was not loaded - the commits already in the tenant's graph are judged by the per-commit rule",
				"tenant", tenant, "err", err)
			continue
		}
		l.tenants[tenant] = lt
		l.saved[tenant] = sha256.Sum256(state)
		loaded++
	}
	return loaded, nil
}

// RecordPass saves a tenant's state if it changed since it was last saved or loaded. The
// analyzer calls it on the leader once the pass is observed - one writer, as for every
// other side effect of a pass. A failed save leaves the state in memory as it was, and
// the next pass saves it.
//
// The digest it compares with is this process's: after the leadership went to another
// replica and back, a state equal to the one this replica last saved is not saved again,
// over what the other replica saved meanwhile. Both are the same graph's ledger, a pass
// or two apart, and the next change saves this one.
func (l *Ledger) RecordPass(ctx context.Context, tenant string) error {
	if l == nil || l.store == nil {
		return nil
	}
	l.mu.Lock()
	lt := l.tenants[tenant]
	if lt == nil || !lt.watched {
		l.mu.Unlock()
		return nil
	}
	state, err := json.Marshal(lt.saved())
	sum := sha256.Sum256(state)
	unchanged := err == nil && l.saved[tenant] == sum
	l.mu.Unlock()
	if err != nil {
		return fmt.Errorf("impact ledger: encode %s: %w", tenant, err)
	}
	if unchanged {
		return nil
	}
	if err := l.store.SaveLedger(ctx, tenant, state); err != nil {
		return fmt.Errorf("impact ledger: save %s: %w", tenant, err)
	}
	l.mu.Lock()
	l.saved[tenant] = sum
	l.mu.Unlock()
	return nil
}

// saved is the tenant's state as it is saved. Call it with the ledger's lock held.
func (lt *ledgerTenant) saved() savedLedger {
	out := savedLedger{Format: stateFormat, Routes: lt.prev, Commits: make([]savedCommit, 0, len(lt.commits))}
	if out.Routes == nil {
		out.Routes = map[string]float64{}
	}
	for ref, st := range lt.commits {
		c := savedCommit{Repo: ref.slug, Commit: ref.sha, Known: st.known}
		if len(st.routes) > 0 {
			c.Routes = make(map[string]savedAttribution, len(st.routes))
			for k, a := range st.routes {
				c.Routes[k] = savedAttribution{Change: a.change, Before: a.before}
			}
		}
		out.Commits = append(out.Commits, c)
	}
	sort.Slice(out.Commits, func(i, j int) bool {
		a, b := out.Commits[i], out.Commits[j]
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		return a.Commit < b.Commit
	})
	return out
}

// decodeLedger reads a saved state back. It refuses what this build would misread: another
// format, a commit with no repository or sha, a route counted for a reason the ledger never
// gives - Recorded is Judge's answer for a commit with no "before", never a saved one.
func decodeLedger(state []byte) (*ledgerTenant, error) {
	var s savedLedger
	if err := json.Unmarshal(state, &s); err != nil {
		return nil, err
	}
	if s.Format != stateFormat {
		return nil, fmt.Errorf("state format %d, this build reads %d", s.Format, stateFormat)
	}
	lt := &ledgerTenant{watched: true, prev: s.Routes, commits: make(map[commitRef]*commitState, len(s.Commits))}
	if lt.prev == nil {
		lt.prev = map[string]float64{}
	}
	for _, c := range s.Commits {
		if c.Repo == "" || c.Commit == "" {
			return nil, errors.New("a commit with no repository or no sha")
		}
		st := &commitState{known: c.Known, routes: make(map[string]attribution, len(c.Routes))}
		for k, a := range c.Routes {
			switch a.Change {
			case Introduced, Worsened, Later:
			default:
				return nil, fmt.Errorf("commit %s: a route counted as %q", c.Commit, a.Change)
			}
			st.routes[k] = attribution{change: a.Change, before: a.Before}
		}
		lt.commits[commitRef{c.Repo, c.Commit}] = st
	}
	return lt, nil
}

// PGStore keeps the ledgers in the governance database, a row per tenant (impact_ledger).
type PGStore struct{ db *sql.DB }

// NewPGStore returns a store over db, whose schema pgmigrate.Apply has brought up to date.
func NewPGStore(db *sql.DB) *PGStore { return &PGStore{db: db} }

// LoadLedgers implements LedgerStore.
func (s *PGStore) LoadLedgers(ctx context.Context) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant, state FROM impact_ledger`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]byte{}
	for rows.Next() {
		var tenant, state string
		if err := rows.Scan(&tenant, &state); err != nil {
			return nil, err
		}
		out[tenant] = []byte(state)
	}
	return out, rows.Err()
}

// SaveLedger implements LedgerStore.
func (s *PGStore) SaveLedger(ctx context.Context, tenant string, state []byte) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO impact_ledger (tenant, state, saved_at) VALUES ($1, $2, now())
		ON CONFLICT (tenant) DO UPDATE SET state = EXCLUDED.state, saved_at = EXCLUDED.saved_at`,
		tenant, string(state))
	return err
}
