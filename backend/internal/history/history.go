// Package history gives PerspectiveGraph a memory: it turns the analyzer's
// point-in-time passes into a time series, so the questions security management
// actually asks have answers - "how long has this path been open?", "what's our
// MTTR?", "is our exposure trending down?", "did that path we fixed come back?".
//
// It records two things per tenant, fed once per (changed) analyzer pass:
//
//   - Per-path lifecycle: first/last seen, open/resolved, and reopen count.
//     first_seen survives restarts (it is persisted), so "open for 5 days" is real.
//   - A posture series: a downsampled (active-paths, risk%) sample over time, the
//     trend a management dashboard plots.
//
// MTTR falls out of the lifecycle: when a path stops appearing it is marked
// resolved, and resolved−first_seen is its time-to-remediate, counted each time that
// happens (repairs). A path that is only hidden - a likelier one joins the same entry and
// asset - has not stopped: the analyzer, which has the graph, says so (Observation.Hidden).
package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/luiacuaniello/perspectivegraph/internal/atomicfile"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
)

// defaults bound the on-disk/in-memory footprint and the trend resolution.
const (
	// defaultSampleEvery coalesces posture samples: at most one point per window,
	// so a fast analyzer interval doesn't flood the series with near-duplicates.
	defaultSampleEvery = time.Minute
	// defaultMaxPoints caps the per-tenant posture ring buffer.
	defaultMaxPoints = 2000
	// defaultMaxClosed is how many closed paths a tenant keeps, the last to be resolved. They
	// tell a path that comes back from a new one. A release gives the paths through an image
	// new ids, so without a limit they pile up for as long as the engine runs.
	defaultMaxClosed = 10000
)

// RiskLater is given for the risk of a pass that is recorded before it is known. The pass adds no
// point to the trend then: SampleTrend does, once it is.
const RiskLater = -1

// Observation is one open attack path seen on a pass.
type Observation struct {
	ID    string
	Route string
	Score float64
	// Legs is what the path is open by, in the analyzer's encoding: what a later pass looks
	// for in the graph to tell a path that is hidden from one that is closed.
	Legs string
	// Hidden is a path recorded as open that the pass does not list and that is open still.
	// Its record stays open, with its age, and is otherwise left as it was.
	Hidden bool
	// Beside is a path listed only because a likelier one between the same two assets is
	// suppressed or refuted. It is recorded like any other.
	Beside bool
	// Decided is a path that is suppressed or refuted itself: the pass listed what is open behind it.
	Decided bool
}

// exposure counts the paths the trend draws: one between two assets, whatever somebody
// decided on it. A decision opens no route and closes none, so it does not move the trend.
func exposure(open []Observation) (n int) {
	for _, o := range open {
		if !o.Hidden && !o.Beside {
			n++
		}
	}
	return n
}

// PathRecord is the lifecycle of one attack path (keyed by its stable id).
type PathRecord struct {
	ID         string     `json:"id"`
	Tenant     string     `json:"tenant"`
	Route      string     `json:"route"`
	Score      float64    `json:"score"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	Open       bool       `json:"open"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	Reopens    int        `json:"reopens"`
	// Legs and Decided are those of the last pass that listed the path, and are kept while it is open.
	// A record an earlier release wrote has neither.
	Legs    string `json:"legs,omitempty"`
	Decided bool   `json:"decided,omitempty"`
}

// PosturePoint is one sample of the exposure trend.
type PosturePoint struct {
	At            time.Time `json:"at"`
	CriticalPaths int       `json:"critical_paths"`
	RiskPct       float64   `json:"risk_pct"` // P(any crown jewel compromised) × 100
}

// CalibrationSample is one point of the calibration trend - the headline calibration
// numbers over time, so an operator can watch the evidence accumulate (and see when a
// calibration program is actually improving the scores).
type CalibrationSample struct {
	At      time.Time `json:"at"`
	Brier   float64   `json:"brier"`
	ECE     float64   `json:"ece"`
	Samples int       `json:"samples"`
}

// repairs counts how often a tenant's paths were resolved, and sums how long they had been
// open each time. The MTTR is made of this and not of the records: a record holds the last
// opening of its path alone, and the oldest closed ones are forgotten.
type repairs struct {
	Count   int     `json:"count"`
	Seconds float64 `json:"seconds"`
}

func (r *repairs) add(open time.Duration) {
	r.Count++
	r.Seconds += open.Seconds()
}

// Stats is the rolled-up temporal summary for a tenant.
type Stats struct {
	OpenPaths       int        // those the last pass listed: a hidden one is not counted
	ResolvedPaths   int        // how often one was resolved: a path that came back counts again
	MTTRSeconds     float64    // mean (resolved−first_seen) over resolved occurrences
	MTTRCount       int        // how many resolutions the MTTR averages over
	OldestOpenSince *time.Time // first_seen of the longest-open path
}

type tenantHistory struct {
	known       bool // a pass was recorded
	paths       map[string]*PathRecord
	repairs     repairs
	posture     []PosturePoint
	calibration []CalibrationSample
	wrote       time.Time // the date of this process's last write, for clock
}

// open returns the open paths, by id.
func (th *tenantHistory) open() []PathRecord {
	return slices.DeleteFunc(sortedPaths(th.paths), func(rec PathRecord) bool { return !rec.Open })
}

// Store is an in-memory, optionally file-backed temporal store, isolated per
// tenant and safe for concurrent use. A nil *Store is a valid no-op.
type Store struct {
	mu          sync.RWMutex
	path        string
	byTenant    map[string]*tenantHistory
	now         func() time.Time
	sampleEvery time.Duration
	maxPoints   int
	maxClosed   int
	sealer      cryptostore.Sealer
}

// Option configures a Store.
type Option func(*Store)

// WithSealer encrypts the on-disk file at rest (and decrypts on load). The
// default Nop sealer writes plaintext.
func WithSealer(sealer cryptostore.Sealer) Option {
	return func(s *Store) {
		if sealer != nil {
			s.sealer = sealer
		}
	}
}

// New builds a store, loading prior history from disk when path is set.
func New(path string, opts ...Option) (*Store, error) {
	s := &Store{
		path:        path,
		byTenant:    map[string]*tenantHistory{},
		now:         time.Now,
		sampleEvery: defaultSampleEvery,
		maxPoints:   defaultMaxPoints,
		maxClosed:   defaultMaxClosed,
		sealer:      cryptostore.Nop(),
	}
	for _, opt := range opts {
		opt(s)
	}
	if path == "" {
		return s, nil
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Persistent reports whether history is file-backed (survives restarts).
func (s *Store) Persistent() bool { return s != nil && s.path != "" }

func (s *Store) tenant(t string) *tenantHistory {
	t = tenantKey(t)
	th := s.byTenant[t]
	if th == nil {
		th = &tenantHistory{paths: map[string]*PathRecord{}}
		s.byTenant[t] = th
	}
	return th
}

// clock returns the time that a write to th is dated by. Caller holds the lock.
//
// The clock can be set back while the engine runs: a host starts an hour fast, and is
// corrected. What was dated later than now is then moved to just before it, and a point of a
// series is dropped. Otherwise a path is resolved before it was first seen, and the trend stands
// still until the clock has caught up with its last point. Only a step this process saw
// counts: a clock that is behind when it starts may not have been set yet.
func (s *Store) clock(th *tenantHistory) time.Time {
	now := s.now().UTC() // the date alone: UTC drops the monotonic reading, which no step moves
	if th.wrote.Sub(now) > s.sampleEvery {
		before := now.Add(-time.Microsecond)
		for _, rec := range th.paths {
			if rec.Open && rec.LastSeen.After(before) {
				rec.LastSeen = before
				if rec.FirstSeen.After(before) {
					rec.FirstSeen = before
				}
			}
		}
		th.posture = slices.DeleteFunc(th.posture, func(pt PosturePoint) bool { return pt.At.After(now) })
		th.calibration = slices.DeleteFunc(th.calibration, func(pt CalibrationSample) bool { return pt.At.After(now) })
	}
	th.wrote = now
	return now
}

// ObservePass folds one analyzer pass into the history: it ages the still-open
// paths, opens new ones, reopens ones that came back, resolves ones that vanished
// (feeding MTTR), and appends a downsampled posture sample. A hidden path neither ages
// nor counts in the sample; it is only not resolved. It then persists. It does not fail: what
// cannot be saved now is kept in memory (flush).
func (s *Store) ObservePass(tenant string, open []Observation, riskPct float64) error {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	th := s.tenant(tenant)
	th.known = true
	now := s.clock(th)
	seen := make(map[string]bool, len(open))
	for _, o := range open {
		seen[o.ID] = true
		if o.Hidden {
			continue
		}
		rec := th.paths[o.ID]
		switch {
		case rec == nil:
			rec = &PathRecord{
				ID: o.ID, Tenant: tenant, Route: o.Route, Score: o.Score,
				FirstSeen: now, LastSeen: now, Open: true,
			}
			th.paths[o.ID] = rec
		case !rec.Open:
			// Resolved before and back now: a regression. Start a fresh opening
			// (first_seen resets so "open for" reflects this occurrence) and count it.
			rec.Open = true
			rec.ResolvedAt = nil
			rec.FirstSeen = now
			rec.LastSeen = now
			rec.Route = o.Route
			rec.Score = o.Score
			rec.Reopens++
		default:
			rec.LastSeen = now
			rec.Route = o.Route
			rec.Score = o.Score
		}
		rec.Legs, rec.Decided = o.Legs, o.Decided
	}
	// Anything open last pass but gone now is resolved → contributes to MTTR.
	for id, rec := range th.paths {
		if rec.Open && !seen[id] {
			rec.Open = false
			t := now
			if t.Before(rec.FirstSeen) { // it was opened by a clock that was ahead
				t = rec.FirstSeen
			}
			rec.ResolvedAt = &t
			rec.Legs, rec.Decided = "", false
			th.repairs.add(t.Sub(rec.FirstSeen))
		}
	}
	s.forget(th)
	if riskPct != RiskLater {
		s.appendPosture(th, PosturePoint{At: now, CriticalPaths: exposure(open), RiskPct: riskPct})
	}
	s.mu.Unlock()

	// Lifecycle changed, so always flush.
	s.flush()
	return nil
}

// forget drops the closed paths resolved before the last maxClosed of them. What their
// repairs took is in th.repairs. Caller holds the lock.
func (s *Store) forget(th *tenantHistory) {
	if len(th.paths) <= s.maxClosed {
		return
	}
	var resolved []time.Time
	for _, rec := range th.paths {
		if rec.ResolvedAt != nil {
			resolved = append(resolved, *rec.ResolvedAt)
		}
	}
	if len(resolved) <= s.maxClosed {
		return
	}
	slices.SortFunc(resolved, time.Time.Compare)
	oldest := resolved[len(resolved)-s.maxClosed]
	maps.DeleteFunc(th.paths, func(_ string, rec *PathRecord) bool {
		return rec.ResolvedAt != nil && rec.ResolvedAt.Before(oldest)
	})
}

// SampleTrend records a posture point only (no path lifecycle), so the exposure
// trend stays continuous on analyzer passes that change-detection skipped - a
// steady "12 paths for the last hour" line is itself information. Coalesced to one
// point per window; it only flushes to disk when it actually appends a new point.
func (s *Store) SampleTrend(tenant string, criticalPaths int, riskPct float64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	th := s.tenant(tenant)
	appended := s.appendPosture(th, PosturePoint{At: s.clock(th), CriticalPaths: criticalPaths, RiskPct: riskPct})
	s.mu.Unlock()
	if appended {
		s.flush()
	}
}

// appendPosture adds a sample, coalescing to one per sampleEvery window (an
// in-window sample updates the last point instead of appending). Caller holds the
// lock. Returns true when a new point was appended (vs. coalesced).
func (s *Store) appendPosture(th *tenantHistory, pt PosturePoint) bool {
	if n := len(th.posture); n > 0 && pt.At.Sub(th.posture[n-1].At) < s.sampleEvery {
		// Coalesce: refresh the value but keep At anchored to the window's start,
		// so the window doesn't slide forward forever and never append.
		th.posture[n-1].CriticalPaths = pt.CriticalPaths
		th.posture[n-1].RiskPct = pt.RiskPct
		return false
	}
	th.posture = append(th.posture, pt)
	if len(th.posture) > s.maxPoints {
		th.posture = th.posture[len(th.posture)-s.maxPoints:]
	}
	return true
}

// SampleCalibration records a point of the calibration trend (Brier/ECE/sample-count),
// coalesced to one per window like the posture trend, so an operator can watch the
// evidence accumulate over a calibration program without flooding the series.
func (s *Store) SampleCalibration(tenant string, brier, ece float64, samples int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	th := s.tenant(tenant)
	pt := CalibrationSample{At: s.clock(th), Brier: brier, ECE: ece, Samples: samples}
	appended := false
	if n := len(th.calibration); n > 0 && pt.At.Sub(th.calibration[n-1].At) < s.sampleEvery {
		th.calibration[n-1].Brier = pt.Brier // coalesce within the window
		th.calibration[n-1].ECE = pt.ECE
		th.calibration[n-1].Samples = pt.Samples
	} else {
		th.calibration = append(th.calibration, pt)
		if len(th.calibration) > s.maxPoints {
			th.calibration = th.calibration[len(th.calibration)-s.maxPoints:]
		}
		appended = true
	}
	s.mu.Unlock()
	if appended {
		s.flush()
	}
}

// Open returns the paths recorded as open, by id.
func (s *Store) Open(tenant string) ([]PathRecord, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	th := s.byTenant[tenantKey(tenant)]
	if th == nil {
		return nil, nil
	}
	return th.open(), nil
}

// Known reports whether a pass of the tenant was ever recorded.
func (s *Store) Known(tenant string) (bool, error) {
	if s == nil {
		return false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	th := s.byTenant[tenantKey(tenant)]
	return th != nil && th.known, nil
}

// Get returns the lifecycle record for a path, if tracked.
func (s *Store) Get(tenant, id string) (PathRecord, bool, error) {
	if s == nil {
		return PathRecord{}, false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if th := s.byTenant[tenantKey(tenant)]; th != nil {
		if rec, ok := th.paths[id]; ok {
			return *rec, true, nil
		}
	}
	return PathRecord{}, false, nil
}

// Trend returns the most recent posture samples (oldest first), capped to limit
// (0 = all retained).
func (s *Store) Trend(tenant string, limit int) []PosturePoint {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	th := s.byTenant[tenantKey(tenant)]
	if th == nil {
		return nil
	}
	pts := th.posture
	if limit > 0 && limit < len(pts) {
		pts = pts[len(pts)-limit:]
	}
	out := make([]PosturePoint, len(pts))
	copy(out, pts)
	return out
}

// CalibrationTrend returns the most recent calibration samples (oldest first), capped
// to limit (0 = all retained).
func (s *Store) CalibrationTrend(tenant string, limit int) []CalibrationSample {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	th := s.byTenant[tenantKey(tenant)]
	if th == nil {
		return nil
	}
	pts := th.calibration
	if limit > 0 && limit < len(pts) {
		pts = pts[len(pts)-limit:]
	}
	out := make([]CalibrationSample, len(pts))
	copy(out, pts)
	return out
}

// Stats rolls up the tenant's temporal summary (open count, MTTR, oldest-open).
// Temporal is what the API and the analyzer depend on, so a deployment can keep the
// trend in a file (one replica) or in Postgres (many) without either caller knowing.
//
// The reads return zero values rather than errors, unlike the suppression and ticket
// stores. That difference is deliberate: history is observability. A blank trend chart
// is a visibly missing chart, not a decision an analyst might act on - whereas an empty
// suppression list reads as "nothing is suppressed" and would have them re-triage work
// they already did. Open, ObservePass, Known and Get are the exceptions. The analyzer writes by what
// it reads in the first, and would resolve every hidden path on an empty answer; and it tells what is
// new against that, so only what the second has recorded. The third says whether there is anything to
// compare with: where the first is empty, either no path was open or nobody has looked yet. By the
// last a verdict on a path that is closed is told from one on a path that nobody has heard of, and is
// kept as such for good.
type Temporal interface {
	ObservePass(tenant string, open []Observation, riskPct float64) error
	Open(tenant string) ([]PathRecord, error)
	Known(tenant string) (bool, error)
	SampleTrend(tenant string, criticalPaths int, riskPct float64)
	SampleCalibration(tenant string, brier, ece float64, samples int)
	Get(tenant, id string) (PathRecord, bool, error)
	Trend(tenant string, limit int) []PosturePoint
	CalibrationTrend(tenant string, limit int) []CalibrationSample
	Stats(tenant string) Stats
	Persistent() bool
}

// tenantKey mirrors the other governance stores: an empty tenant is the default one.
//
// The file store used the raw string as its map key, so "" and "default" were two
// different tenants there. Both backends now agree, and the analyzer already passes a
// normalised tenant - this closes the gap for anything that does not.
func tenantKey(t string) string {
	if t == "" {
		return graph.DefaultTenant
	}
	return t
}

// statsOf makes the MTTR panel out of a tenant's open paths and its repairs. Shared by both
// backends so the number cannot shift when a deployment changes where its history lives - an
// MTTR that moved on a config change would be indistinguishable from the team getting faster.
func statsOf(open []PathRecord, done repairs) Stats {
	st := Stats{ResolvedPaths: done.Count, MTTRCount: done.Count}
	if done.Count > 0 {
		st.MTTRSeconds = done.Seconds / float64(done.Count)
	}
	st.OpenPaths = len(Listed(open))
	for _, rec := range open {
		if st.OldestOpenSince == nil || rec.FirstSeen.Before(*st.OldestOpenSince) {
			fs := rec.FirstSeen
			st.OldestOpenSince = &fs
		}
	}
	return st
}

// Listed returns those of a tenant's open paths that its last pass listed: each of them was last seen
// then. The others are hidden.
func Listed(open []PathRecord) []PathRecord {
	var last time.Time
	for _, rec := range open {
		if rec.LastSeen.After(last) {
			last = rec.LastSeen
		}
	}
	return slices.DeleteFunc(slices.Clone(open), func(rec PathRecord) bool { return !rec.LastSeen.Equal(last) })
}

// Timeouts for the Postgres backend. History is observability: a slow database must
// never hold an analyzer pass or an API request open waiting for a trend point.
const (
	writeTimeout = 5 * time.Second
	readTimeout  = 5 * time.Second
)

func (s *Store) Stats(tenant string) Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	th := s.byTenant[tenantKey(tenant)]
	if th == nil {
		return Stats{}
	}
	return statsOf(th.open(), th.repairs)
}

// ── persistence ─────────────────────────────────────────────────────

type postureRow struct {
	Tenant string `json:"tenant"`
	PosturePoint
}

type calibrationRow struct {
	Tenant string `json:"tenant"`
	CalibrationSample
}

type repairsRow struct {
	Tenant string `json:"tenant"`
	repairs
}

type fileShape struct {
	Paths       []PathRecord     `json:"paths"`
	Repairs     []repairsRow     `json:"repairs"` // one for each tenant with a pass, also at 0
	Posture     []postureRow     `json:"posture"`
	Calibration []calibrationRow `json:"calibration,omitempty"`
}

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(b) == 0) {
		return nil
	}
	if err != nil {
		return err
	}
	if b, err = s.sealer.Open(b); err != nil {
		return fmt.Errorf("history: decrypt %s: %w", s.path, err)
	}
	var f fileShape
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("history: parse %s: %w", s.path, err)
	}
	for i := range f.Paths {
		rec := f.Paths[i]
		th := s.tenant(rec.Tenant)
		th.known = true
		r := rec
		th.paths[rec.ID] = &r
		// A file that an earlier release wrote has the closed paths and no count of the repairs.
		// Such a release could date a repair before the opening.
		if f.Repairs == nil && r.ResolvedAt != nil {
			th.repairs.add(max(0, r.ResolvedAt.Sub(r.FirstSeen)))
		}
	}
	for _, row := range f.Repairs {
		th := s.tenant(row.Tenant)
		th.known, th.repairs = true, row.repairs
	}
	for _, row := range f.Posture {
		th := s.tenant(row.Tenant)
		th.known = th.known || f.Repairs == nil // an earlier release: every point is of a pass it recorded
		th.posture = append(th.posture, row.PosturePoint)
	}
	for _, row := range f.Calibration {
		th := s.tenant(row.Tenant)
		th.calibration = append(th.calibration, row.CalibrationSample)
	}
	return nil
}

// flush saves the history file. A failure is logged and not returned: history is
// best-effort observability and never fails a pass. It used to say nothing either, so a full
// disk or a sealer error lost every change since the last save at the next restart, with
// no line to tell why; the database store warns on each failed write, and so does this.
// persist rewrites the whole file, so the next save that succeeds catches up.
func (s *Store) flush() {
	if err := s.persist(); err != nil {
		slog.Warn("history: saving the history file failed; it is kept in memory and saved whole at the next write that succeeds",
			"path", s.path, "err", err)
	}
}

func (s *Store) persist() error {
	if s.path == "" {
		return nil
	}
	s.mu.RLock()
	f := fileShape{Repairs: []repairsRow{}} // none is not the same as no list, which load takes for an earlier release's
	for tenant, th := range s.byTenant {
		for _, rec := range th.paths {
			f.Paths = append(f.Paths, *rec)
		}
		if th.known {
			f.Repairs = append(f.Repairs, repairsRow{Tenant: tenant, repairs: th.repairs})
		}
		for _, pt := range th.posture {
			f.Posture = append(f.Posture, postureRow{Tenant: tenant, PosturePoint: pt})
		}
		for _, pt := range th.calibration {
			f.Calibration = append(f.Calibration, calibrationRow{Tenant: tenant, CalibrationSample: pt})
		}
	}
	s.mu.RUnlock()

	sort.Slice(f.Paths, func(i, j int) bool {
		if f.Paths[i].Tenant != f.Paths[j].Tenant {
			return f.Paths[i].Tenant < f.Paths[j].Tenant
		}
		return f.Paths[i].ID < f.Paths[j].ID
	})
	sort.Slice(f.Repairs, func(i, j int) bool { return f.Repairs[i].Tenant < f.Repairs[j].Tenant })
	sort.Slice(f.Posture, func(i, j int) bool {
		if f.Posture[i].Tenant != f.Posture[j].Tenant {
			return f.Posture[i].Tenant < f.Posture[j].Tenant
		}
		return f.Posture[i].At.Before(f.Posture[j].At)
	})
	sort.Slice(f.Calibration, func(i, j int) bool {
		if f.Calibration[i].Tenant != f.Calibration[j].Tenant {
			return f.Calibration[i].Tenant < f.Calibration[j].Tenant
		}
		return f.Calibration[i].At.Before(f.Calibration[j].At)
	})

	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if b, err = s.sealer.Seal(b); err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	// Unique temp name (not a shared "<path>.tmp") so two concurrent writers can't
	// corrupt each other's partial write; the rename is atomic and the last
	// consistent snapshot wins.
	// Synced before and after the rename (atomicfile): atomic is not durable.
	return atomicfile.Write(s.path, b, 0o600)
}

// sortedPaths returns the records in a stable, backend-independent order: by id, which
// is unique, so this is a total order both backends can implement identically.
func sortedPaths(m map[string]*PathRecord) []PathRecord {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]PathRecord, 0, len(ids))
	for _, id := range ids {
		out = append(out, *m[id])
	}
	return out
}
