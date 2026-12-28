// Package validation grounds the engine against reality. An attack-path model is
// a hypothesis until something tries to walk it; this is where a red-team or BAS
// platform (Caldera, AttackIQ, SafeBreach, Cymulate, …) - or a human - reports
// the verdict: "I tested this path, it's real" / "false positive, not traversable"
// / "partial", and crucially "you MISSED a real path I found".
//
// From those verdicts it computes the honest trust metric the tool otherwise
// lacks - precision and recall over the *validated* subset:
//
//	precision = confirmed / (confirmed + refuted)   // of surfaced+tested paths, how many were real
//	recall    = confirmed / (confirmed + missed)     // of real paths, how many we surfaced
//
// It is NOT a global precision/recall claim (that needs exhaustive ground truth);
// it is "here is the evidence on what was actually tested", which is the point.
package validation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	tnt "github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// Outcome is the closed set of validation verdicts.
type Outcome string

const (
	Confirmed Outcome = "confirmed" // path tested and exploitable end-to-end (true positive)
	Refuted   Outcome = "refuted"   // tested and NOT traversable - a false positive
	Partial   Outcome = "partial"   // partially traversable / inconclusive
	Missed    Outcome = "missed"    // a real path the tester found that the engine did NOT surface (false negative)
)

var validOutcomes = map[Outcome]bool{Confirmed: true, Refuted: true, Partial: true, Missed: true}

// ValidOutcome reports whether o is one of the allowed verdicts.
func ValidOutcome(o Outcome) bool { return validOutcomes[o] }

// Scope declares what a verdict validated, which fixes the quantity the calibration
// grades it against. A path-scoped verdict tested one specific surfaced path
// end-to-end, so it grades that path's score S(P). A target-scoped verdict tested
// whether a crown jewel was reached AT ALL, by any route - the event a BAS "I popped
// the jewel" run actually reports - so it grades the per-target compromise
// probability, not S(P). Grading S(P) against an any-route outcome conflates two
// different events and biases the report; the scope keeps each track honest.
type Scope string

const (
	ScopePath   Scope = "path"   // validated one specific surfaced path (grades S(P))
	ScopeTarget Scope = "target" // validated that a crown jewel was reached at all (grades compromise probability)
	// ScopeEdge grades a single CVE hop's traversal probability against whether that
	// CVE later became known-exploited, on a sealed forecast (see internal/kevholdout).
	// It is a third quantity again: not S(P), not per-target compromise, but the
	// per-edge input those are built from - so it gets its own track for the same
	// reason path and target do.
	ScopeEdge Scope = "edge"
)

var validScopes = map[Scope]bool{ScopePath: true, ScopeTarget: true, ScopeEdge: true}

// ValidScope reports whether s is empty (⇒ path) or one of the allowed scopes.
func ValidScope(s Scope) bool { return s == "" || validScopes[s] }

// scopeOrDefault treats an unset scope as path - the historical default, so existing
// verdicts (recorded before scope existed) keep grading S(P).
func scopeOrDefault(s Scope) Scope {
	if s == "" {
		return ScopePath
	}
	return s
}

// Record is one validation verdict about a path. For "missed", PathID may be
// empty (the engine never surfaced it) and Route describes what was found.
type Record struct {
	ID       string    `json:"id"`
	PathID   string    `json:"path_id,omitempty"`
	Tenant   string    `json:"tenant"`
	Outcome  Outcome   `json:"outcome"`
	Source   string    `json:"source"`             // the BAS tool or tester - accountability
	Evidence string    `json:"evidence,omitempty"` // notes / a link to the run
	Route    string    `json:"route,omitempty"`    // human route, esp. for "missed"
	TestedAt time.Time `json:"tested_at"`
	// PredictedScore is the path's exploit-probability score S(P) at the moment the
	// verdict was recorded (captured server-side from the live analysis). It is what
	// turns a pile of verdicts into a *calibration* dataset: pairing the model's
	// predicted probability with the observed outcome lets us measure whether "0.8"
	// really fires ~80% of the time (see Calibration). Zero ⇒ unknown (the path was
	// no longer surfaced, or a pre-calibration record) and is excluded from the
	// calibration math. Omitted for "missed" verdicts (no surfaced path to score).
	PredictedScore float64 `json:"predicted_score,omitempty"`
	// Scope declares what this verdict validated (path vs target) and so which
	// prediction the calibration grades it against. Empty ⇒ path (historical default).
	Scope Scope `json:"scope,omitempty"`
	// PredictedCompromise is the model's predicted probability that this verdict's
	// crown-jewel target is reached AT ALL (by any route) - the per-target Monte Carlo
	// compromise probability, captured server-side at verdict time. It is what a
	// target-scoped verdict is graded against, distinct from the per-path PredictedScore.
	// Zero ⇒ unknown/not-captured and is excluded from the target-calibration math.
	PredictedCompromise float64 `json:"predicted_compromise,omitempty"`
	// Hops and CorrelatedHops are path-structure features captured server-side at
	// verdict time, so calibration can be *segmented* by them: if the model is
	// mis-scored specifically on long or correlated-hop paths, the error is structural
	// (the independence assumption / path length compounding) and points at a
	// correlation-aware model (#6) rather than a flat rescale.
	Hops           int  `json:"hops,omitempty"`
	CorrelatedHops bool `json:"correlated_hops,omitempty"`
	// WeightBasis is the path's weakest-evidence hop basis (kev|epss|cvss|severity|
	// heuristic|runtime), captured server-side at verdict time so calibration can be
	// recalibrated *per basis* - a bias structured by evidence provenance that a single
	// global monotone rescale cannot fix (P1).
	WeightBasis string `json:"weight_basis,omitempty"`
	// Detected is the operator's report of whether this (confirmed) attempt was caught
	// or blocked by a defense (EDR/WAF/SOC). nil = not reported. It is the evidence for
	// the *detection axis* (#7): if reachable paths are routinely detected, the score
	// over-predicts undetected impact and the model needs a P(reach ∧ ¬detect) term.
	Detected *bool `json:"detected,omitempty"`
	// PredictedPriority is the path's triage Priority in [0,100] at the moment the verdict
	// was recorded - the order an operator actually works through - captured server-side
	// like PredictedScore, so discrimination can grade that ordering and not only S(P).
	// A pointer, not a zero sentinel: Priority is rounded to one decimal and a weak path
	// legitimately scores 0.0, and those are exactly the refuted paths the metric needs.
	// Treating 0 as "unknown" would drop the bottom of the order and flatter the result.
	// nil = not captured (a verdict recorded before this existed, or no live path).
	PredictedPriority *float64 `json:"predicted_priority,omitempty"`
}

// Metrics is the rolled-up, evidence-based trust summary for a tenant.
type Metrics struct {
	Confirmed int     `json:"confirmed"`
	Refuted   int     `json:"refuted"`
	Partial   int     `json:"partial"`
	Missed    int     `json:"missed"`
	Tested    int     `json:"tested"`    // confirmed + refuted + partial (paths surfaced and tested)
	Precision float64 `json:"precision"` // confirmed / (confirmed+refuted)
	Recall    float64 `json:"recall"`    // confirmed / (confirmed+missed)
	HasData   bool    `json:"has_data"`  // false ⇒ precision/recall are undefined
}

var (
	ErrInvalidOutcome = errors.New("validation: invalid outcome")
	ErrInvalidScope   = errors.New("validation: invalid scope (want path|target)")
	ErrMissingSource  = errors.New("validation: source required (who/what tested it)")
	ErrMissingPathID  = errors.New("validation: path id required (except for outcome=missed)")
	ErrNotFound       = errors.New("validation: not found")
)

// Store is an in-memory, optionally file-backed set of validation records,
// per-tenant and concurrency-safe. A nil *Store is a valid no-op.
type Store struct {
	mu       sync.RWMutex
	path     string
	byTenant map[string][]Record
	now      func() time.Time
	rnd      func() string
	sealer   cryptostore.Sealer

	// On-disk log bookkeeping; see log.go. logEvents is how many events the file
	// currently holds, which drives compaction. legacy marks a store loaded from the
	// v1 whole-file format, so the first write migrates it. dirty marks a failed
	// append, so the next write compacts and re-persists everything rather than
	// leaving a hole in the log.
	logEvents int
	legacy    bool
	dirty     bool
	// compacting is set while a rewrite is encoding its snapshot with the lock
	// RELEASED; pending collects the events written during that window so the rewrite
	// can fold them in before it swaps the file. Both are guarded by mu.
	compacting bool
	pending    []logEvent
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

func New(path string, opts ...Option) (*Store, error) {
	s := &Store{path: path, byTenant: map[string][]Record{}, now: time.Now, rnd: randID, sealer: cryptostore.Nop()}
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

// Verdicts is what the API and the calibration reports depend on, so a deployment can
// keep this evidence in a file (one replica) or in Postgres (many).
//
// These records are the most consequential in the product: every calibration number is
// computed from them. A suppression that goes missing is noise; a verdict that goes
// missing changes what the engine claims about its own accuracy, and nothing downstream
// can tell it happened. So the reads return an error rather than an empty set.
type Verdicts interface {
	Put(ctx context.Context, r Record) (Record, error)
	Delete(ctx context.Context, tenant, id string) error
	Get(ctx context.Context, tenant, pathID string) (Record, bool, error)
	List(ctx context.Context, tenant string) ([]Record, error)
	Metrics(ctx context.Context, tenant string) (Metrics, error)
	Calibration(ctx context.Context, tenant string) (Calibration, error)
	Persistent() bool
}

// Current returns the verdict in force on each path, which is its latest. recs are a tenant's
// verdicts as List gives them, newest first. A missed path is not one of the engine's: it has
// no verdict here.
func Current(recs []Record) map[string]Record {
	current := make(map[string]Record, len(recs))
	for _, r := range recs {
		if r.PathID == "" || r.Outcome == Missed {
			continue
		}
		if _, newer := current[r.PathID]; !newer {
			current[r.PathID] = r
		}
	}
	return current
}

// normalize validates a verdict and puts it in canonical form. Shared by both backends,
// so evidence one accepts cannot be evidence the other would have refused - a difference
// there would change the dataset a calibration is computed from, invisibly.
func normalize(r Record, now func() time.Time, newID func() string) (Record, error) {
	if !ValidOutcome(r.Outcome) {
		return Record{}, fmt.Errorf("%w: %q", ErrInvalidOutcome, r.Outcome)
	}
	if !ValidScope(r.Scope) {
		return Record{}, fmt.Errorf("%w: %q", ErrInvalidScope, r.Scope)
	}
	if r.Source == "" {
		return Record{}, ErrMissingSource
	}
	if r.Outcome != Missed && r.PathID == "" && scopeOrDefault(r.Scope) != ScopeEdge {
		return Record{}, ErrMissingPathID
	}
	r.Tenant = tenantKey(r.Tenant)
	if r.TestedAt.IsZero() {
		r.TestedAt = now().UTC()
	} else {
		r.TestedAt = r.TestedAt.UTC()
	}
	if r.ID == "" {
		r.ID = newID()
	}
	return r, nil
}

func (s *Store) Persistent() bool { return s != nil && s.path != "" }

// tenantKey is the one spelling a tenant is stored and read under (tenant.Normalize):
// every write and every read of both backends goes through it, so "Acme-Corp" from a
// token and "acme_corp" from the analyzer are one tenant. Empty is the default tenant.
func tenantKey(t string) string { return tnt.Normalize(t) }

// Put records a verdict. A confirmed/refuted/partial verdict references a real
// path (PathID) and replaces any prior verdict for that path (latest test wins);
// "missed" verdicts accumulate (each is a distinct false negative). Source is
// always required - a verdict without provenance isn't evidence.
func (s *Store) Put(_ context.Context, r Record) (Record, error) {
	if s == nil {
		return Record{}, errors.New("validation: store not configured")
	}
	if !ValidOutcome(r.Outcome) {
		return Record{}, fmt.Errorf("%w: %q", ErrInvalidOutcome, r.Outcome)
	}
	if !ValidScope(r.Scope) {
		return Record{}, fmt.Errorf("%w: %q", ErrInvalidScope, r.Scope)
	}
	if r.Source == "" {
		return Record{}, ErrMissingSource
	}
	// Edge-scoped verdicts grade a CVE hop, not a surfaced path, so there is no path to
	// reference; the CVE travels in Route.
	if r.Outcome != Missed && r.PathID == "" && scopeOrDefault(r.Scope) != ScopeEdge {
		return Record{}, ErrMissingPathID
	}
	r.Tenant = tenantKey(r.Tenant)
	if r.TestedAt.IsZero() {
		r.TestedAt = s.now().UTC()
	} else {
		r.TestedAt = r.TestedAt.UTC()
	}
	r.ID = s.rnd()

	s.mu.Lock()
	s.applyPutLocked(r)
	// The APPEND happens under the lock: it is one small write, and serialising it with
	// the memory mutation is what guarantees log order and in-memory order can never
	// disagree, which is what makes replay faithful. A full rewrite does not - see
	// compact - so noteLocked only reports that one is due and we run it below, with
	// the lock released.
	rewrite, err := s.noteLocked(logEvent{Op: "put", Rec: &r})
	s.mu.Unlock()
	if err != nil && !rewrite {
		return Record{}, err
	}
	if rewrite {
		if err := s.compact(); err != nil {
			return Record{}, err
		}
	}
	return r, nil
}

// applyPutLocked is the in-memory half of Put, shared with log replay so a reloaded
// store and a live one cannot diverge. The caller holds s.mu and has already validated
// and materialised r.
func (s *Store) applyPutLocked(r Record) {
	list := s.byTenant[r.Tenant]
	// Edge-scoped verdicts accumulate like "missed" does, and for the same reason: each
	// one closes a separate sealed forecast over its own window, so the same CVE
	// forecast again next month is an independent sample. Replacing by key would keep
	// one row per CVE and discard almost the whole calibration dataset.
	if r.Outcome != Missed && scopeOrDefault(r.Scope) != ScopeEdge {
		// One current verdict per (surfaced path, scope): a path may legitimately carry
		// both a path-scoped verdict (this exact path works) and a target-scoped one (the
		// jewel was reached at all) - they validate different events - so the replacement
		// key includes the scope; only a same-scope re-test supersedes.
		filtered := list[:0:0]
		for _, x := range list {
			if x.Outcome == Missed || x.PathID != r.PathID || scopeOrDefault(x.Scope) != scopeOrDefault(r.Scope) {
				filtered = append(filtered, x)
			}
		}
		list = filtered
	}
	s.byTenant[r.Tenant] = append(list, r)
}

// applyDeleteLocked is the in-memory half of Delete, likewise shared with replay. It
// reports whether anything was removed.
func (s *Store) applyDeleteLocked(tenant, id string) bool {
	list := s.byTenant[tenant]
	out := list[:0:0]
	found := false
	for _, x := range list {
		if x.ID == id {
			found = true
			continue
		}
		out = append(out, x)
	}
	s.byTenant[tenant] = out
	return found
}

// Delete removes a verdict by id.
func (s *Store) Delete(_ context.Context, tenant, id string) error {
	if s == nil {
		return errors.New("validation: store not configured")
	}
	tenant = tenantKey(tenant)
	s.mu.Lock()
	if !s.applyDeleteLocked(tenant, id) {
		s.mu.Unlock()
		return ErrNotFound
	}
	rewrite, err := s.noteLocked(logEvent{Op: "del", Tenant: tenant, ID: id})
	s.mu.Unlock()
	if err != nil && !rewrite {
		return err
	}
	if rewrite {
		return s.compact()
	}
	return nil
}

// Get returns the current verdict for a surfaced path, if any.
func (s *Store) Get(_ context.Context, tenant, pathID string) (Record, bool, error) {
	if s == nil || pathID == "" {
		return Record{}, false, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.byTenant[tenant] {
		if r.Outcome != Missed && r.PathID == pathID {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

// List returns a tenant's verdicts, newest first.
func (s *Store) List(_ context.Context, tenant string) ([]Record, error) {
	if s == nil {
		return nil, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]Record(nil), s.byTenant[tenant]...)
	sortRecords(out)
	return out, nil
}

// Metrics rolls up precision/recall over the validated subset for a tenant.
// metricsOf computes precision and recall over a set of verdicts. Shared by both
// backends: a precision that moved when a deployment changed where it stores evidence
// would be indistinguishable from the engine getting better.
func metricsOf(recs []Record) Metrics {
	var m Metrics
	for _, r := range recs {
		switch r.Outcome {
		case Confirmed:
			m.Confirmed++
		case Refuted:
			m.Refuted++
		case Partial:
			m.Partial++
		case Missed:
			m.Missed++
		}
	}
	m.Tested = m.Confirmed + m.Refuted + m.Partial
	if m.Confirmed+m.Refuted > 0 {
		m.Precision = float64(m.Confirmed) / float64(m.Confirmed+m.Refuted)
		m.HasData = true
	}
	if m.Confirmed+m.Missed > 0 {
		m.Recall = float64(m.Confirmed) / float64(m.Confirmed+m.Missed)
		m.HasData = true
	}
	return m
}

func (s *Store) Metrics(_ context.Context, tenant string) (Metrics, error) {
	if s == nil {
		return Metrics{}, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	records := append([]Record(nil), s.byTenant[tenant]...)
	s.mu.RUnlock()
	// Same order as every other read. Precision and recall are ratios of counts, so
	// they are order-independent today - but they are computed from this slice, and
	// leaving one reader on insertion order is how the calibration numbers drifted.
	sortRecords(records)
	return metricsOf(records), nil
}

// ── persistence ─────────────────────────────────────────────────────

type fileShape struct {
	Records []Record `json:"records"`
}

func (s *Store) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(b) == 0) {
		return nil
	}
	if err != nil {
		return err
	}

	// The v2 magic line is plaintext precisely so the format can be told apart without
	// a key; anything else is the v1 whole-file blob.
	if bytes.HasPrefix(b, []byte(logMagicV2)) {
		return s.replayLog(b)
	}

	if b, err = s.sealer.Open(b); err != nil {
		return fmt.Errorf("validation: decrypt %s: %w", s.path, err)
	}
	var f fileShape
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("validation: parse %s: %w", s.path, err)
	}
	for _, r := range f.Records {
		r.Tenant = tenantKey(r.Tenant) // written before the tenant had one spelling
		s.byTenant[r.Tenant] = append(s.byTenant[r.Tenant], r)
	}
	// Loading is read-only: an operator who starts the binary against an existing file
	// and stops it should not find the file rewritten. The migration happens on the
	// first write instead, which is also the first moment the new format buys anything.
	s.legacy = true
	return nil
}

func newRecordID() string { return randID() }

func randID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "vd-" + hex.EncodeToString(b[:])
}

// sortRecords puts verdicts newest first, breaking ties on id.
//
// "Newest first" alone is not a total order: verdicts recorded in the same instant tie,
// and sort.Slice is not stable, so the surviving order was arbitrary - different between
// the two backends, and potentially different between two calls to the same one. That is
// visible in more than a list: Brier and ECE are sums over these records, and floating
// point addition is not associative, so a reordering moves the last bits of a published
// accuracy number. The backends disagreed in exactly that digit on Linux.
//
// The id is unique per record, so this is a genuine total order and both backends can
// implement it identically.
func sortRecords(out []Record) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].TestedAt.Equal(out[j].TestedAt) {
			return out[i].TestedAt.After(out[j].TestedAt)
		}
		return out[i].ID < out[j].ID
	})
}
