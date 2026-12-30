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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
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
	// RouteNames are the names of the path's nodes, entry first and sensitive asset last, as they
	// were when the verdict was recorded. The path id says nothing to whoever reads the verdict
	// once the path is closed or gone from the list. Empty for a path that the engine has no
	// record of, and for a verdict recorded before this existed.
	RouteNames []string `json:"route_names,omitempty"`
	// AssetID is the sensitive asset at the end of the path, under the name that the path's own id
	// goes by (ontology.RouteKey). It says which asset a target-scoped verdict is about, by whatever
	// path it was filed: two assets can have one name. Empty where the engine did not list the path.
	AssetID string `json:"asset_id,omitempty"`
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
	// The runtime alerts on the path are left out of it, and out of WeightBasis and
	// CorrelatedHops: a test that works raises them (analyzer.BeforeAlert).
	// A pointer, not a zero sentinel: Priority is rounded to one decimal and a weak path
	// legitimately scores 0.0, and those are exactly the refuted paths the metric needs.
	// Treating 0 as "unknown" would drop the bottom of the order and flatter the result.
	// nil = not captured (a verdict recorded before this existed, or no live path).
	PredictedPriority *float64 `json:"predicted_priority,omitempty"`
	// PredictedBy says whose prediction the fields above are. PredictedByEngine: the engine
	// listed the path, and took them from its own analysis. PredictedBySender: it did not list
	// it, so they came with the verdict, or are empty. Empty: a verdict recorded before this
	// existed, or one that no prediction of a path belongs to (a missed route, a KEV forecast).
	PredictedBy string `json:"predicted_by,omitempty"`
}

// The values of Record.PredictedBy.
const (
	PredictedByEngine = "engine"
	PredictedBySender = "sender"
)

// Metrics is the rolled-up, evidence-based trust summary for a tenant. It counts the routes
// that were tested, and the assets tested as reached or not by any route (scope target): each
// once, with its latest outcome, however often it was tested. A graded KEV forecast (scope
// edge) tested no route and is not in it. Verdicts on routes that the engine did not list are
// counted apart (Unlisted).
type Metrics struct {
	Confirmed int     `json:"confirmed"`
	Refuted   int     `json:"refuted"`
	Partial   int     `json:"partial"`
	Missed    int     `json:"missed"`    // routes a tester found that the engine did not show
	Tested    int     `json:"tested"`    // confirmed + refuted + partial (paths surfaced and tested)
	Precision float64 `json:"precision"` // confirmed / (confirmed+refuted)
	Recall    float64 `json:"recall"`    // confirmed / (confirmed+missed)
	HasData   bool    `json:"has_data"`  // false ⇒ precision/recall are undefined
	// Unlisted counts the verdicts that no prediction of the engine can be compared with: on an id
	// that it never listed (a typing error, the self-test), of a test that did not get through on a
	// route that was already closed, and of a test of an asset that no listed route reached any
	// more. They are in no other figure here and not in the calibration, unless there are no
	// others: then all the figures are made of them, and UnlistedCounted says so.
	Unlisted        int  `json:"unlisted"`
	UnlistedCounted bool `json:"unlisted_counted"`
}

var (
	ErrInvalidOutcome = errors.New("validation: invalid outcome (want confirmed|refuted|partial|missed)")
	ErrInvalidScope   = errors.New("validation: invalid scope (want path|target)")
	ErrMissingSource  = errors.New("validation: source required (who/what tested it)")
	ErrMissingPathID  = errors.New("validation: path id required (except for outcome=missed)")
	ErrNUL            = errors.New("validation: the text holds a NUL character, which cannot be stored: leave it out")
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
	rewritten  *sync.Cond // on mu: a rewrite ended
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
	s.rewritten = sync.NewCond(&s.mu)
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
	// Mark is a short text that changes with every write of the tenant's verdicts, "" with none.
	// Every open page asks for it every few seconds, and List would read them all each time.
	Mark(ctx context.Context, tenant string) (string, error)
	Persistent() bool
}

// subject is the one thing a verdict is about.
type subject struct {
	scope         Scope
	pathID        string
	assetID       string // in place of the path, for a target-scoped verdict
	unlisted      bool   // the engine did not list the path
	source, route string // of a missed route, which has no path id
}

// subjectOf says what a verdict is about: a later verdict about the same thing counts instead of
// it. ok is false for a verdict that no other one replaces.
//
// A path may carry both a path-scoped verdict (this exact path works) and a target-scoped one
// (the jewel was reached at all): they test different things, so the scope is part of it.
//
// So is whether the engine listed the path. A path that was walked, fixed and tested again is
// refuted, and no longer listed. That it was walked while the engine listed it stays true.
//
// A target-scoped verdict is about the asset, and names one of the paths to it. The same test names
// another one once that is fixed. assets has the asset of each path (assetsOf). Where it has none,
// the verdict is known by its path.
//
// A missed route is known by who reported it and by the text that describes it, since the
// engine has no id for it. So a report imported again has not found a second one. Without a
// text nothing says that two of them are the same, and both count.
//
// An edge-scoped verdict closes a sealed forecast over its own window, so the same CVE
// forecast again next month is an independent sample. Replacing by key would keep one row per
// CVE and discard almost the whole calibration dataset.
func subjectOf(r Record, assets map[string]string) (about subject, ok bool) {
	switch {
	case scopeOrDefault(r.Scope) == ScopeEdge:
		return subject{}, false
	case r.Outcome == Missed:
		return subject{source: r.Source, route: r.Route}, r.Route != ""
	}
	about = subject{scope: scopeOrDefault(r.Scope), pathID: r.PathID, unlisted: r.PredictedBy == PredictedBySender}
	if asset := assets[r.PathID]; asset != "" && about.scope == ScopeTarget {
		about.pathID, about.assetID = "", asset
	}
	return about, true
}

// assetsOf is the asset that each path leads to, by the id of the path, as far as the verdicts say.
// The id of a path is made of what is on it, so what one verdict says holds for all on that path.
func assetsOf(recs []Record) map[string]string {
	assets := map[string]string{}
	for _, r := range recs {
		if r.AssetID != "" {
			assets[r.PathID] = r.AssetID
		}
	}
	return assets
}

// InForce returns the verdicts that count: of those about the same thing, the newest. recs are
// a tenant's verdicts as List gives them, newest first.
//
// Every figure is computed from these, in both backends. PostgreSQL keeps each run of a
// test, and six routes tested in four weekly runs are six routes, not twenty-four samples:
// counted as such, the same few tests would make the report surer of itself every week.
func InForce(recs []Record) []Record {
	seen, assets := make(map[subject]bool, len(recs)), assetsOf(recs)
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		if about, ok := subjectOf(r, assets); ok {
			if seen[about] {
				continue
			}
			seen[about] = true
		}
		out = append(out, r)
	}
	return out
}

// graded returns the verdicts that the figures are made of: those in force, without the ones on
// routes that the engine did not list. Such a verdict says nothing about the engine, which
// predicted nothing: whoever sent it wrote the prediction too, or there is none. unlisted is how
// many there are. When no other test is recorded they are graded all the same (all): that is
// how the self-test shows what the report does. A forecast about a CVE that came from outside is
// likewise left out where the engine has forecasts of its own.
func graded(recs []Record) (out []Record, unlisted int, all bool) {
	recs = InForce(recs)
	tests, forecasts := false, false // of the engine's own predictions
	for _, r := range recs {
		edge := scopeOrDefault(r.Scope) == ScopeEdge
		switch {
		case r.PredictedBy == PredictedBySender:
			if !edge {
				unlisted++
			}
		case edge:
			forecasts = true
		case r.Outcome != Missed:
			tests = true
		}
	}
	out = make([]Record, 0, len(recs))
	for _, r := range recs {
		own := tests
		if scopeOrDefault(r.Scope) == ScopeEdge {
			own = forecasts
		}
		if r.PredictedBy != PredictedBySender || !own {
			out = append(out, r)
		}
	}
	return out, unlisted, unlisted > 0 && !tests
}

// testsRoute reports whether a verdict says how a test of its path went. A target-scoped one
// does not: it names a path only to say which asset was reached, or not, by whatever route. A
// missed route is not one of the engine's.
func testsRoute(r Record) bool {
	return r.PathID != "" && r.Outcome != Missed && scopeOrDefault(r.Scope) == ScopePath
}

// TestedBy is the latest verdict of a source on each path that it has tested, on the path itself, or
// with scope target on each asset, by whatever path. recs are a tenant's verdicts as List gives
// them, newest first, and so are the ones it returns.
//
// A refuted one that does not say whose prediction it goes with is left out. It comes from an
// earlier release, which filed such a finding on the most urgent of the paths that matched, so
// nobody may have tried this one. The names of a route can be on an older verdict alone: the latest
// has none when the engine had forgotten the path by then.
func TestedBy(recs []Record, source string, scope Scope) []Record {
	var tested []Record
	at, assets := map[string]int{}, assetsOf(recs)
	for _, r := range recs {
		if r.Source != source || r.PathID == "" || r.Outcome == Missed || scopeOrDefault(r.Scope) != scope ||
			(r.Outcome == Refuted && r.PredictedBy == "") {
			continue
		}
		r.AssetID = assets[r.PathID]
		about := r.PathID
		if scope == ScopeTarget {
			about = cmp.Or(r.AssetID, r.PathID)
		}
		if i, ok := at[about]; !ok {
			at[about] = len(tested)
			tested = append(tested, r)
		} else if len(tested[i].RouteNames) == 0 && tested[i].PathID == r.PathID {
			tested[i].RouteNames = r.RouteNames
		}
	}
	return tested
}

// standsOnRoute reports whether a verdict says something about its path as the engine lists it.
// A test that failed while the path was closed does not: it says that the fix held, and once
// somebody has opened the path again it would send it to the end of the list.
func standsOnRoute(r Record) bool {
	return testsRoute(r) && (r.Outcome != Refuted || r.PredictedBy != PredictedBySender)
}

// Current returns the verdict in force on each path: that of the latest test of the path
// itself. recs are a tenant's verdicts as List gives them, newest first.
func Current(recs []Record) map[string]Record {
	current := make(map[string]Record, len(recs))
	for _, r := range recs {
		if !standsOnRoute(r) {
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
	// Edge-scoped verdicts grade a CVE hop, not a surfaced path, so there is no path to
	// reference; the CVE travels in Route.
	if r.Outcome != Missed && r.PathID == "" && scopeOrDefault(r.Scope) != ScopeEdge {
		return Record{}, ErrMissingPathID
	}
	// The raw output of a tool can hold one, and PostgreSQL has no place for it. Taken for a
	// failure of the store, it would stop the rest of its report every time it is sent again.
	if strings.ContainsRune(r.PathID+r.Source+r.Route+r.Evidence, 0) {
		return Record{}, ErrNUL
	}
	if strings.ContainsRune(r.AssetID, 0) { // nor has it for this one, which the sender did not write
		r.AssetID = ""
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

// Put records a verdict. A confirmed/refuted/partial verdict references a real path (PathID),
// and takes the place of what its source said of the same thing before (repeats).
// Source is always required - a verdict without provenance isn't evidence.
func (s *Store) Put(_ context.Context, r Record) (Record, error) {
	if s == nil {
		return Record{}, errors.New("validation: store not configured")
	}
	r.ID = "" // the store's to give
	r, err := normalize(r, s.now, s.rnd)
	if err != nil {
		return Record{}, err
	}
	if err := s.record(logEvent{Op: "put", Rec: &r}); err != nil {
		return Record{}, fmt.Errorf("validation: %s could not be written: %w", s.path, err)
	}
	return r, nil
}

// repeats reports whether two verdicts about the same thing are runs of one test, of which the file
// keeps the last. What somebody else found is no such run, and nor is a test that got through beside
// one that says a fix held (standsOnRoute). Both stay, as in PostgreSQL, and the reads say which
// one counts.
//
// An earlier release kept one verdict for a path, whoever sent it, and did not say whose prediction
// it went with. Its log goes on meaning what it meant: one that was replaced does not come back.
func repeats(a, b Record) bool {
	if a.PredictedBy == "" && b.PredictedBy == "" {
		return true
	}
	return a.Source == b.Source && standsOnRoute(a) == standsOnRoute(b)
}

// applyPutLocked is the in-memory half of Put, shared with log replay so a reloaded
// store and a live one cannot diverge. The caller holds s.mu and has already validated
// and materialised r.
//
// Each report of a missed route stays, and the figures count one (InForce). An earlier release kept
// them all, so its log can delete the last one and mean that the one before it still counts. Tests of
// one asset by two paths stay as well: what they lead to is for the reads to compare.
func (s *Store) applyPutLocked(r Record) {
	list := s.byTenant[r.Tenant]
	if about, ok := subjectOf(r, nil); ok && r.Outcome != Missed {
		filtered := list[:0:0]
		for _, x := range list {
			if other, ok := subjectOf(x, nil); !ok || other != about || !repeats(x, r) {
				filtered = append(filtered, x)
			} else if r.AssetID == "" { // the path was closed by now, and only the test before knew its asset
				r.AssetID = x.AssetID
			}
		}
		list = filtered
	}
	s.byTenant[r.Tenant] = append(list, r)
}

// applyDeleteLocked is the in-memory half of Delete, likewise shared with replay.
func (s *Store) applyDeleteLocked(tenant, id string) {
	s.byTenant[tenant] = slices.DeleteFunc(slices.Clone(s.byTenant[tenant]), func(x Record) bool { return x.ID == id })
}

// Delete removes a verdict by id.
func (s *Store) Delete(_ context.Context, tenant, id string) error {
	if s == nil {
		return errors.New("validation: store not configured")
	}
	err := s.record(logEvent{Op: "del", Tenant: tenantKey(tenant), ID: id})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("validation: %s could not be written: %w", s.path, err)
	}
	return err
}

// Get returns the current verdict for a surfaced path, if the path itself was tested.
func (s *Store) Get(_ context.Context, tenant, pathID string) (rec Record, ok bool, err error) {
	if s == nil || pathID == "" {
		return Record{}, false, nil
	}
	tenant = tenantKey(tenant)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.byTenant[tenant] { // the one that Current has
		if r.PathID == pathID && standsOnRoute(r) && (!ok || newer(r, rec)) {
			rec, ok = r, true
		}
	}
	return rec, ok, nil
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

// Mark is how many verdicts there are, which one is the newest, and the sum of their times: a
// verdict dated before the newest can take the place of another, and only the sum moves then.
func (s *Store) Mark(_ context.Context, tenant string) (string, error) {
	if s == nil {
		return "", nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byTenant[tenantKey(tenant)]
	if len(list) == 0 {
		return "", nil
	}
	newest, times := &list[0], int64(0)
	for i := range list {
		r := &list[i]
		times += r.TestedAt.UnixMicro()
		if newer(*r, *newest) {
			newest = r
		}
	}
	return fmt.Sprintf("%d %s %x", len(list), newest.ID, times), nil
}

// Metrics rolls up precision/recall over the validated subset for a tenant.
// metricsOf computes precision and recall over a set of verdicts, newest first. Shared by
// both backends: a precision that moved when a deployment changed where it stores evidence
// would be indistinguishable from the engine getting better.
func metricsOf(recs []Record) Metrics {
	var m Metrics
	recs, m.Unlisted, m.UnlistedCounted = graded(recs)
	for _, r := range recs {
		if scopeOrDefault(r.Scope) == ScopeEdge {
			continue // a graded forecast about a CVE: no route was tested
		}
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
	sort.Slice(out, func(i, j int) bool { return newer(out[i], out[j]) })
}

func newer(a, b Record) bool {
	if !a.TestedAt.Equal(b.TestedAt) {
		return a.TestedAt.After(b.TestedAt)
	}
	return a.ID < b.ID
}
