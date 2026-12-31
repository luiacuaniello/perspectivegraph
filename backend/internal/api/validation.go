package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/basimport"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// validationRequest is the POST /validations body - one red-team/BAS verdict.
type validationRequest struct {
	PathID   string `json:"pathId"`
	Outcome  string `json:"outcome"` // confirmed | refuted | partial | missed
	Source   string `json:"source"`  // BAS tool / tester
	Evidence string `json:"evidence"`
	Route    string `json:"route"`
	// Detected (optional, for a confirmed verdict): was the attempt caught/blocked by
	// a defense (EDR/WAF/SOC)? Feeds the detection axis of the calibration diagnostics.
	Detected *bool `json:"detected"`
	// Scope declares what was validated: "path" (default) grades this specific path's
	// score S(P); "target" grades the per-target compromise probability - the right
	// quantity when the tester reports "I reached the crown jewel" (by any route)
	// rather than "I walked exactly this path".
	Scope string `json:"scope"`
	// Offline/self-test fallback: when the engine has no prediction for the referenced path
	// (e.g. a synthetic verdict from `genverdicts`), these client-supplied calibration
	// features are used, and the figures leave the verdict out (Record.PredictedBy). Where it
	// has one, live or in its history, the server's values always win, so a
	// real tester still can't fudge the prediction they're being graded against.
	PredictedScore      *float64 `json:"predictedScore"`
	PredictedCompromise *float64 `json:"predictedCompromise"`
	Hops                *int     `json:"hops"`
	CorrelatedHops      *bool    `json:"correlatedHops"`
	// WeightBasis (offline fallback): the path's weakest evidence basis, for per-basis
	// recalibration. Ignored when the path is live (server-captured wins).
	WeightBasis string `json:"weightBasis"`
	// PredictedPriority (offline fallback): the path's triage Priority in [0,100], so a
	// synthetic dataset can exercise discrimination of the order. Ignored for a live path.
	PredictedPriority *float64 `json:"predictedPriority"`
}

// listedVerdict is one verdict of the board. The stores keep what others found before, and
// PostgreSQL every run of a test: Replaced marks one that a later verdict took the place of, which
// no figure counts any more.
type listedVerdict struct {
	validation.Record
	Replaced bool `json:"replaced,omitempty"`
}

// listValidations handles GET /validations - the verdicts board, the rolled-up
// precision/recall over the validated subset, and the calibration report (does a
// path scored 0.8 fire ~80% of the time). Viewer is enough.
func (a *API) listValidations(w http.ResponseWriter, r *http.Request) {
	tenant := tenantOf(r.Context())
	list, err := a.validation.List(r.Context(), tenant)
	if err != nil {
		// These records are the evidence every calibration number is computed from.
		// An empty board read from a broken store would read as "no verdicts yet",
		// which is a claim about the engine's accuracy nobody made.
		slog.Error("validation store access failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "validation store unreachable - see the server log")
		return
	}
	metrics, err := a.validation.Metrics(r.Context(), tenant)
	if err != nil {
		slog.Error("validation store access failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "validation store unreachable - see the server log")
		return
	}
	cal, err := a.validation.Calibration(r.Context(), tenant)
	if err != nil {
		slog.Error("validation store access failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "validation store unreachable - see the server log")
		return
	}
	// The per-record board is scoped: a record names a path id, and a path id belongs to
	// an application.
	//
	// The aggregates below are NOT, and that is deliberate rather than an oversight.
	// They are tenant-wide measures of the ENGINE - precision/recall and calibration over
	// the validated subset - carrying no path id, asset name or application. They are
	// also computed in the store, which is shared by both backends so the two cannot
	// disagree about the dataset a calibration is derived from; recomputing a scoped
	// variant here would fork that math. And the same numbers are reachable through the
	// GraphQL `validation` and `calibration` fields, so withholding them here would be a
	// control that looks enforced and is not. Recorded as a residual in the threat model.
	ids := a.scopedPathIDs(r.Context())
	counts := map[string]bool{}
	for _, rec := range validation.InForce(list) {
		counts[rec.ID] = true
	}
	board := make([]listedVerdict, 0, len(list))
	for _, rec := range list {
		if ids == nil || ids[rec.PathID] {
			board = append(board, listedVerdict{Record: rec, Replaced: !counts[rec.ID]})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"validations": board,
		"metrics":     metrics,
		"calibration": cal,
		"persistent":  a.validation.Persistent(),
	})
}

// targetCompromise returns the model's predicted probability that a crown jewel is reached at
// all (by any route) - the per-target Monte Carlo compromise probability. That is the quantity
// a target-scoped verdict is graded against (the any-route event), as opposed to the per-path
// S(P). Zero is "unknown", for a jewel the last risk simulation did not have.
func (a *API) targetCompromise(ctx context.Context, targetID string) float64 {
	for _, cj := range a.analyzer.LatestRisk(tenantOf(ctx)).CrownJewels {
		if cj.ID == targetID {
			return cj.CompromiseProbability
		}
	}
	return 0
}

// assetChance is targetCompromise for an asset that is known by its name alone: a path that is
// closed has no more of it. reached is false when no listed path leads to one of that name. Where
// two assets have the name, and not the same chance, nobody can say which is meant: 0, unknown.
func (a *API) assetChance(ctx context.Context, name string) (chance float64, reached bool) {
	for _, p := range a.scopedLatest(ctx) {
		if p.Target().Name != name {
			continue
		}
		c := a.targetCompromise(ctx, p.Target().ID)
		if reached && c != chance {
			return 0, true
		}
		chance, reached = c, true
	}
	return chance, reached
}

// verdictFields is the resolved input for one verdict, shared by the single-verdict
// endpoint and the batch importer so both capture predictions the same way.
type verdictFields struct {
	pathID, outcome, scope, source, evidence, route string
	weightBasis                                     string
	detected                                        *bool
	predictedScore, predictedCompromise             *float64
	predictedPriority                               *float64
	hops                                            *int
	correlatedHops                                  *bool
}

// buildRecord assembles a validation.Record, capturing the model's prediction, the path's
// structure and the names on it server-side at verdict time (so a tester can't fudge the
// number they are graded against). For a target-scoped verdict it also captures the per-target
// compromise probability - the any-route event that track grades against.
//
// A path that is no longer listed has the score it had when it was closed, if a test walked it:
// the engine had predicted it, and the routes that a tester walks are the first to be fixed, often
// before the report is in. That a closed path could not be walked is what its fix is for, and
// says nothing about the prediction. For that one, and for a path nobody has heard of (a
// synthetic verdict), the record takes the features that came with the request, and says so.
// A verdict on the asset names a path only to say which asset: it goes by the paths that reach
// that one now. warning is what the sender has to know of it. err is that of a history which
// cannot be read: nobody knows then which of these the path is.
//
// The path is one of the caller's: with the tenant alone, naming a path id was enough to read
// the score of a path in another team's application.
func (a *API) buildRecord(ctx context.Context, f verdictFields) (rec validation.Record, warning string, err error) {
	rec = validation.Record{
		PathID: f.pathID, Tenant: tenantOf(ctx), Outcome: validation.Outcome(f.outcome),
		Scope: validation.Scope(f.scope), Source: f.source, Evidence: f.evidence,
		Route: f.route, Detected: f.detected,
	}
	if a.analyzer != nil && f.pathID != "" {
		if p, ok := findPath(a.scopedLatest(ctx), f.pathID); ok {
			p = analyzer.BeforeAlert(p, a.analyzer.Latest(tenantOf(ctx)))
			rec.PredictedBy = validation.PredictedByEngine
			rec.PredictedScore, rec.Hops, rec.CorrelatedHops, rec.WeightBasis = p.Score, len(p.Steps), p.CorrelatedHops, p.WeakestBasis()
			// The triage order, captured with the score.
			priority := p.Priority
			rec.PredictedPriority = &priority
			rec.RouteNames, rec.AssetID = namesOn(p), ontology.RouteKey(p.Target())
			if rec.Scope == validation.ScopeTarget {
				rec.PredictedCompromise = a.targetCompromise(ctx, p.Target().ID)
			}
			return rec, "", nil
		}
		if onListedPath(f.outcome, f.scope) {
			past, known, err := a.closedPath(ctx, f.pathID)
			if err != nil {
				return rec, "", err
			}
			predicted := known && (past.Open || rec.Outcome != validation.Refuted)
			if known {
				rec.RouteNames = strings.Split(past.Route, " → ")
				rec.Hops = len(rec.RouteNames) - 1
				if rec.Scope == validation.ScopeTarget {
					rec.PredictedCompromise, predicted = a.assetChance(ctx, rec.RouteNames[rec.Hops])
				}
			}
			if predicted {
				rec.PredictedBy, rec.PredictedScore = validation.PredictedByEngine, past.Score
			}
			warning = unlistedWarning(past, known, rec)
			if rec.PredictedBy != "" {
				return rec, warning, nil
			}
		}
	}
	if rec.Outcome != validation.Missed { // a missed path has no prediction to come from anyone
		rec.PredictedBy = validation.PredictedBySender
	}
	rec.WeightBasis, rec.PredictedPriority = f.weightBasis, f.predictedPriority
	if f.predictedScore != nil {
		rec.PredictedScore = *f.predictedScore
	}
	if f.predictedCompromise != nil && rec.Scope == validation.ScopeTarget {
		rec.PredictedCompromise = *f.predictedCompromise
	}
	if f.hops != nil && len(rec.RouteNames) == 0 {
		rec.Hops = *f.hops
	}
	if f.correlatedHops != nil {
		rec.CorrelatedHops = *f.correlatedHops
	}
	return rec, warning, nil
}

// onListedPath reports whether a verdict is about a path that the engine should list. A missed
// route is one that it does not, and a forecast about a CVE (scope edge) names none.
func onListedPath(outcome, scope string) bool {
	return outcome != string(validation.Missed) && scope != string(validation.ScopeEdge)
}

// errHistoryAway says that the history could not be asked about a path that is not listed. Taken
// for a path that nobody has heard of, its verdict would go down for good as one without a
// prediction.
var errHistoryAway = errors.New("the history of the paths cannot be read")

// closedPath is what the history has of a path that is not listed: the route and the score that it
// had. An entry of the history says nothing about its application, so a caller who is limited to
// some gets none.
func (a *API) closedPath(ctx context.Context, pathID string) (history.PathRecord, bool, error) {
	v := a.view(ctx)
	if v.restricted() {
		return history.PathRecord{}, false, nil
	}
	past, known, err := v.pathHistory(pathID)
	if err != nil {
		return history.PathRecord{}, false, fmt.Errorf("%w: %w", errHistoryAway, err)
	}
	return past, known, nil
}

// unlistedWarning is what a tester is told of a verdict whose path the engine does not list now.
// Nothing for one that a likelier path hides, which is open, and nothing for one on an asset that
// a listed path reaches: these count like any other.
func unlistedWarning(past history.PathRecord, known bool, rec validation.Record) string {
	const apart = "The verdict is recorded, and counted apart from the others (metrics.unlisted)"
	switch asset := rec.Scope == validation.ScopeTarget; {
	case !known:
		return "the engine does not list this path and has no record of it, so there is no prediction to compare the outcome with: check the id, if you gave one. " + apart
	case asset && rec.PredictedBy == "":
		return "no listed path reaches " + rec.RouteNames[rec.Hops] + " now, so the engine has no prediction to compare the outcome with. " + apart
	case asset, past.Open:
		return ""
	}
	closed := "this path (" + past.Route + ") is closed"
	if past.ResolvedAt != nil {
		closed += " since " + past.ResolvedAt.UTC().Format(time.RFC3339)
	}
	if rec.Outcome == validation.Refuted {
		return closed + ", so a test that does not get through says that the fix holds, and not that the engine was wrong. " + apart
	}
	return closed + ". The verdict counts, against the score that the path had. If the test is newer than that, the path still works: look at the fix"
}

// recordVerdict records one verdict, with a warning for its sender where there is something to
// check.
func (a *API) recordVerdict(ctx context.Context, f verdictFields) (rec validation.Record, warning string, err error) {
	if rec, warning, err = a.buildRecord(ctx, f); err != nil {
		return rec, "", err
	}
	rec, err = a.validation.Put(ctx, rec)
	return rec, warning, err
}

// sendAgain answers 503 to a report that nothing is wrong with. Whatever sends one by itself comes
// back with it.
func sendAgain(w http.ResponseWriter, msg string) {
	w.Header().Set("Retry-After", "30")
	writeJSONError(w, http.StatusServiceUnavailable, msg)
}

// notAnalysedYet answers 503 to verdicts on paths while the first analysis after a start is still to
// come, and reports whether it did. Nothing is listed then, so each would go down for good as one
// on a path that the engine had not predicted. Whatever sends a report by itself sends it again.
func (a *API) notAnalysedYet(w http.ResponseWriter, r *http.Request) bool {
	if a.analyzer == nil || a.view(r.Context()).status().Passes > 0 {
		return false
	}
	sendAgain(w, "the engine has just started and has not finished its first analysis, so it lists no path yet. Nothing is recorded: send this again in a minute")
	return true
}

// importPaths are the paths that the findings of a report are matched to, when they do
// not carry an engine path id (basimport.Candidates and Resolve have the rule).
// It resolves an id from a SUBSTRING of a crown-jewel name, so unscoped it was also an
// oracle: an app-scoped caller could enumerate the target names of other applications a
// letter at a time. These are the caller's scoped paths. One that is gone is in no application
// any more, so a caller who is limited to some gets none of those.
func (a *API) importPaths(ctx context.Context, source string) ([]basimport.PathInfo, error) {
	if a.analyzer == nil {
		return nil, nil
	}
	recorded, err := a.validation.List(ctx, tenantOf(ctx))
	if err != nil {
		return nil, err
	}
	if ids := a.scopedPathIDs(ctx); ids != nil {
		recorded = slices.DeleteFunc(slices.Clone(recorded), func(r validation.Record) bool { return !ids[r.PathID] })
	}
	latest := a.view(ctx).shownPaths() // with the priority that the list has, and so the import command
	out := make([]basimport.PathInfo, 0, len(latest))
	for _, p := range latest {
		out = append(out, basimport.PathInfo{
			ID: p.ID, From: p.Source().Name, Target: p.Target().Name, TargetID: ontology.RouteKey(p.Target()), Names: namesOn(p),
			Priority: p.Priority,
		})
	}
	return basimport.Candidates(out, recorded, source), nil
}

// putValidation handles POST /validations - record a verdict (a BAS run posts here,
// or a human records a manual test). Admin-only when auth is enabled.
func (a *API) putValidation(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to record validations")
		return
	}
	var req validationRequest
	if !decodeDecision(w, r, &req) {
		return
	}
	if onListedPath(req.Outcome, req.Scope) && a.notAnalysedYet(w, r) {
		return
	}
	// A verdict recorded against another team's path pollutes the calibration that team
	// is graded by, and the features returned describe a path the caller cannot see.
	if !a.mayActOnPath(r.Context(), req.PathID) {
		writeJSONError(w, http.StatusNotFound, "attack path not found (or out of your scope)")
		return
	}
	rec, warning, err := a.recordVerdict(r.Context(), verdictFields{
		pathID: req.PathID, outcome: req.Outcome, scope: req.Scope, source: req.Source,
		evidence: req.Evidence, route: req.Route, detected: req.Detected, weightBasis: req.WeightBasis,
		predictedScore: req.PredictedScore, predictedCompromise: req.PredictedCompromise,
		hops: req.Hops, correlatedHops: req.CorrelatedHops, predictedPriority: req.PredictedPriority,
	})
	if err != nil {
		switch {
		case invalidVerdict(err):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, errHistoryAway):
			slog.Error("could not record validation", "err", err)
			sendAgain(w, errHistoryAway.Error()+" - see the server log. Nothing is recorded: send this again")
		default:
			notSaved(w, "could not record validation", err)
		}
		return
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "validation.put", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"id": rec.ID, "path": rec.PathID, "outcome": string(rec.Outcome), "source": rec.Source,
	})
	writeJSON(w, http.StatusOK, struct {
		validation.Record
		Warning string `json:"warning,omitempty"`
	}{rec, warning})
}

// invalidVerdict says that the verdict was refused for what it says, which its sender may read;
// any other error is the store's.
func invalidVerdict(err error) bool {
	return errors.Is(err, validation.ErrInvalidOutcome) ||
		errors.Is(err, validation.ErrInvalidScope) ||
		errors.Is(err, validation.ErrMissingSource) ||
		errors.Is(err, validation.ErrMissingPathID) ||
		errors.Is(err, validation.ErrNUL)
}

// importFinding is one verdict in a batch report - a superset of a single verdict
// that also allows referencing a live path by crown-jewel target (+ optional entry)
// when the BAS tool has no engine path id.
type importFinding struct {
	PathID              string   `json:"pathId"`
	Target              string   `json:"target"`
	From                string   `json:"from"`
	Outcome             string   `json:"outcome"`
	Scope               string   `json:"scope"`
	Detected            *bool    `json:"detected"`
	Route               string   `json:"route"`
	Evidence            string   `json:"evidence"`
	WeightBasis         string   `json:"weightBasis"`
	PredictedScore      *float64 `json:"predictedScore"`
	PredictedCompromise *float64 `json:"predictedCompromise"`
	PredictedPriority   *float64 `json:"predictedPriority"`
}

// importedPath names a path in the answer to a report.
type importedPath struct {
	PathID string `json:"pathId,omitempty"`
	Route  string `json:"route,omitempty"` // by all its nodes: several paths can join the same two
}

// importResult says what became of one finding: whoever sent the report sees which path the
// verdict was filed on, and which ones to choose from when several match.
type importResult struct {
	Status string `json:"status"` // recorded | unmatched | rejected
	importedPath
	Reason     string         `json:"reason,omitempty"`     // why on this path, or on none
	Candidates []importedPath `json:"candidates,omitempty"` // the first maxCandidates of them
}

const maxCandidates = 5

func importedAs(p basimport.PathInfo) importedPath {
	return importedPath{PathID: p.ID, Route: p.Through()}
}

// importValidations handles POST /validations/import - the push path for automatic
// BAS verdict ingestion: a red-team/BAS platform's post-run webhook posts a whole
// report (a source + many findings) and the server matches each finding to a path
// (basimport), captures the prediction, and records it - no per-finding round-trips and no
// client-side path matching. Admin-only. The response breaks findings into recorded,
// unmatched (a non-missed finding matched no path - a legitimate gap - or nothing says which
// one it is about), and rejected (the record was invalid, e.g. a bad outcome/scope -
// a client error), with one entry for each finding in results; if
// nothing recorded and everything was rejected it answers 400, not a cheerful 200. At a
// verdict that the store cannot save it stops and answers 500, with the entries so far; at one
// that needs the history while that cannot be read, 503.
func (a *API) importValidations(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to import validations")
		return
	}
	var req struct {
		Source   string          `json:"source"`
		Findings []importFinding `json:"findings"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(req.Findings) == 0 {
		writeJSONError(w, http.StatusBadRequest, "report has no findings")
		return
	}
	if slices.ContainsFunc(req.Findings, func(f importFinding) bool { return onListedPath(f.Outcome, f.Scope) }) && a.notAnalysedYet(w, r) {
		return
	}
	source := req.Source
	if source == "" {
		source = "bas-import"
	}
	// Three distinct outcomes, kept separate so a malformed report doesn't hide behind
	// "unmatched": recorded (stored), unmatched (a non-missed finding matched no live
	// path - a legitimate gap), and rejected (the record itself was invalid, e.g. a bad
	// outcome/scope - a client error worth surfacing).
	recorded, unmatched, rejected, unlisted := 0, 0, 0, 0
	var failed error // the store's: the findings from there on are not in results
	results := make([]importResult, len(req.Findings))
	paths, err := a.importPaths(r.Context(), source)
	if err != nil {
		slog.Error("validation store access failed", "err", err)
		sendAgain(w, "validation store unreachable - see the server log. Nothing is recorded: send this again")
		return
	}
	report := make([]basimport.Finding, len(req.Findings))
	for i, f := range req.Findings {
		report[i] = basimport.Finding{
			PathID: f.PathID, Target: f.Target, From: f.From,
			Outcome: validation.Outcome(f.Outcome), Scope: validation.Scope(f.Scope),
		}
	}
	filed := basimport.Resolve(paths, report)
	for i, f := range req.Findings {
		res := &results[i]
		if f.Outcome == string(validation.Missed) {
			f.Route = basimport.MissedRoute(f.Route, f.From, f.Target)
			res.importedPath = importedPath{PathID: f.PathID, Route: f.Route}
		} else {
			to := filed[i]
			if !to.OK {
				unmatched++ // no live path to reference; not an error, just nothing to grade
				res.Status, res.Reason = "unmatched", cmp.Or(to.Why, "no live path matches")
				for _, p := range to.Others[:min(len(to.Others), maxCandidates)] {
					res.Candidates = append(res.Candidates, importedAs(p))
				}
				continue
			}
			res.importedPath, res.Reason = importedAs(to.Path), to.Why
		}
		if !a.mayActOnPath(r.Context(), res.PathID) {
			unmatched++ // out of the caller's scope: indistinguishable from no live path
			*res = importResult{Status: "unmatched", Reason: "no live path matches"}
			continue
		}
		rec, warning, err := a.recordVerdict(r.Context(), verdictFields{
			pathID: res.PathID, outcome: f.Outcome, scope: f.Scope, source: source,
			evidence: f.Evidence, route: f.Route, detected: f.Detected, weightBasis: f.WeightBasis,
			predictedScore: f.PredictedScore, predictedCompromise: f.PredictedCompromise,
			predictedPriority: f.PredictedPriority,
		})
		if err != nil && !invalidVerdict(err) {
			failed, results = err, results[:i]
			break
		}
		if err != nil {
			rejected++ // the finding matched (or carried) a path but was invalid
			res.Status, res.Reason = "rejected", err.Error()
			continue
		}
		recorded++
		res.Status = "recorded"
		if res.Reason != "" && warning != "" {
			res.Reason += "; "
		}
		res.Reason += warning
		if rec.PredictedBy == validation.PredictedBySender && onListedPath(f.Outcome, f.Scope) {
			unlisted++ // of the recorded ones
		}
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "validation.import", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"source": source, "recorded": recorded, "unmatched": unmatched, "rejected": rejected,
	})
	// Nothing stored and every finding was a client error ⇒ 400, so a broken integration
	// gets told rather than a cheerful 200 with zero effect.
	status := http.StatusOK
	if recorded == 0 && rejected > 0 && unmatched == 0 {
		status = http.StatusBadRequest
	}
	answer := map[string]any{"recorded": recorded, "unmatched": unmatched, "rejected": rejected, "unlisted": unlisted, "results": results}
	if failed != nil {
		slog.Error("could not record validation", "err", failed, "recorded", recorded, "findings", len(req.Findings))
		status = http.StatusInternalServerError
		if errors.Is(failed, errHistoryAway) {
			status = http.StatusServiceUnavailable
			w.Header().Set("Retry-After", "30")
		}
		answer["error"] = fmt.Sprintf("could not record finding %d of %d - see the server log. Nothing from there on is recorded: send the whole report again, each test counts once", len(results)+1, len(req.Findings))
	}
	writeJSON(w, status, answer)
}

// deleteValidation handles DELETE /validations/{id}. Admin-only.
func (a *API) deleteValidation(w http.ResponseWriter, r *http.Request) {
	if !a.adminWritable(r) {
		writeJSONError(w, http.StatusForbidden, "admin role required to delete validations")
		return
	}
	// Addressed by record id, so the path it grades has to be resolved before the
	// mutation. Only for a scoped caller: an unrestricted one skips the read.
	if ids := a.scopedPathIDs(r.Context()); ids != nil {
		list, err := a.validation.List(r.Context(), tenantOf(r.Context()))
		if err != nil {
			slog.Error("validation store access failed", "err", err)
			writeJSONError(w, http.StatusServiceUnavailable, "validation store unreachable - see the server log")
			return
		}
		id := r.PathValue("id")
		found := false
		for _, rec := range list {
			if rec.ID == id && ids[rec.PathID] {
				found = true
				break
			}
		}
		if !found {
			writeJSONError(w, http.StatusNotFound, "validation not found (or out of your scope)")
			return
		}
	}
	if err := a.validation.Delete(r.Context(), tenantOf(r.Context()), r.PathValue("id")); err != nil {
		if errors.Is(err, validation.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "validation not found")
			return
		}
		notSaved(w, "could not delete validation", err)
		return
	}
	p := auth.PrincipalFromContext(r.Context())
	a.audit.Record(r.Context(), "validation.delete", p.Subject, p.Role.String(), p.Tenant, map[string]any{
		"id": r.PathValue("id"),
	})
	w.WriteHeader(http.StatusNoContent)
}
