package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/remediation"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
)

// The remediation plan, and what is left open once its changes are made. The plan counts the
// listed routes each fix touches. Another route can join the same two assets, so the count says
// what to do first and not what is left: that takes a search of the graph without the edges.

// openAfterFixes is for how many changes, from the top of the plan, what they leave open is
// counted. Each one is a search of the whole graph, and nobody reads further to decide.
const openAfterFixes = 10

// openAfterTime is how long one request searches for it: a tenth of a second for the ten on a
// graph of a thousand assets, several seconds on one of ten thousand. What is not counted by
// then is null, and the next request goes on from there.
const openAfterTime = 5 * time.Second

// plannedFix is a fix with its place in the plan.
type plannedFix struct {
	remediation.Fix
	at   int
	left func() []int // the open routes left after each of the first changes, as far as counted
}

// openAfter is nil when it was not counted.
func (f plannedFix) openAfter() any {
	if left := f.left(); f.at < len(left) {
		return left[f.at]
	}
	return nil
}

// plan is the remediation plan for the open routes the caller may read, or for one
// application's. A suppressed route is not in it: somebody decided to leave that one as it is.
func (v view) plan(app string) ([]plannedFix, error) {
	suppressed, err := v.suppressions()
	if err != nil {
		return nil, err
	}
	var open []analyzer.AttackPath
	for _, ap := range v.latest() {
		if _, off := suppressed[ap.ID]; !off && (app == "" || pathMatchesApp(ap, app)) {
			open = append(open, ap)
		}
	}
	fixes := remediation.Plan(open)
	left := sync.OnceValue(func() []int { return v.openAfter(fixes, suppressed) })
	plan := make([]plannedFix, len(fixes))
	for i, f := range fixes {
		plan[i] = plannedFix{Fix: f, at: i, left: left}
	}
	return plan, nil
}

// decided is the ids of the routes somebody suppressed or refuted, by the rule the passes list
// routes by.
func (v view) decided() (map[string]bool, error) { return v.a.analyzer.Decided(v.ctx, v.tenant) }

// openAfter counts the open routes left after each of the first changes of a plan, each made on
// top of the ones above it: all of the caller's, as posture counts activePaths, whichever
// application the plan is for. It returns what it could count in the time there is.
func (v view) openAfter(plan []remediation.Fix, suppressed map[string]suppress.Record) []int {
	plan = plan[:min(len(plan), openAfterFixes)]
	ctx, cancel := context.WithTimeout(v.ctx, openAfterTime)
	defer cancel()
	decided, err := v.decided()
	if err != nil {
		slog.Warn("what the plan's changes leave open is not counted: the suppressions and test verdicts cannot be read", "err", err)
		return nil
	}

	// The same pass, plan and decisions give the same counts, whoever asks.
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%q %q %q", v.tenant, v.apps, v.status().Fingerprint)
	for _, f := range plan {
		_, _ = fmt.Fprintf(h, " %q %q", f.Suggestion.Cuts, f.Suggestion.Target)
	}
	_, _ = fmt.Fprintf(h, " %q %q", slices.Sorted(maps.Keys(decided)), slices.Sorted(maps.Keys(suppressed)))
	key := string(h.Sum(nil))
	run := v.a.fixRuns.run(key)

	// One request searches, and one that wants the same waits for it.
	select {
	case run.busy <- struct{}{}:
		defer func() { <-run.busy }()
	case <-ctx.Done():
		return run.counted()
	}
	if len(run.counted()) == len(plan) {
		return run.counted()
	}
	snap, err := v.a.rawSnapshot(v.ctx)
	if err != nil {
		return run.counted()
	}
	// An error is the request's budget or a busy server: what is counted stands.
	_, _ = v.a.heavy(ctx, "openafter|"+key, func(ctx context.Context) (any, error) {
		for i, f := range plan {
			if ctx.Err() != nil {
				break
			}
			snap = f.Suggestion.AppliedTo(snap)
			if i < len(run.counted()) {
				continue // an earlier request got this far
			}
			n := 0
			for _, ap := range analyzer.Listed(ctx, snap, decided) {
				if _, off := suppressed[ap.ID]; !off && (!v.restricted() || pathMatchesAnyApp(ap, v.apps)) {
					n++
				}
			}
			if ctx.Err() != nil {
				break // the search may have stopped short
			}
			run.add(n)
		}
		return nil, nil
	})
	return run.counted()
}

// fixRuns keeps the counts of openAfter, so that a pass's are searched for once and not for
// every page that shows the plan.
type fixRuns struct {
	mu   sync.Mutex
	runs map[string]*fixRun
}

// maxFixRuns bounds how many are kept. A pass makes one for each plan somebody asks for - an
// application's, a caller's - and the ones before it are of no more use.
const maxFixRuns = 64

func (r *fixRuns) run(key string) *fixRun {
	r.mu.Lock()
	defer r.mu.Unlock()
	run := r.runs[key]
	if run == nil {
		if r.runs == nil || len(r.runs) >= maxFixRuns {
			r.runs = map[string]*fixRun{}
		}
		run = &fixRun{busy: make(chan struct{}, 1)}
		r.runs[key] = run
	}
	return run
}

// fixRun is one plan's: the open routes left after each change, as far as they are counted.
type fixRun struct {
	busy chan struct{} // held by the request that is counting
	mu   sync.Mutex
	left []int
}

func (r *fixRun) counted() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.left
}

func (r *fixRun) add(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.left = append(r.left, n)
}
