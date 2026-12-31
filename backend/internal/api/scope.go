package api

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/broker"
	"github.com/luiacuaniello/perspectivegraph/internal/coverage"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	"github.com/luiacuaniello/perspectivegraph/internal/policy"
	"github.com/luiacuaniello/perspectivegraph/internal/search"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	tnt "github.com/luiacuaniello/perspectivegraph/internal/tenant"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// What a caller may read is decided here, once: the caller's tenant, and what a caller
// limited to some applications may see. The GraphQL resolvers read through view and take a
// tenant or an application list from nowhere else - TestResolversReadThroughTheView fails
// on a schema file that asks the request context for one, or reads a store directly.
//
// A tenant has one spelling, the normalized one (tenant.Normalize), which authentication
// gives the principal and every store keys by. It used to have two: the governance stores
// and the coverage ledger were read under the tenant as its token spelt it, the history
// under the normalized form, and the October fixes to search and history were resolvers
// that read a store under the other spelling and found nothing.

// scoped is who is asking.
type scoped struct {
	// tenant is the caller's tenant, normalized: "Acme-Corp" is "acme_corp" here.
	tenant string
	// apps is the caller's application allowlist; empty is unrestricted.
	apps []string
}

func scopeOf(ctx context.Context) scoped {
	p := auth.PrincipalFromContext(ctx)
	// Authentication normalizes already; normalizing again keeps a principal made
	// anywhere else - a test, an open instance's default - on the same spelling.
	return scoped{tenant: tnt.Normalize(p.Tenant), apps: p.Apps}
}

// restricted reports whether the caller is limited to some applications.
func (s scoped) restricted() bool { return len(s.apps) > 0 }

// tenantOf is the caller's tenant, normalized.
func tenantOf(ctx context.Context) string { return scopeOf(ctx).tenant }

// allowedApps is the caller's application allowlist (empty = unrestricted).
func allowedApps(ctx context.Context) []string { return scopeOf(ctx).apps }

// view is what one request may read: each store under the key it is written with, and the
// graph and the paths limited to the caller's applications.
type view struct {
	a   *API
	ctx context.Context
	scoped
}

func (a *API) view(ctx context.Context) view {
	return view{a: a, ctx: ctx, scoped: scopeOf(ctx)}
}

// ── the graph and the paths, limited to the caller's applications ──

// snapshot returns the per-request graph snapshot, restricted to the caller's allowed
// applications when the principal is app-scoped.
func (v view) snapshot() (graph.Snapshot, error) {
	snap, err := v.a.rawSnapshot(v.ctx)
	if err != nil {
		return snap, err
	}
	if v.restricted() {
		nodes, edges := filterByApps(snap, v.apps)
		return graph.Snapshot{Nodes: nodes, Edges: edges}, nil
	}
	return snap, nil
}

// latest is the analyzer's latest attack paths, restricted to the ones touching the
// caller's allowed applications.
func (v view) latest() []analyzer.AttackPath {
	paths := v.a.analyzer.Latest(v.tenant)
	if !v.restricted() {
		return paths
	}
	out := make([]analyzer.AttackPath, 0, len(paths))
	for _, p := range paths {
		if pathMatchesAnyApp(p, v.apps) {
			out = append(out, p)
		}
	}
	return out
}

// commitPass is the tenant's latest pass, its paths limited to the caller's, and whether
// it analysed commit (slug, sha) as far as the caller may see: the pass read an asset
// carrying the commit and, for a caller limited to some applications, one of those
// assets is in them. One read of the pass, so its paths and its date agree with the
// answer - and an unrestricted caller, the gate polling every few seconds, no longer
// loads the whole graph to ask.
func (v view) commitPass(slug, sha string) (analyzer.Pass, bool, error) {
	pass := v.a.analyzer.Pass(v.tenant)
	seen := pass.CommitNodes(slug, sha)
	if !v.restricted() {
		return pass, len(seen) > 0, nil
	}
	mine := make([]analyzer.AttackPath, 0, len(pass.Paths))
	for _, p := range pass.Paths {
		if pathMatchesAnyApp(p, v.apps) {
			mine = append(mine, p)
		}
	}
	pass.Paths = mine
	if len(seen) == 0 {
		return pass, false, nil
	}
	snap, err := v.snapshot()
	if err != nil {
		return analyzer.Pass{}, false, err
	}
	visible := make(map[string]bool, len(snap.Nodes))
	for _, n := range snap.Nodes {
		visible[n.ID] = true
	}
	for _, id := range seen {
		if visible[id] {
			return pass, true, nil
		}
	}
	return pass, false, nil
}

// shownPaths is latest as the tests leave it (tested). What GRADES the ranking - the Priority
// captured with a verdict - reads latest instead, which carries none, so a verdict can never
// be graded against a ranking it already moved.
func (v view) shownPaths() []analyzer.AttackPath { return v.tested(v.latest()) }

// tested is paths re-banded by the red-team and BAS verdicts recorded on them
// (analyzer.ApplyVerdicts): the order and bands of every list a person reads.
func (v view) tested(paths []analyzer.AttackPath) []analyzer.AttackPath {
	if v.a.validation == nil || len(paths) == 0 {
		return paths
	}
	records, err := v.a.validation.List(v.ctx, v.tenant)
	v.logUnread("the test results of the attack paths", err)
	if err != nil {
		return paths
	}
	current := validation.Current(records)
	return analyzer.ApplyVerdicts(paths, func(id string) (analyzer.Verdict, bool) {
		r, ok := current[id]
		return analyzer.Verdict{Outcome: string(r.Outcome), Source: r.Source}, ok
	})
}

// pathIDs is the set of attack-path ids the caller may act on, or nil when the caller is
// unrestricted.
//
// The governance stores - suppressions, tickets, validations - are keyed by path id and
// scoped by TENANT alone, so before this an app-scoped admin could suppress a path
// belonging to another team's application: hiding a real finding from the people
// responsible for it, silently. That is the same boundary latest enforces on reads,
// applied to the records that reference those paths.
//
// nil for an unrestricted caller is deliberate: every call site skips the work entirely,
// so the single-team deployment - which is most of them - pays nothing and behaves
// exactly as before.
func (v view) pathIDs() map[string]bool {
	if !v.restricted() {
		return nil
	}
	paths := v.latest()
	ids := make(map[string]bool, len(paths))
	for _, p := range paths {
		ids[p.ID] = true
	}
	return ids
}

// mayActOnPath reports whether the caller may read or write a governance record for
// pathID. An app-scoped caller may only reach paths currently surfaced within its
// applications: a path that is no longer live cannot be attributed to an application,
// so it is refused rather than guessed at.
func (v view) mayActOnPath(pathID string) bool {
	ids := v.pathIDs()
	return ids == nil || ids[pathID]
}

// ownTickets keeps the tickets that the caller may see and close: those on its paths, and
// those on a path that was one of them when the ticket was opened. A path that is closed is in
// no application any more, and a ticket is there to be closed after it.
func (v view) ownTickets(list []ticket.Ticket) []ticket.Ticket {
	ids := v.pathIDs()
	if ids == nil {
		return list
	}
	return slices.DeleteFunc(slices.Clone(list), func(t ticket.Ticket) bool {
		return !ids[t.PathID] && !slices.ContainsFunc(t.Apps, func(app string) bool { return slices.Contains(v.apps, app) })
	})
}

// violations is the policy invariants currently violated, those touching the caller's
// applications when it is limited to some.
func (v view) violations() []policy.Violation {
	all := v.a.analyzer.Violations(v.tenant)
	if !v.restricted() {
		return all
	}
	out := all[:0:0]
	for _, viol := range all {
		for _, n := range viol.Nodes {
			if nodeMatchesAnyApp(n, v.apps) {
				out = append(out, viol)
				break
			}
		}
	}
	return out
}

// violationRow is a violation as the API lists it, with how many its invariant has.
type violationRow struct {
	policy.Violation
	total int
}

// firstOfEach is the first violations of each invariant, at most limit; all when it is 0.
func firstOfEach(all []policy.Violation, limit int) []violationRow {
	total, listed := map[string]int{}, map[string]int{}
	for _, v := range all {
		total[v.InvariantID]++
	}
	rows := []violationRow{}
	for _, v := range all {
		if listed[v.InvariantID]++; limit <= 0 || listed[v.InvariantID] <= limit {
			rows = append(rows, violationRow{v, total[v.InvariantID]})
		}
	}
	return rows
}

// latestRisk is the risk simulation as of the latest pass: the analyzer's own, and for a caller
// limited to some applications one of its part of the graph, which the query also simulates when
// it has arguments. That caller used to get the tenant's probabilities over its own few crown
// jewels: 5.8 of them expected to fall, where it was shown 4.
func (v view) latestRisk() (analyzer.RiskSimulation, error) {
	risk := v.a.analyzer.LatestRisk(v.tenant)
	if !v.restricted() || len(risk.CrownJewels) == 0 {
		return risk, nil
	}
	return v.partRisk()
}

// notAllClear says why it is not an all-clear that none of the caller's paths is open
// (analyzer.NotAllClear). It is empty while one is.
func (v view) notAllClear(paths []analyzer.AttackPath, suppressed map[string]suppress.Record) (string, error) {
	open := func(p analyzer.AttackPath) bool { _, off := suppressed[p.ID]; return !off }
	if slices.ContainsFunc(paths, open) {
		return "", nil
	}
	snap, err := v.snapshot()
	if err != nil {
		return "", err
	}
	var others []analyzer.AttackPath
	if v.restricted() { // none of its own is open, so what is open is not listed for this caller
		others = slices.DeleteFunc(v.a.analyzer.Latest(v.tenant), func(p analyzer.AttackPath) bool { return !open(p) })
	}
	return analyzer.NotAllClear(snap.Nodes, others, v.a.analyzer.LatestRisk(v.tenant), v.restricted()), nil
}

// maxHits is the most hits that one search of the index may ask for (OpenSearch's
// index.max_result_window).
const maxHits = 10_000

// find runs a full-text search and keeps the hits for assets of the caller's part of the graph.
// The index is only added to, so it has assets that are gone, and it has those of applications
// the caller may not see. Both take up places in an answer, so find asks for more until size
// hits are left or the index has no more.
func (v view) find(query string, size int) ([]search.Hit, error) {
	if size < 1 {
		size = 25
	}
	snap, err := v.snapshot()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(snap.Nodes))
	for _, n := range snap.Nodes {
		seen[n.ID] = true
	}
	for ask := size; ; ask = min(4*ask, maxHits) {
		hits, err := v.a.search.Search(v.ctx, v.tenant, query, ask)
		if err != nil {
			return nil, err
		}
		last := len(hits) < ask || ask >= maxHits
		hits = slices.DeleteFunc(hits, func(h search.Hit) bool { return !seen[h.ID] })
		if last || len(hits) >= size {
			return hits[:min(size, len(hits))], nil
		}
	}
}

// searchEnabled reports whether a full-text index is configured.
func (v view) searchEnabled() bool { return v.a.search.Enabled() }

// ── governance records, under the tenant as its token spells it ──

func (v view) suppression(pathID string) (suppress.Record, bool, error) {
	return v.a.suppress.Get(v.ctx, v.tenant, pathID)
}

func (v view) suppressions() (map[string]suppress.Record, error) {
	return v.a.suppress.ActiveSet(v.ctx, v.tenant)
}

func (v view) openTicket(pathID string) (ticket.Ticket, bool, error) {
	return v.a.ticket.OpenForPath(v.ctx, v.tenant, pathID)
}

// pastDecisions is what was decided on the paths and holds no longer, by path id.
type pastDecisions struct {
	lapsed map[string]suppress.Record // the suppression whose time has run out
	closed map[string]ticket.Ticket   // the last ticket, where none is open
}

// past reads both boards once for a request: asked path by path, one page of the list would
// be hundreds of queries.
func (v view) past() (pastDecisions, error) {
	l, ok := v.ctx.Value(snapCtxKey{}).(*snapshotLoader)
	if !ok {
		return v.readPast() // tests, embedded use
	}
	l.pastOnce.Do(func() { l.past, l.pastErr = v.readPast() })
	return l.past, l.pastErr
}

func (v view) readPast() (pastDecisions, error) {
	out := pastDecisions{lapsed: map[string]suppress.Record{}, closed: map[string]ticket.Ticket{}}
	decisions, err := v.a.suppress.List(v.ctx, v.tenant)
	if err != nil {
		return out, err
	}
	now := time.Now()
	for _, r := range decisions {
		if r.Expired(now) {
			out.lapsed[r.PathID] = r
		}
	}
	tickets, err := v.a.ticket.List(v.ctx, v.tenant)
	if err != nil {
		return out, err
	}
	closed := func(t ticket.Ticket) time.Time {
		if t.ClosedAt == nil {
			return time.Time{}
		}
		return *t.ClosedAt
	}
	open := map[string]bool{}
	for _, t := range tickets {
		if t.Status == ticket.StatusOpen {
			open[t.PathID] = true
		} else if last, ok := out.closed[t.PathID]; !ok || closed(t).After(closed(last)) {
			out.closed[t.PathID] = t
		}
	}
	for id := range open {
		delete(out.closed, id)
	}
	return out, nil
}

// fingerprint is the pass's and, behind it, a mark of the decisions, the tickets and the test
// results. They are not in the graph, so a page that polls the pass alone goes on showing what a
// colleague has changed. The mark is a sum: not every store lists its records in one order.
//
// Where one of the three cannot be read, a fixed word stands in place of the mark. An error would
// take the whole status from the page, which could then not show what can be read.
func (v view) fingerprint(pass string) string {
	if pass == "" {
		return ""
	}
	var mark uint64
	add := func(record ...any) {
		h := fnv.New64a()
		_, _ = fmt.Fprintf(h, "%#v", record)
		mark += h.Sum64()
	}
	at := func(t *time.Time) int64 {
		if t == nil {
			return 0
		}
		return t.UnixMicro()
	}
	now := time.Now()
	decisions, errDecisions := v.a.suppress.List(v.ctx, v.tenant)
	for _, r := range decisions {
		add(r.PathID, r.Reason, r.Owner, r.Note, at(&r.CreatedAt), at(r.ExpiresAt), r.Expired(now))
	}
	tickets, errTickets := v.a.ticket.List(v.ctx, v.tenant)
	for _, t := range tickets {
		add(t.ID, t.PathID, t.Owner, t.Status, t.ExternalURL, at(t.ClosedAt), at(t.SentAt), t.SendError)
	}
	tests, errTests := v.a.validation.Mark(v.ctx, v.tenant)
	if tests != "" {
		add(tests)
	}
	err := errors.Join(errDecisions, errTickets, errTests)
	v.logUnread("the suppressions, tickets or test results", err)
	switch {
	case err != nil:
		return pass + ":unread"
	case mark == 0:
		return pass
	}
	return pass + ":" + strconv.FormatUint(mark, 16)
}

// logUnread says once that something kept about a tenant cannot be read, and once that it can be
// again: every open page asks every few seconds. A request whose page has gone says nothing of it.
func (v view) logUnread(what string, err error) {
	if errors.Is(v.ctx.Err(), context.Canceled) {
		return
	}
	key := [2]string{v.tenant, what}
	if err == nil {
		if _, was := v.a.unread.LoadAndDelete(key); was {
			slog.Info(what+" can be read again", "tenant", v.tenant)
		}
	} else if _, said := v.a.unread.LoadOrStore(key, true); !said {
		slog.Warn(what+" cannot be read: the dashboard shows the rest", "tenant", v.tenant, "err", err)
	}
}

func (v view) verdict(pathID string) (validation.Record, bool, error) {
	return v.a.validation.Get(v.ctx, v.tenant, pathID)
}

// validationMetrics and calibration measure the engine across the tenant. They name
// nothing, so they are not limited to the caller's applications - a decision held by
// TestValidationsBoardIsScopedButItsAggregatesAreNot.
func (v view) validationMetrics() (validation.Metrics, error) {
	return v.a.validation.Metrics(v.ctx, v.tenant)
}

func (v view) calibration() (validation.Calibration, error) {
	return v.a.validation.Calibration(v.ctx, v.tenant)
}

// ── the analyzer's and the feeds' aggregates of the tenant, which name nothing ──

func (v view) status() analyzer.Status { return v.a.analyzer.Status(v.tenant) }

// commitStanding is how one route stands with one commit under the rule the engine's own
// commit status applies: the ledger's verdict, for the caller's tenant. A nil ledger is the
// per-commit rule, where every route through the commit counts.
func (v view) commitStanding(slug, sha string, p analyzer.AttackPath) impact.Verdict {
	return v.a.ledger.Judge(v.tenant, slug, sha, p)
}

// attribution names that rule, as PR_ATTRIBUTION does.
func (v view) attribution() string {
	if v.a.ledger.Enabled() {
		return "diff"
	}
	return "commit"
}

// violationCount is how many violations the caller can list.
func (v view) violationCount() int { return len(v.violations()) }

// feeds is what the tenant's graph was built from. Why a connector fails can name accounts
// and roles, so a caller limited to some applications learns only that it does.
func (v view) feeds() []coverage.Source {
	out := v.a.coverage.Snapshot(v.tenant)
	if v.restricted() {
		for i := range out {
			out[i].Error = ""
		}
	}
	return out
}

// batch is the progress of an ingest batch the caller's tenant sent. Another tenant's, like
// an unknown id, is not there: the caller learns nothing about it.
func (v view) batch(id string) (broker.BatchStatus, bool, error) {
	if v.a.batches == nil {
		return broker.BatchStatus{}, false, nil
	}
	st, err := v.a.batches.BatchStatus(v.ctx, id)
	if err != nil {
		return broker.BatchStatus{}, false, err
	}
	if st.Messages == 0 || graph.NormalizeTenant(st.Tenant) != v.tenant {
		return broker.BatchStatus{}, false, nil
	}
	return st, true, nil
}

// ── the history ──

func (v view) pathHistory(pathID string) (history.PathRecord, bool, error) {
	return v.a.history.Get(v.tenant, pathID)
}

func (v view) postureHistory(points int) historyView {
	return historyView{
		Trend:      v.a.history.Trend(v.tenant, points),
		Stats:      v.a.history.Stats(v.tenant),
		Persistent: v.a.history.Persistent(),
	}
}

// suppressedListed counts the tenant's listed paths that are suppressed now.
func (v view) suppressedListed() (int, error) {
	suppressed, err := v.suppressions()
	n := 0
	for _, p := range v.a.analyzer.Latest(v.tenant) {
		if _, off := suppressed[p.ID]; off {
			n++
		}
	}
	return n, err
}

func (v view) calibrationTrend(limit int) []history.CalibrationSample {
	return v.a.history.CalibrationTrend(v.tenant, limit)
}

// The API's own reads, for the REST handlers: the same as the resolvers'.

func (a *API) snapshot(ctx context.Context) (graph.Snapshot, error) { return a.view(ctx).snapshot() }

func (a *API) scopedLatest(ctx context.Context) []analyzer.AttackPath { return a.view(ctx).latest() }

func (a *API) scopedPathIDs(ctx context.Context) map[string]bool { return a.view(ctx).pathIDs() }

func (a *API) mayActOnPath(ctx context.Context, pathID string) bool {
	return a.view(ctx).mayActOnPath(pathID)
}
