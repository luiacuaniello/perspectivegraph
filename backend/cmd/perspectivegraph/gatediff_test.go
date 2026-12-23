package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
)

// A fake engine: it records which endpoints the gate called, answers /gate/impact with
// impact (or a plain 404 when nil - an engine older than 1.22), ingest with a batch-less
// 202, and prVerdict with an analysed, dated verdict.
type fakeEngine struct {
	mu     sync.Mutex
	calls  []string
	impact *gateVerdict
	query  string
	auth   string
}

func (f *fakeEngine) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		switch {
		case r.URL.Path == "/gate/impact":
			if f.impact == nil {
				http.NotFound(w, r) // the stdlib's text 404: no such route
				return
			}
			f.mu.Lock()
			f.query, f.auth = r.URL.RawQuery, r.Header.Get("Authorization")
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(f.impact)
		case strings.HasPrefix(r.URL.Path, "/ingest/"):
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"accepted_events":1}`))
		case r.URL.Path == "/graphql":
			at := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
			_, _ = w.Write([]byte(`{"data":{"prVerdict":{"analysed":true,"criticalPaths":2,"analysedAt":"` + at + `","paths":[]}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeEngine) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func diffOpts(srv *httptest.Server) serverOpts {
	return serverOpts{
		client: srv.Client(), api: srv.URL, ingest: srv.URL, token: "t0ken",
		source: "trivy", slug: "acme/payments", sha: "c0ffee", repo: "acme/payments",
		report: []byte(`{}`), attribution: "diff", timeout: 2 * time.Second, poll: 10 * time.Millisecond,
	}
}

// The default: the report goes to /gate/impact, the answer is the verdict, and nothing
// is ingested - a pull request's scan does not land in the live graph.
func TestTheGateComparesAndWritesNothing(t *testing.T) {
	f := &fakeEngine{impact: &gateVerdict{Attribution: "diff", Analysed: true, CriticalPaths: 1,
		Paths: []gatePath{{ID: "p", Change: "introduced"}}}}
	srv := f.server(t)
	v, err := serverVerdict(diffOpts(srv), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if v.Attribution != "diff" || v.CriticalPaths != 1 {
		t.Fatalf("verdict %+v", v)
	}
	if got := f.called(); len(got) != 1 || got[0] != "POST /gate/impact" {
		t.Errorf("calls = %v, want only POST /gate/impact", got)
	}
	if !strings.Contains(f.query, "slug=acme%2Fpayments") || !strings.Contains(f.query, "sha=c0ffee") || !strings.Contains(f.query, "source=trivy") {
		t.Errorf("query %q does not name the change", f.query)
	}
	if f.auth != "Bearer t0ken" {
		t.Errorf("authorization %q", f.auth)
	}
}

// An unknown verdict of the engine's on a plan nobody said the account of is worth a word: its
// resources may be all new, and the engine cannot tell where they land.
func TestTheGateAsksWhichAccountAPlanIsOf(t *testing.T) {
	f := &fakeEngine{impact: &gateVerdict{Attribution: "diff", Analysed: true, Incomplete: "outside the plan - security group sg-0a1 is opened to the internet on tcp/22, and what the plan does not describe - an instance, a load balancer - may use it"}}
	srv := f.server(t)
	for _, account := range []string{"", "111122223333"} {
		o := diffOpts(srv)
		o.account = account
		v, err := serverVerdict(o, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if _, advice := v.unsettled(); strings.Contains(advice, "say which account it is of (-account)") != (account == "") {
			t.Errorf("-account %q: advice %q", account, advice)
		}
	}
}

// -persist also records the report in the live graph - after the verdict, which was
// computed on the estate without it.
func TestTheGatePersistsAfterTheVerdictWhenAsked(t *testing.T) {
	f := &fakeEngine{impact: &gateVerdict{Attribution: "diff", Analysed: true}}
	srv := f.server(t)
	o := diffOpts(srv)
	o.persist = true
	if _, err := serverVerdict(o, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := f.called(); len(got) != 2 || got[0] != "POST /gate/impact" || got[1] != "POST /ingest/trivy" {
		t.Errorf("calls = %v, want the comparison, then the ingest", got)
	}
}

// An engine older than 1.22 has no /gate/impact: the gate falls back to the per-commit
// record - ingest, then prVerdict - and says so in the verdict.
func TestTheGateFallsBackOnAnOlderEngine(t *testing.T) {
	f := &fakeEngine{} // no impact: plain 404
	srv := f.server(t)
	var log bytes.Buffer
	v, err := serverVerdict(diffOpts(srv), &log)
	if err != nil {
		t.Fatal(err)
	}
	if v.Attribution != "commit" || !v.Analysed || v.CriticalPaths != 2 {
		t.Fatalf("verdict %+v, want the engine's per-commit record", v)
	}
	got := f.called()
	if len(got) < 3 || got[0] != "POST /gate/impact" || got[1] != "POST /ingest/trivy" || got[2] != "POST /graphql" {
		t.Errorf("calls = %v", got)
	}
	if !strings.Contains(log.String(), "predates POST /gate/impact") {
		t.Errorf("the fallback was silent: %q", log.String())
	}
}

// A 404 that is the engine's own answer - an unknown collector - is an error, not an old
// engine: falling back would ingest a report the engine cannot parse.
func TestAnEngineRefusalIsNotMistakenForAnOldEngine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"unknown collector: trivvy"}`))
	}))
	t.Cleanup(srv.Close)
	if _, err := serverVerdict(diffOpts(srv), io.Discard); err == nil || !strings.Contains(err.Error(), "unknown collector") {
		t.Fatalf("err = %v, want the engine's refusal", err)
	}
}

// With no report there is nothing to compare: the gate reads the engine's record of the
// commit, as a poll-only gate always did.
func TestAGateWithoutAReportReadsTheRecord(t *testing.T) {
	f := &fakeEngine{impact: &gateVerdict{Attribution: "diff"}}
	srv := f.server(t)
	o := diffOpts(srv)
	o.report = nil
	v, err := serverVerdict(o, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if v.Attribution != "commit" {
		t.Errorf("attribution %q, want commit", v.Attribution)
	}
	for _, c := range f.called() {
		if c != "POST /graphql" {
			t.Errorf("unexpected call %s: poll-only must not compare or ingest", c)
		}
	}
}

// Local mode, the same comparison: the base branch's scan is already what runs, so the
// pull request's identical scan opens nothing - while the per-commit rule blocks it.
func TestLocalModeComparesWithWhatRunsNow(t *testing.T) {
	o := baseOpts(t)
	o.reports = []reportSpec{trivySampleSpec(t)}
	o.baseReports = []reportSpec{trivySampleSpec(t)}

	diff, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Attribution != "diff" || !diff.Analysed || diff.CriticalPaths != 0 || diff.Preexisting == 0 {
		t.Fatalf("diff verdict %+v, want analysed, nothing opened, the existing route noted", diff)
	}

	o.attribution = "commit"
	commit, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if commit.Attribution != "commit" || commit.CriticalPaths == 0 {
		t.Fatalf("commit verdict %+v, want the route through the commit counted", commit)
	}
}

// Without the base branch's scan the estate knows none of the image's findings, so the
// routes they open count against the change - the honest reading of what was given.
func TestLocalModeWithoutABaseScanCountsTheScansRoutes(t *testing.T) {
	o := baseOpts(t)
	o.reports = []reportSpec{trivySampleSpec(t)}
	v, err := localVerdict(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if v.CriticalPaths == 0 || v.Paths[0].Change != "introduced" {
		t.Fatalf("verdict %+v, want the scan's route counted as introduced", v)
	}
}

func TestTheGateSaysWhyEachRouteCounts(t *testing.T) {
	var b bytes.Buffer
	printGateVerdict(&b, gateVerdict{Attribution: "diff", Analysed: true, Reachable: true, CriticalPaths: 3, Preexisting: 4,
		Paths: []gatePath{
			{Priority: 81, Change: "introduced", Nodes: []gateNode{{Name: "alb"}, {Name: "ledger"}}},
			{Priority: 60, Change: "worsened", Score: 0.62, PreviousScore: 0.18, Nodes: []gateNode{{Name: "alb"}, {Name: "admin"}}},
			{Priority: 40, Change: "introduced", Redacted: true},
		}}, "acme/payments", "c0ffee", 0)
	out := b.String()
	for _, want := range []string{
		"this change opens or worsens 3 critical attack path(s)",
		"[P81] new: alb -> ledger",
		"[P60] worse, 18% -> 62%: alb -> admin",
		"[P40] new: a route outside the applications this token may read",
		"4 existing route(s) run through the change's assets",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	b.Reset()
	printGateVerdict(&b, gateVerdict{Attribution: "diff", Analysed: true, Reachable: false}, "acme/payments", "c0ffee", 0)
	if !strings.Contains(b.String(), "opens or worsens no critical attack path") || !strings.Contains(b.String(), "can be reached from an attack seed") {
		t.Errorf("clean, unreachable change reads:\n%s", b.String())
	}

	// One that -max-critical lets through is said to be there, and named.
	for attribution, count := range map[string]string{"diff": "this change opens or worsens 1 critical attack path(s)", "commit": "1 critical attack path(s) run through this commit"} {
		b.Reset()
		printGateVerdict(&b, gateVerdict{Attribution: attribution, Analysed: true, Reachable: true, CriticalPaths: 1,
			Paths: []gatePath{{Priority: 81, Change: "introduced", Nodes: []gateNode{{Name: "alb"}, {Name: "ledger"}}}}}, "acme/payments", "c0ffee", 2)
		if out := b.String(); !strings.HasPrefix(out, "CLEAN ") || !strings.Contains(out, count+", and -max-critical lets 2 through") || !strings.Contains(out, "[P81] new: alb -> ledger") || strings.Contains(out, "no critical") {
			t.Errorf("a route within -max-critical (attribution %s) reads:\n%s", attribution, out)
		}
		// So is one beside what is not known, where the verdict is that it is not known.
		b.Reset()
		printGateVerdict(&b, gateVerdict{Attribution: attribution, Analysed: true, Reachable: true, CriticalPaths: 1, Incomplete: impact.IncompleteReason([]string{"aws_iam_policy.p: its text"}, nil, nil),
			Paths: []gatePath{{Priority: 81, Change: "introduced", Nodes: []gateNode{{Name: "alb"}, {Name: "ledger"}}}}}, "acme/payments", "c0ffee", 2)
		if out := b.String(); !strings.HasPrefix(out, "UNKNOWN ") || !strings.Contains(out, "Of what is known, "+count+", and -max-critical lets 2 through:\n  [P81] new: alb -> ledger\n  This is NOT a clean result.") {
			t.Errorf("a route within -max-critical beside what is not known (attribution %s) reads:\n%s", attribution, out)
		}
	}
	// And one that found no route says nothing of the limit.
	b.Reset()
	printGateVerdict(&b, gateVerdict{Attribution: "diff", Analysed: true, Reachable: true, Incomplete: impact.IncompleteReason([]string{"aws_iam_policy.p: its text"}, nil, nil)}, "acme/payments", "c0ffee", 2)
	if out := b.String(); !strings.HasPrefix(out, "UNKNOWN ") || strings.Contains(out, "-max-critical") || strings.Contains(out, "Of what is known") {
		t.Errorf("an unknown verdict without a route reads:\n%s", out)
	}
}

// When the engine already held the commit, the routes count per commit, and the verdict
// must not claim the change opened them.
func TestARecordedCommitIsNotSaidToOpenRoutes(t *testing.T) {
	var b bytes.Buffer
	printGateVerdict(&b, gateVerdict{Attribution: "diff", Analysed: true, Reachable: true, Recorded: true, CriticalPaths: 1,
		Paths: []gatePath{{Priority: 39, Change: "recorded", Nodes: []gateNode{{Name: "alb"}, {Name: "vault"}}}}}, "acme/payments", "c0ffee", 0)
	out := b.String()
	if strings.Contains(out, "opens or worsens") || !strings.Contains(out, "1 critical attack path(s) count against this change") ||
		!strings.Contains(out, "[P39] through this commit: alb -> vault") || !strings.Contains(out, "already held this commit") {
		t.Errorf("recorded verdict reads:\n%s", out)
	}
}

// A route that was found is a route, whatever else is not known: neither an asset that
// carries the commit nor the whole estate is needed to have seen it. Only the per-commit rule
// may list routes that are not this report's, while it waits for the engine to read it.
func TestARouteFoundIsNotUnknown(t *testing.T) {
	for _, c := range []struct {
		name string
		v    gateVerdict
		most int
		want bool
	}{
		{"a route between assets that do not carry the commit", gateVerdict{Attribution: "diff", CriticalPaths: 1}, 0, false},
		{"as many of them as are let through", gateVerdict{Attribution: "diff", CriticalPaths: 1}, 1, true},
		{"a route, with the estate read in part", gateVerdict{Attribution: "diff", Analysed: true, CriticalPaths: 1, Incomplete: "throttled"}, 0, false},
		{"the same under the per-commit rule", gateVerdict{Attribution: "commit", Analysed: true, CriticalPaths: 1, Incomplete: "throttled"}, 0, false},
		{"as many as are let through, with the estate read in part", gateVerdict{Attribution: "diff", Analysed: true, CriticalPaths: 1, Incomplete: "throttled"}, 1, true},
		{"the routes the engine has of the commit until it reads the report", gateVerdict{Attribution: "commit", CriticalPaths: 1}, 0, true},
		{"none, and all of it read", gateVerdict{Attribution: "diff", Analysed: true}, 0, false},
		{"none, and nothing read", gateVerdict{Attribution: "diff"}, 0, true},
	} {
		if got := c.v.unknown(c.most); got != c.want {
			t.Errorf("%s: unknown = %v, want %v", c.name, got, c.want)
		}
	}
}
