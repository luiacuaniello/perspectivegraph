package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/action"
	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type fakeOpener struct {
	enabled bool
	refuses bool
	called  bool
	req     action.OpenPRRequest
}

func (f *fakeOpener) Enabled() bool      { return f.enabled }
func (f *fakeOpener) Allows(string) bool { return !f.refuses }
func (f *fakeOpener) OpenPR(_ context.Context, req action.OpenPRRequest) (action.PullRequest, error) {
	pr := action.PullRequest{URL: "https://github.com/acme/web/pull/7", Existing: f.called}
	if !f.called {
		pr.Files = len(req.Files)
	}
	f.called = true
	f.req = req
	return pr, nil
}

// seedPRPath puts an internet→container→crown-jewel path (with PR repo context)
// in the default tenant and runs one analyzer pass; returns the path id.
func seedPRPath(t *testing.T, a *API) string {
	t.Helper()
	ctx := context.Background()
	store, err := a.manager.For(ctx, auth.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	must := func(e error) {
		if e != nil {
			t.Fatal(e)
		}
	}
	must(store.UpsertNode(ctx, ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "alb",
		Properties: map[string]any{ontology.PropInternetExposed: true, ontology.PropRepoSlug: "acme/web", ontology.PropCommitSHA: "abc123"}}))
	must(store.UpsertNode(ctx, ontology.Node{ID: "c1", Label: ontology.LabelContainer, Name: "web"}))
	must(store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "admin",
		Properties: map[string]any{ontology.PropCrownJewel: true}}))
	must(store.UpsertEdge(ctx, ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: "c1", ExploitProbability: 0.9}))
	must(store.UpsertEdge(ctx, ontology.Edge{Type: ontology.EdgeAssumes, From: "c1", To: "role", ExploitProbability: 0.8}))

	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go func() { _ = a.analyzer.Run(runCtx) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ps := a.analyzer.Latest(auth.DefaultTenant); len(ps) > 0 {
			return ps[0].ID
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("analyzer produced no path to test against")
	return ""
}

func TestOpenRemediationPR(t *testing.T) {
	a, _ := testAPI(t)
	fo := &fakeOpener{enabled: true}
	a.WithRemediationPR(fo)
	pathID := seedPRPath(t, a)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+pathID+`"}`))
	a.openRemediationPR(rec, req.WithContext(viewerCtx())) // open mode → adminWritable true

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !fo.called {
		t.Fatal("opener was not called")
	}
	if fo.req.Slug != "acme/web" {
		t.Errorf("PR slug = %q, want acme/web", fo.req.Slug)
	}
	if len(fo.req.Files) == 0 {
		t.Error("PR opened with no remediation files")
	}
	if !strings.HasPrefix(fo.req.Branch, "perspectivegraph/fix-") {
		t.Errorf("branch = %q, want perspectivegraph/fix-… prefix", fo.req.Branch)
	}
	// Nothing says which pods the container is, so that file is a draft and the text says so.
	if want := "Fill in the namespace of the pods; the labels of the pods.\n"; !fo.req.Files[0].Draft || !strings.Contains(fo.req.Files[0].Note, want) {
		t.Errorf("the text does not say what is missing (%q): %+v", want, fo.req.Files[0])
	}
	if want := fmt.Sprintf(`{"existing":false,"files":%d,"url":"https://github.com/acme/web/pull/7"}`, len(fo.req.Files)); strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("answer %s, want %s", rec.Body.String(), want)
	}

	// Asked again, it says that this is the one that is open.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+pathID+`"}`))
	a.openRemediationPR(rec, req.WithContext(viewerCtx()))
	if want := `{"existing":true,"files":0,"url":"https://github.com/acme/web/pull/7"}`; strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("answer %s, want %s", rec.Body.String(), want)
	}
}

// Two routes between the same assets differ in the hash at the end of their ids alone, so the
// name of the branch keeps it: the fix of one would else be taken for the other's.
func TestABranchIsOfOnePath(t *testing.T) {
	const id = "ap-3c7d85f8acf57386-a-workload-with-a-long-name-4b409dfd"
	a, b := branchID(id), branchID(id[:len(id)-1]+"e")
	if a == b || len(a) != 40 || !strings.HasPrefix(a, "ap-3c7d85f8acf57386-") {
		t.Errorf("branches %q and %q", a, b)
	}
}

func TestOpenRemediationPRDisabled(t *testing.T) {
	a, _ := testAPI(t)
	a.WithRemediationPR(&fakeOpener{enabled: false})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"x"}`))
	a.openRemediationPR(rec, req.WithContext(viewerCtx()))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("disabled opener should be 503, got %d", rec.Code)
	}
}

// The button of a path knows what the click would answer: where the pull request goes, or the
// sentence that refuses it.
func TestAPathSaysWhetherItsFixCanBeAPullRequest(t *testing.T) {
	a, _ := testAPI(t)
	id := seedPRPath(t, a)
	for _, tc := range []struct {
		opener action.PROpener
		status int
		want   string
	}{
		{&fakeOpener{enabled: true}, http.StatusOK, "map[blocked:<nil> repository:acme/web]"},
		{&fakeOpener{}, http.StatusServiceUnavailable, "map[blocked:" + prsOff + " repository:acme/web]"},
		{&refusingOpener{}, http.StatusUnprocessableEntity, "map[blocked:this path's repository (acme/web) is not in REPO_ALLOWLIST repository:acme/web]"},
	} {
		a.WithRemediationPR(tc.opener)
		paths := query(t, a, "{ attackPaths { fixPullRequest { repository blocked } } }")["attackPaths"].([]any)
		if got := fmt.Sprint(paths[0].(map[string]any)["fixPullRequest"]); got != tc.want {
			t.Errorf("the path says %s, want %s", got, tc.want)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+id+`"}`))
		a.openRemediationPR(rec, req.WithContext(viewerCtx()))
		if rec.Code != tc.status {
			t.Errorf("the click answers %d %s, want %d", rec.Code, rec.Body, tc.status)
		}
	}

	a.WithRemediationPR(&fakeOpener{enabled: true})
	if got, want := fmt.Sprint(a.fixPullRequestOf(analyzer.AttackPath{})), "{ "+prNoRepository+"}"; got != want {
		t.Errorf("without a repository: %s, want %s", got, want)
	}
}

func TestOpenRemediationPRUnknownPath(t *testing.T) {
	a, _ := testAPI(t)
	a.WithRemediationPR(&fakeOpener{enabled: true})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"nope"}`))
	a.openRemediationPR(rec, req.WithContext(viewerCtx()))
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown path should be 404, got %d", rec.Code)
	}
}

// refusingOpener is the real opener's answer for a repository outside REPO_ALLOWLIST.
type refusingOpener struct{ called bool }

func (o *refusingOpener) Enabled() bool      { return true }
func (o *refusingOpener) Allows(string) bool { return false }
func (o *refusingOpener) OpenPR(context.Context, action.OpenPRRequest) (action.PullRequest, error) {
	o.called = true
	return action.PullRequest{}, fmt.Errorf("%w: %q", action.ErrRepoNotAllowed, "victim/infra")
}

// A repository the operator never named is a configuration answer, not a bad gateway:
// the caller did nothing wrong and retrying will not help. It must also not echo the
// forge's response body back, which is how a 502 leaks whether a private repo exists.
func TestOpenRemediationPRRefusesRepoOutsideAllowlist(t *testing.T) {
	a, _ := testAPI(t)
	o := &refusingOpener{}
	a.WithRemediationPR(o)
	id := seedPRPath(t, a)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+id+`"}`))
	a.openRemediationPR(rec, req.WithContext(viewerCtx()))

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("refused repository should be 422, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "REPO_ALLOWLIST") {
		t.Errorf("the error should name the setting to fix; got %s", rec.Body.String())
	}
	if !o.called {
		t.Error("the opener was never consulted, so the guard is in the wrong place")
	}
}

// The slug is read from a node property. A malformed one must never reach a URL: it is
// dropped at resolution, so the request fails as "no repository context" instead.
func TestRepoSlugOfRejectsMalformedSlugs(t *testing.T) {
	for _, bad := range []string{"../../user/repos", "acme", "acme/we b", "acme/..", ""} {
		p := analyzer.AttackPath{Nodes: []ontology.Node{
			{ID: "n", Properties: map[string]any{ontology.PropRepoSlug: bad}},
		}}
		if got := repoSlugOf(p); got != "" {
			t.Errorf("repoSlugOf(%q) = %q, want it dropped", bad, got)
		}
	}
	p := analyzer.AttackPath{Nodes: []ontology.Node{
		{ID: "n", Properties: map[string]any{ontology.PropRepoSlug: "acme/web"}},
	}}
	if got := repoSlugOf(p); got != "acme/web" {
		t.Errorf("repoSlugOf(valid) = %q, want acme/web", got)
	}
}

type failingOpener struct {
	err   error
	wrote bool
}

func (o *failingOpener) Enabled() bool      { return true }
func (o *failingOpener) Allows(string) bool { return true }
func (o *failingOpener) OpenPR(context.Context, action.OpenPRRequest) (action.PullRequest, error) {
	return action.PullRequest{Wrote: o.wrote}, o.err
}

// A try can write the branch in somebody's repository and fail after that. The log had no record
// of it, only a request that had come in.
func TestAFixWithoutItsPullRequestIsRecorded(t *testing.T) {
	a, log := testAPI(t)
	id := seedPRPath(t, a)
	for _, wrote := range []bool{false, true} {
		a.WithRemediationPR(&failingOpener{action.ErrMayNotOpenPR, wrote})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+id+`"}`))
		a.openRemediationPR(rec, req.WithContext(viewerCtx()))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("answered %d: %s", rec.Code, rec.Body)
		}
		if got := log.has("remediation.branch"); got != wrote || log.has("remediation.pr") {
			t.Fatalf("the branch was written: %v, and the log has %v", wrote, log.actions)
		}
		if !wrote {
			continue
		}
		r := log.last(t, "remediation.branch")
		if r.Subject != "tester" || r.Fields["path"] != id || r.Fields["slug"] != "acme/web" ||
			!strings.Contains(rec.Body.String(), fmt.Sprintf("the branch %s:", r.Fields["branch"])) {
			t.Errorf("recorded %+v, want who, which path, and the branch that the answer names: %s", r, rec.Body)
		}
	}
}

// The forge's own error carries the URL that was requested and up to 2KB of its answer,
// and GitHub answers differently for "no such repository" and "no access to it". Echoed
// to the caller that is an oracle for private repository names and for what the token
// can reach, so the detail goes to the log. The caller gets what there is to do about it.
func TestOpenRemediationPRDoesNotEchoTheForgeResponse(t *testing.T) {
	a, _ := testAPI(t)
	id := seedPRPath(t, a)
	forge := errors.New("create branch: POST https://api.github.com/repos/acme/secret-infra/git/refs: 404 Not Found: " +
		`{"message":"Not Found","documentation_url":"https://docs.github.com/rest"}`)
	refused := fmt.Errorf("%w: %w", action.ErrTokenRefused, forge)
	for _, tc := range []struct {
		err    error
		status int
		says   string
	}{
		{forge, http.StatusBadGateway, "try again"},
		{refused, http.StatusBadGateway, "write contents and pull requests in acme/web"},
		{fmt.Errorf("%w: %w", action.ErrMayNotOpenPR, refused), http.StatusBadGateway, "the files are on the branch perspectivegraph/fix-ap-"},
		{action.ErrNothingToChange, http.StatusUnprocessableEntity, "has every file of this fix already"},
	} {
		a.WithRemediationPR(&failingOpener{err: tc.err})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/remediation/pr", strings.NewReader(`{"pathId":"`+id+`"}`))
		a.openRemediationPR(rec, req.WithContext(viewerCtx()))

		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.says) {
			t.Errorf("%v: status %d, %s; want %d and %q", tc.err, rec.Code, rec.Body.String(), tc.status, tc.says)
		}
		for _, leak := range []string{"api.github.com", "secret-infra", "404", "documentation_url"} {
			if strings.Contains(rec.Body.String(), leak) {
				t.Errorf("the response repeated %q from the forge's answer: %s", leak, rec.Body.String())
			}
		}
	}
}
