package action

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The PR opener is the ONLY component that writes outside this product's own boundary:
// it creates a branch and commits files in the customer's repository, with a
// write-scoped token. It had no tests at all.
//
// What matters here is not that the happy path returns a URL, but the shape of what it
// does with that token - which repository, which branch, which files, and that the
// credential travels in a header rather than anywhere it could be logged or cached.

// call records one request the fake GitHub saw.
type call struct {
	method string
	path   string
	body   map[string]any
	auth   string
	query  string
}

func (c call) writes() bool { return c.method != http.MethodGet }

// forge is GitHub as far as OpenPR sees it: one repository with commits, branches and pull
// requests, which answers as GitHub's REST documentation says.
type forge struct {
	*httptest.Server
	// refuse gives the status that the nth request gets in place of what it asks for, 0 for none.
	// With lost the forge does it all the same, and only the answer goes missing.
	refuse func(n int, c call) int
	lost   bool

	mu       sync.Mutex
	calls    []call
	commits  map[string]map[string]string // commit → path → content
	branches map[string]string            // name → commit
	pulls    []*pull
}

// pull is a pull request. One that is closed keeps the last commit it had, in sha.
type pull struct{ url, label, branch, base, body, state, sha string }

func newForge(t *testing.T) *forge {
	t.Helper()
	f := &forge{commits: map[string]map[string]string{"c0": {"README.md": "hello"}}, branches: map[string]string{"main": "c0"}}
	f.Server = httptest.NewServer(f)
	t.Cleanup(f.Close)
	return f
}

func (f *forge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := call{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), query: r.URL.RawQuery}
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		_ = json.Unmarshal(b, &c.body)
	}
	f.calls = append(f.calls, c)
	refused := 0
	if f.refuse != nil {
		refused = f.refuse(len(f.calls)-1, c)
	}
	code, answer := refused, any(map[string]any{"message": "nope"})
	if refused == 0 || f.lost {
		code, answer = f.answer(c)
	}
	if refused != 0 {
		code = refused
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(answer)
}

func (f *forge) answer(c call) (int, any) {
	no := func(code int, why string) (int, any) { return code, map[string]any{"message": why} }
	in := func(key string) string { s, _ := c.body[key].(string); return s }
	query, _ := url.ParseQuery(c.query)
	path, ours := strings.CutPrefix(c.path, "/repos/acme/payments")
	what, name, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !ours {
		return no(http.StatusNotFound, "Not Found")
	}
	switch c.method + " " + what {
	case "GET ":
		return http.StatusOK, map[string]any{"default_branch": "main"}
	case "GET pulls":
		// By the name of the branch alone: the one of a fork comes too.
		_, branch, _ := strings.Cut(query.Get("head"), ":")
		list := []any{}
		for _, p := range f.pulls {
			if p.branch == branch && (query.Get("state") == "all" || p.state == query.Get("state")) {
				list = append(list, map[string]any{"html_url": p.url, "state": p.state,
					"head": map[string]any{"label": p.label, "sha": cmp.Or(p.sha, f.branches[p.branch])}})
			}
		}
		return http.StatusOK, list
	case "GET git":
		at, ok := f.branches[strings.TrimPrefix(name, "ref/heads/")]
		if !ok {
			return no(http.StatusNotFound, "Not Found")
		}
		return http.StatusOK, map[string]any{"object": map[string]any{"sha": at}}
	case "POST git":
		branch := strings.TrimPrefix(in("ref"), "refs/heads/")
		if f.branches[branch] != "" {
			return no(http.StatusUnprocessableEntity, "Reference already exists")
		}
		f.branches[branch] = in("sha")
		return http.StatusCreated, map[string]any{}
	case "PATCH git":
		branch := strings.TrimPrefix(name, "refs/heads/")
		if f.branches[branch] == "" || c.body["force"] != true {
			return no(http.StatusUnprocessableEntity, "Update is not a fast forward")
		}
		f.branches[branch] = in("sha")
		return http.StatusOK, map[string]any{}
	case "GET contents":
		content, ok := f.commits[cmp.Or(f.branches[query.Get("ref")], query.Get("ref"))][name]
		if !ok {
			return no(http.StatusNotFound, "Not Found")
		}
		lines := base64.StdEncoding.EncodeToString([]byte(content))
		for i := 60; i < len(lines); i += 61 {
			lines = lines[:i] + "\n" + lines[i:]
		}
		return http.StatusOK, map[string]any{"sha": "blob " + content, "content": lines + "\n"}
	case "PUT contents":
		at := f.branches[in("branch")]
		was, there := f.commits[at][name]
		switch {
		case at == "":
			return no(http.StatusNotFound, "Branch not found")
		case there && in("sha") == "":
			return no(http.StatusUnprocessableEntity, `Invalid request. "sha" wasn't supplied.`)
		case there && in("sha") != "blob "+was:
			return no(http.StatusConflict, "does not match")
		}
		content, _ := base64.StdEncoding.DecodeString(in("content"))
		f.commit(in("branch"), name, string(content))
		return http.StatusOK, map[string]any{}
	case "POST pulls":
		head, base := in("head"), in("base")
		for _, p := range f.pulls {
			if p.label == "acme:"+head && p.state == "open" {
				return no(http.StatusUnprocessableEntity, "A pull request already exists for acme:"+head)
			}
		}
		if f.branches[head] == f.branches[base] {
			return no(http.StatusUnprocessableEntity, "No commits between "+base+" and "+head)
		}
		p := &pull{url: fmt.Sprintf("https://github.com/acme/payments/pull/%d", 7+len(f.pulls)),
			label: "acme:" + head, branch: head, base: base, body: in("body"), state: "open"}
		f.pulls = append(f.pulls, p)
		return http.StatusCreated, map[string]any{"html_url": p.url}
	}
	return no(http.StatusNotFound, "Not Found")
}

// commit puts a file on a branch.
func (f *forge) commit(branch, path, content string) {
	files := maps.Clone(f.commits[f.branches[branch]])
	files[path] = content
	f.branches[branch] = fmt.Sprintf("c%d", len(f.commits))
	f.commits[f.branches[branch]] = files
}

// onBranch are the files of a branch.
func (f *forge) onBranch(name string) map[string]string { return f.commits[f.branches[name]] }

// open are the pull requests that are open.
func (f *forge) open() []*pull {
	return slices.DeleteFunc(slices.Clone(f.pulls), func(p *pull) bool { return p.state != "open" })
}

// merge puts what a pull request has on the default branch, and closes it. Its branch stays.
func (f *forge) merge(p *pull) {
	for path, content := range f.onBranch(p.branch) {
		f.commit("main", path, content)
	}
	f.closePull(p)
}

func (f *forge) closePull(p *pull) { p.state, p.sha = "closed", f.branches[p.branch] }

func opener(t *testing.T, f *forge) PROpener {
	t.Helper()
	return NewGitHubPROpener(GitHubConfig{Token: "ghp_secret", BaseURL: f.URL, Allow: mustAllow(t, "acme/*")})
}

func request() OpenPRRequest {
	return OpenPRRequest{
		Slug:   "acme/payments",
		Branch: "perspectivegraph/fix-abc",
		Title:  "Close the route to secrets-vault",
		Files:  []PRFile{{Path: "terraform/sg.tf", Content: "resource \"aws_security_group\" {}" + strings.Repeat(" ", 200), Note: "- the group\n"}},
	}
}

// The whole flow, asserted on what actually reached GitHub: the branch is cut from the
// default branch's commit, the file is committed onto that branch, and the PR targets
// the default branch. A branch cut from the wrong base silently proposes reverting
// whatever landed in between.
func TestOpenPRBranchesFromTheDefaultBranchAndCommitsThere(t *testing.T) {
	f := newForge(t)
	pr, err := opener(t, f).OpenPR(context.Background(), request())
	if err != nil {
		t.Fatalf("OpenPR: %v", err)
	}
	if pr != (PullRequest{URL: "https://github.com/acme/payments/pull/7", Files: 1}) {
		t.Errorf("returned %+v, not the new PR with its html_url", pr)
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c.path, "/repos/acme/payments") {
			t.Errorf("a request went to %q, outside the requested repository", c.path)
		}
		if c.path == "/repos/acme/payments/git/refs" && c.body["sha"] != "c0" {
			t.Errorf("branch cut from %v, not the default branch's head - the PR would revert intervening commits", c.body["sha"])
		}
	}
	if got := f.onBranch("main"); len(got) != 1 {
		t.Errorf("the default branch was written to: %v", got)
	}
	if got, want := f.onBranch(request().Branch)["terraform/sg.tf"], request().Files[0].Content; got != want {
		t.Errorf("the branch has %q, want %q", got, want)
	}
	if got := *f.pulls[0]; got.branch != request().Branch || got.base != "main" || got.body != "- the group\n" {
		t.Errorf("PR: %+v", got)
	}
}

// The token is a write-scoped credential for someone else's repository. It must travel
// in the Authorization header and nowhere else - a query string is logged by proxies,
// kept in browser history and echoed in error pages.
func TestTokenTravelsOnlyInTheAuthorizationHeader(t *testing.T) {
	f := newForge(t)
	if _, err := opener(t, f).OpenPR(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if !strings.Contains(c.auth, "ghp_secret") {
			t.Errorf("%s %s carried no credential in Authorization", c.method, c.path)
		}
		if strings.Contains(c.query, "ghp_secret") || strings.Contains(c.path, "ghp_secret") {
			t.Errorf("%s %s leaked the token into the URL", c.method, c.path)
		}
	}
}

// states are what a fix can find in the repository when it is asked for: nothing, or the branch of
// a pull request that was closed.
var states = map[string]func(t *testing.T) *forge{
	"for the first time": newForge,
	"after a try that only made the branch": func(t *testing.T) *forge {
		f := newForge(t)
		f.branches[request().Branch] = f.branches["main"]
		return f
	},
	"after a try that wrote the files, and could not open it": func(t *testing.T) *forge {
		f := newForge(t)
		f.refuse = func(_ int, c call) int {
			return map[bool]int{true: http.StatusForbidden}[c.writes() && strings.HasSuffix(c.path, "/pulls")]
		}
		if _, err := opener(t, f).OpenPR(context.Background(), request()); !errors.Is(err, ErrMayNotOpenPR) {
			t.Fatal(err)
		}
		f.refuse, f.calls = nil, nil
		return f
	},
	"after a pull request that was closed": func(t *testing.T) *forge {
		f := newForge(t)
		if _, err := opener(t, f).OpenPR(context.Background(), request()); err != nil {
			t.Fatal(err)
		}
		f.closePull(f.pulls[0])
		f.commit("main", "later.txt", "the default branch has moved on")
		f.calls = nil
		return f
	},
}

// steps is how many requests a whole run takes from a state.
func steps(t *testing.T, state func(t *testing.T) *forge) int {
	t.Helper()
	f := state(t)
	if _, err := opener(t, f).OpenPR(context.Background(), request()); err != nil {
		t.Fatal(err)
	}
	return len(f.calls)
}

// Every step can fail, and a failure must stop the flow rather than carry on and open a
// PR against a branch that was never created. A token that may not do it is told apart.
func TestOpenPRStopsAtTheFirstFailure(t *testing.T) {
	for name, state := range states {
		last := steps(t, state) - 1
		for step := 0; step <= last; step++ {
			f := state(t)
			f.refuse = func(n int, _ call) int { return map[bool]int{true: http.StatusForbidden}[n == step] }
			pr, err := opener(t, f).OpenPR(context.Background(), request())
			if want := (PullRequest{Wrote: slices.ContainsFunc(f.calls[:step], call.writes)}); err == nil || pr != want {
				t.Fatalf("%s: a 403 on request %d was reported as %+v, %v; want %+v", name, step, pr, err, want)
			}
			if !errors.Is(err, ErrTokenRefused) || errors.Is(err, ErrMayNotOpenPR) != (step == last) {
				t.Errorf("%s: request %d refused, and the reason is %v", name, step, err)
			}
			// Nothing may be written after the step that failed.
			if slices.ContainsFunc(f.calls[step+1:], call.writes) {
				t.Errorf("%s: more was written after request %d of %d failed", name, step, last)
			}
		}
	}
}

// A try that failed at any step, or whose answer got lost on the way, leaves nothing behind that
// stops the next one: there is one pull request in the end, with the whole fix.
func TestAFixCanBeAskedForAgainAfterAnyFailure(t *testing.T) {
	for name, state := range states {
		all := steps(t, state)
		for step := range all {
			for _, lost := range []bool{false, true} {
				f := state(t)
				f.lost = lost
				f.refuse = func(n int, _ call) int { return map[bool]int{true: http.StatusBadGateway}[n == step] }
				first, failed := opener(t, f).OpenPR(context.Background(), request())
				if wrote := slices.ContainsFunc(f.calls[:step+1], call.writes); failed != nil && first.Wrote != wrote {
					t.Errorf("%s, request %d fails (lost %v): says that it wrote: %v, want %v", name, step, lost, first.Wrote, wrote)
				}
				f.refuse = nil
				again, err := opener(t, f).OpenPR(context.Background(), request())
				if err != nil || again.URL == "" || (failed == nil && again.URL != first.URL) {
					t.Fatalf("%s, request %d fails (lost %v): %+v, %v; then %+v, %v", name, step, lost, first, failed, again, err)
				}
				if lost && step == all-1 && failed != nil {
					t.Errorf("%s: the pull request was opened, and the answer lost: %v", name, failed)
				}
				if open := f.open(); len(open) != 1 || f.onBranch(open[0].branch)["terraform/sg.tf"] != request().Files[0].Content {
					t.Errorf("%s, request %d fails (lost %v): open %+v", name, step, lost, open)
				}
			}
		}
	}
}

// Somebody reviews the open pull request and may have changed the files: asking again gives that
// one, and writes nothing.
func TestAFixThatIsOpenIsGivenAgain(t *testing.T) {
	f := newForge(t)
	// A branch of the same name in somebody's fork is not the engine's.
	f.pulls = append(f.pulls, &pull{url: "https://github.com/acme/payments/pull/6", label: "mallory:" + request().Branch, branch: request().Branch, state: "open"})
	first, err := opener(t, f).OpenPR(context.Background(), request())
	if err != nil || first.Existing {
		t.Fatalf("%+v, %v", first, err)
	}
	f.commit(request().Branch, "terraform/sg.tf", "changed in the review")
	f.calls = nil
	again, err := opener(t, f).OpenPR(context.Background(), request())
	if want := (PullRequest{URL: first.URL, Existing: true}); err != nil || again != want {
		t.Errorf("got %+v, %v, want %+v", again, err, want)
	}
	if slices.ContainsFunc(f.calls, call.writes) || f.onBranch(request().Branch)["terraform/sg.tf"] != "changed in the review" {
		t.Error("the open pull request was written to")
	}
}

// Two routes through one workload share a file. Once the first fix is merged, the second one
// proposes the rest: what is there already is left out, a draft as somebody filled it in too.
func TestAFixProposesWhatTheDefaultBranchDoesNotHave(t *testing.T) {
	f, ctx := newForge(t), context.Background()
	if _, err := opener(t, f).OpenPR(ctx, request()); err != nil {
		t.Fatal(err)
	}
	f.merge(f.pulls[0])
	f.commit("main", "draft.sh", "filled in")
	f.commit("main", "old.tf", "of an earlier version")
	f.calls = nil
	if pr, err := opener(t, f).OpenPR(ctx, request()); !errors.Is(err, ErrNothingToChange) || slices.ContainsFunc(f.calls, call.writes) {
		t.Errorf("the whole fix is merged: %+v, %v", pr, err)
	}

	other := request()
	other.Branch = "perspectivegraph/fix-other"
	other.Body = "The files:\n"
	other.Files = append(other.Files, PRFile{Path: "draft.sh", Content: "REPLACE", Note: "- the draft\n", Draft: true},
		PRFile{Path: "old.tf", Content: "of this version", Note: "- the old one\n"}, PRFile{Path: "new.yaml", Content: "x", Note: "- the new one\n"})
	pr, err := opener(t, f).OpenPR(ctx, other)
	if err != nil || pr.Files != 2 || pr.Existing {
		t.Fatalf("%+v, %v", pr, err)
	}
	if got := f.pulls[1].body; got != "The files:\n- the old one\n  This replaces a file that is there. If somebody changed that one, keep the change.\n- the new one\n" {
		t.Errorf("the text names %q", got)
	}
	if got := f.onBranch(other.Branch); got["draft.sh"] != "filled in" || got["old.tf"] != "of this version" || got["new.yaml"] != "x" {
		t.Errorf("the branch has %v", got)
	}
}

// A branch whose pull request was closed starts again from the default branch as it is now, or
// goes on where the repository lets nobody reset one. Of a branch that never had a pull request,
// and of commits that came after it was closed, nothing else keeps what somebody changed there. So
// it goes on as well.
func TestABranchThatIsThereIsTakenUp(t *testing.T) {
	closed := states["after a pull request that was closed"]
	f := closed(t)
	pr, err := opener(t, f).OpenPR(context.Background(), request())
	if err != nil || pr.URL != "https://github.com/acme/payments/pull/8" || f.onBranch(request().Branch)["later.txt"] == "" {
		t.Errorf("after the closed one: %+v, %v, branch %v", pr, err, f.onBranch(request().Branch))
	}

	f = closed(t)
	f.refuse = func(_ int, c call) int {
		return map[string]int{http.MethodPatch: http.StatusUnprocessableEntity}[c.method]
	}
	if pr, err := opener(t, f).OpenPR(context.Background(), request()); err != nil || pr.URL != "https://github.com/acme/payments/pull/8" {
		t.Errorf("no branch can be reset: %+v, %v", pr, err)
	}

	f = closed(t)
	f.commit(request().Branch, "more.tf", "written after it was closed")
	if pr, err := opener(t, f).OpenPR(context.Background(), request()); err != nil || pr.URL != "https://github.com/acme/payments/pull/8" ||
		f.onBranch(request().Branch)["more.tf"] == "" || f.onBranch(request().Branch)["terraform/sg.tf"] != request().Files[0].Content {
		t.Errorf("somebody went on working on the branch: %+v, %v, branch %v", pr, err, f.onBranch(request().Branch))
	}

	f = newForge(t)
	draft := request()
	draft.Files[0].Draft = true
	f.refuse = func(_ int, c call) int {
		return map[bool]int{true: http.StatusForbidden}[c.writes() && strings.HasSuffix(c.path, "/pulls")]
	}
	if _, err := opener(t, f).OpenPR(context.Background(), draft); !errors.Is(err, ErrMayNotOpenPR) {
		t.Fatal(err)
	}
	f.refuse = nil
	f.commit(draft.Branch, "terraform/sg.tf", "filled in on the branch")
	if pr, err := opener(t, f).OpenPR(context.Background(), draft); err != nil || pr.URL == "" || f.onBranch(draft.Branch)["terraform/sg.tf"] != "filled in on the branch" {
		t.Errorf("the branch without a pull request: %+v, %v, %v", pr, err, f.onBranch(draft.Branch))
	}
}

// Refusing to act is the safe default: no token, or dry-run, means no write to anyone's
// repository. A disabled opener that quietly did nothing and reported success would be
// worse - the operator would believe a fix had been proposed.
func TestDisabledOpenerRefusesInsteadOfSilentlyDoingNothing(t *testing.T) {
	for name, cfg := range map[string]GitHubConfig{
		"no token": {Token: "", BaseURL: "http://127.0.0.1:1"},
		"dry run":  {Token: "ghp_secret", DryRun: true, BaseURL: "http://127.0.0.1:1"},
	} {
		t.Run(name, func(t *testing.T) {
			o := NewGitHubPROpener(cfg)
			if o.Enabled() {
				t.Fatal("reported enabled")
			}
			if _, err := o.OpenPR(context.Background(), request()); err == nil {
				t.Error("OpenPR succeeded while disabled, so the caller believes a PR exists")
			}
		})
	}
}

// The incomplete requests, each of which would otherwise reach GitHub and fail there -
// or worse, half-succeed by creating a branch with nothing on it.
func TestOpenPRRejectsIncompleteRequests(t *testing.T) {
	f := newForge(t)
	o := opener(t, f)
	for name, req := range map[string]OpenPRRequest{
		"no slug":   {Branch: "b", Files: []PRFile{{Path: "p", Content: "c"}}},
		"no branch": {Slug: "acme/payments", Files: []PRFile{{Path: "p", Content: "c"}}},
		"no files":  {Slug: "acme/payments", Branch: "b"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := o.OpenPR(context.Background(), req); err == nil {
				t.Error("accepted")
			}
		})
	}
	if n := len(f.calls); n != 0 {
		t.Errorf("%d request(s) reached GitHub for requests that should never have left", n)
	}
}

// The no-op opener is what runs when the feature is off. It must be inert and honest.
func TestNopOpenerIsInertAndSaysSo(t *testing.T) {
	o := NopPROpener()
	if o.Enabled() {
		t.Error("the no-op opener reported enabled")
	}
	if pr, err := o.OpenPR(context.Background(), request()); err == nil || pr.URL != "" {
		t.Errorf("OpenPR returned (%+v, %v); it must refuse", pr, err)
	}
}
