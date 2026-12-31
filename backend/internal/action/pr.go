package action

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

// PRFile is one file committed in a remediation pull request.
type PRFile struct {
	Path    string
	Content string
	// Note is what the text of the pull request says about it.
	Note string
	// Draft is a file that somebody has to fill in: once it is on the default branch it stays as
	// it is there, for the values in it are theirs.
	Draft bool
}

// OpenPRRequest is a request to open a remediation pull request.
type OpenPRRequest struct {
	Slug   string // "owner/repo"
	Branch string // head branch to create, e.g. "perspectivegraph/fix-<id>"
	Title  string
	Body   string // the text before the notes of the files
	Files  []PRFile
}

// PullRequest is the one a fix is in.
type PullRequest struct {
	URL string
	// Existing means that it was open before. It is left as it is: somebody may work on it.
	Existing bool
	// Files is how many files it was opened with, 0 for an existing one.
	Files int
	// Wrote comes with an error: the branch was made or written to by then, or may have been.
	Wrote bool
}

// Why there is no pull request, where the caller can do something about it.
var (
	ErrNothingToChange = errors.New("the default branch has every file of the fix")
	ErrTokenRefused    = errors.New("the forge refused the token")
	// ErrMayNotOpenPR comes last: the files are on the branch by then.
	ErrMayNotOpenPR = errors.New("the token may not open pull requests")
)

// PROpener opens a pull request carrying a set of files - the "close the loop"
// step that turns a generated remediation into an actual PR a human can review
// and merge, instead of a suggestion to copy by hand. Abstracted so the API
// endpoint is testable with a fake; the live GitHub flow is validated against a
// real token.
type PROpener interface {
	Enabled() bool
	// Allows reports whether it may write to the repository (REPO_ALLOWLIST).
	Allows(slug string) bool
	OpenPR(ctx context.Context, req OpenPRRequest) (PullRequest, error)
}

// NewGitHubPROpener returns a PROpener backed by the GitHub REST API.
func NewGitHubPROpener(cfg GitHubConfig) PROpener {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.github.com"
	}
	return &githubPROpener{cfg: cfg, http: &http.Client{Timeout: 20 * time.Second}}
}

type githubPROpener struct {
	cfg  GitHubConfig
	http *http.Client
}

func (g *githubPROpener) Enabled() bool { return !g.cfg.DryRun && g.cfg.Token != "" }

func (g *githubPROpener) Allows(slug string) bool { return g.cfg.Allow.Permit(slug) }

// OpenPR branches off the repo's default branch, commits the files it does not have, and
// opens a PR back to it. It can be asked for the same fix again at any time - after a try
// that failed half way, after the PR was merged or closed: what is there is taken up.
func (g *githubPROpener) OpenPR(ctx context.Context, req OpenPRRequest) (pr PullRequest, err error) {
	if !g.Enabled() {
		return pr, errors.New("github pr opener disabled (it needs GITHUB_TOKEN, and GITHUB_DRY_RUN=false)")
	}
	if req.Slug == "" || req.Branch == "" || len(req.Files) == 0 {
		return pr, errors.New("pr opener: slug, branch and at least one file are required")
	}
	// The slug arrives from a node property, so it is untrusted input naming where a
	// branch and a commit get written with the operator's token - see repoguard.go.
	if !g.cfg.Allow.Permit(req.Slug) {
		return pr, fmt.Errorf("%w: %q", ErrRepoNotAllowed, req.Slug)
	}
	defer func() {
		// GitHub answers 404 for what a token may not see.
		if s := httpx.Status(err); s == http.StatusUnauthorized || s == http.StatusForbidden || s == http.StatusNotFound {
			err = fmt.Errorf("%w: %w", ErrTokenRefused, err)
		}
	}()
	repo := g.cfg.BaseURL + "/repos/" + escapePath(req.Slug)
	ask := func(method, path string, in, out any) error {
		return requestJSON(ctx, g.http, method, repo+path, githubHeaders(g.cfg.Token), in, out)
	}
	write := func(method, path string, in, out any) error {
		err := ask(method, path, in, out)
		if s := httpx.Status(err); s < 400 || s >= 500 { // only a 4xx says that nothing was written
			pr.Wrote = true
		}
		return err
	}

	// 1. the PR that is open already, if there is one.
	open, closed, err := pullOf(ask, req)
	if err != nil || open != "" {
		return PullRequest{URL: open, Existing: open != ""}, err
	}

	// 2. default branch + its head sha.
	var home struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := ask(http.MethodGet, "", nil, &home); err != nil {
		return pr, fmt.Errorf("get repo: %w", err)
	}
	var ref, tip struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := ask(http.MethodGet, "/git/ref/heads/"+escapePath(home.DefaultBranch), nil, &ref); err != nil {
		return pr, fmt.Errorf("get base ref: %w", err)
	}

	// 3. the files the default branch does not have as they are.
	missing, err := changed(ask, req.Files, ref.Object.SHA)
	if err != nil {
		return pr, err
	}
	if len(missing) == 0 {
		return pr, ErrNothingToChange
	}
	body, files := req.Body, make([]PRFile, len(missing))
	for i, f := range missing {
		body, files[i] = body+f.Note, f.PRFile
		if f.blob != "" {
			body += "  This replaces a file that is there. If somebody changed that one, keep the change.\n"
		}
	}

	// 4. the head branch, off the base. One that is there is from a try before this. Where it had a
	// PR, now closed, the forge keeps the commits it had then with that, and it starts again from the
	// base. Else - no PR, or commits pushed since - it may be the only place of what somebody changed
	// on it, and goes on from there.
	branch, goesOn := escapePath(req.Branch), false
	switch err := ask(http.MethodGet, "/git/ref/heads/"+branch, nil, &tip); {
	case httpx.Status(err) == http.StatusNotFound:
		if err := write(http.MethodPost, "/git/refs", map[string]any{"ref": "refs/heads/" + req.Branch, "sha": ref.Object.SHA}, nil); err != nil {
			return pr, fmt.Errorf("create branch %q: %w", req.Branch, err)
		}
	case err != nil:
		return pr, fmt.Errorf("get branch %q: %w", req.Branch, err)
	case slices.Contains(closed, tip.Object.SHA):
		err := write(http.MethodPatch, "/git/refs/heads/"+branch, map[string]any{"sha": ref.Object.SHA, "force": true}, nil)
		// A repository can refuse a reset of any branch, with a 422.
		if goesOn = httpx.Status(err) == http.StatusUnprocessableEntity; err != nil && !goesOn {
			return pr, fmt.Errorf("reset branch %q: %w", req.Branch, err)
		}
	default:
		goesOn = true
	}
	if goesOn {
		if missing, err = changed(ask, files, req.Branch); err != nil {
			return pr, err
		}
	}

	// 5. commit the files onto the branch.
	for _, f := range missing {
		commit := map[string]any{
			"message": req.Title,
			"content": base64.StdEncoding.EncodeToString([]byte(f.Content)),
			"branch":  req.Branch,
		}
		if f.blob != "" { // a file that is there is replaced by naming what it is now
			commit["sha"] = f.blob
		}
		if err := write(http.MethodPut, "/contents/"+escapePath(f.Path), commit, nil); err != nil {
			return pr, fmt.Errorf("commit %s: %w", f.Path, err)
		}
	}

	// 6. open the PR.
	var opened struct {
		HTMLURL string `json:"html_url"`
	}
	if err := write(http.MethodPost, "/pulls", map[string]any{
		"title": req.Title, "head": req.Branch, "base": home.DefaultBranch, "body": body,
	}, &opened); err != nil {
		// Somebody else asked at the same time, or it was opened and the answer was lost.
		if open, _, again := pullOf(ask, req); again == nil && open != "" {
			return PullRequest{URL: open, Existing: true}, nil
		}
		if s := httpx.Status(err); s == http.StatusForbidden || s == http.StatusNotFound {
			return pr, fmt.Errorf("%w: %w", ErrMayNotOpenPR, err)
		}
		return pr, fmt.Errorf("open pr: %w", err)
	}
	return PullRequest{URL: opened.HTMLURL, Files: len(files)}, nil
}

type asker func(method, path string, in, out any) error

// pullOf is the open pull request of the branch and, where none is, the last commit of each one
// that was closed.
func pullOf(ask asker, req OpenPRRequest) (open string, closed []string, err error) {
	owner, _, _ := strings.Cut(req.Slug, "/")
	head := owner + ":" + req.Branch // not the branch of that name in somebody's fork
	var pulls []struct {
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
		Head    struct {
			Label string `json:"label"`
			SHA   string `json:"sha"`
		} `json:"head"`
	}
	if err := ask(http.MethodGet, "/pulls?state=all&head="+neturl.QueryEscape(head), nil, &pulls); err != nil {
		return "", nil, fmt.Errorf("look for an open pr: %w", err)
	}
	for _, p := range pulls {
		if !strings.EqualFold(p.Head.Label, head) {
			continue
		}
		if p.State == "open" {
			return p.HTMLURL, nil, nil
		}
		closed = append(closed, p.Head.SHA)
	}
	return "", closed, nil
}

// prChange is a file to commit, and the blob it replaces: "" for a new one.
type prChange struct {
	PRFile
	blob string
}

// changed are the files that a branch or a commit does not have as they are.
func changed(ask asker, files []PRFile, at string) ([]prChange, error) {
	var out []prChange
	for _, f := range files {
		var there struct {
			SHA     string `json:"sha"`
			Content []byte `json:"content"` // base64, in lines
		}
		err := ask(http.MethodGet, "/contents/"+escapePath(f.Path)+"?ref="+neturl.QueryEscape(at), nil, &there)
		switch {
		case httpx.Status(err) == http.StatusNotFound:
		case err != nil:
			return nil, fmt.Errorf("read %s: %w", f.Path, err)
		case f.Draft || string(there.Content) == f.Content:
			continue
		}
		out = append(out, prChange{f, there.SHA})
	}
	return out, nil
}

// escapePath escapes each segment of a path that is interpolated into a URL, keeping
// the separators. Callers validate the value first; this is the second layer, so a
// segment can never introduce a separator, a query or a dot-segment of its own.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = neturl.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// nopPROpener is the default when no GitHub token is configured.
type nopPROpener struct{}

func (nopPROpener) Enabled() bool      { return false }
func (nopPROpener) Allows(string) bool { return false }
func (nopPROpener) OpenPR(context.Context, OpenPRRequest) (PullRequest, error) {
	return PullRequest{}, errors.New("remediation-as-PR is not configured (set GITHUB_TOKEN)")
}

// NopPROpener returns a disabled opener.
func NopPROpener() PROpener { return nopPROpener{} }
