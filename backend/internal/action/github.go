package action

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
)

// GitHubConfig configures the GitHub PR commenter.
type GitHubConfig struct {
	Token   string // token with `pull_requests: write` (e.g. GITHUB_TOKEN in CI)
	BaseURL string // API base; defaults to https://api.github.com (override for GHE)
	DryRun  bool   // log the comment instead of calling the API
	// Allow is the repository allowlist. It is required for any real write: the
	// destination otherwise comes from ingested graph data. Nil denies everything.
	Allow *RepoAllow
	// Attribution decides which critical paths count against a commit - the merge
	// gate's rule, routes the change opened or made likelier. Nil counts every route
	// through the commit (PR_ATTRIBUTION=commit).
	Attribution *impact.Ledger
}

// NewGitHubCommenter returns a Commenter that posts to GitHub pull requests.
func NewGitHubCommenter(cfg GitHubConfig) *Commenter {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.github.com"
	}
	if cfg.Token == "" && !cfg.DryRun {
		slog.Warn("github commenter: no token set, running in dry-run (comments logged, not posted)")
		cfg.DryRun = true
	}
	return newCommenter(&githubPoster{cfg: cfg, http: &http.Client{Timeout: 10 * time.Second}}, cfg.Allow).withJudge(cfg.Attribution)
}

type githubPoster struct {
	cfg  GitHubConfig
	http *http.Client
}

type ghComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

func (g *githubPoster) forge() string { return "github" }
func (g *githubPoster) enabled() bool { return !g.cfg.DryRun && g.cfg.Token != "" }

func (g *githubPoster) headers() map[string]string { return githubHeaders(g.cfg.Token) }

// githubHeaders are the auth + versioning headers for the GitHub REST API, shared
// by the PR commenter, the status checker, and the remediation PR opener.
func githubHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization":        "Bearer " + token,
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
}

// list pages through every comment on the PR: stopping at the first page would
// re-create (duplicate) the comment on busy PRs where the marker sits beyond the
// first 100.
func (g *githubPoster) list(ctx context.Context, ref prRef, each func(commentID, body string)) error {
	owner, repo, ok := splitSlug(ref.slug)
	if !ok {
		return fmt.Errorf("invalid github slug %q", ref.slug)
	}
	url := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments?per_page=100",
		g.cfg.BaseURL, neturl.PathEscape(owner), neturl.PathEscape(repo), ref.number)
	return pages(ctx, g.http, url, g.headers(),
		func(h http.Header, comments int) bool {
			if links := h.Get("Link"); links != "" {
				return strings.Contains(links, `rel="next"`)
			}
			return comments == 100 // there are no links where one page has them all
		},
		func(c ghComment) { each(strconv.FormatInt(c.ID, 10), c.Body) })
}

func (g *githubPoster) create(ctx context.Context, ref prRef, body string) (string, error) {
	owner, repo, _ := splitSlug(ref.slug)
	url := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments",
		g.cfg.BaseURL, neturl.PathEscape(owner), neturl.PathEscape(repo), ref.number)
	var made ghComment
	err := requestJSON(ctx, g.http, http.MethodPost, url, g.headers(), map[string]string{"body": body}, &made)
	return strconv.FormatInt(made.ID, 10), err
}

func (g *githubPoster) update(ctx context.Context, ref prRef, commentID, body string) error {
	owner, repo, _ := splitSlug(ref.slug)
	url := fmt.Sprintf("%s/repos/%s/%s/issues/comments/%s",
		g.cfg.BaseURL, neturl.PathEscape(owner), neturl.PathEscape(repo), neturl.PathEscape(commentID))
	return requestJSON(ctx, g.http, http.MethodPatch, url, g.headers(), map[string]string{"body": body}, nil)
}

func splitSlug(slug string) (owner, repo string, ok bool) {
	owner, repo, ok = strings.Cut(slug, "/")
	return owner, repo, ok && owner != "" && repo != ""
}
