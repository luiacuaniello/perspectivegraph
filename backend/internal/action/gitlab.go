package action

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/impact"
)

// GitLabConfig configures the GitLab merge-request commenter.
type GitLabConfig struct {
	Token   string // personal/project access token with `api` scope
	BaseURL string // API base; defaults to https://gitlab.com/api/v4
	DryRun  bool
	// Allow is the repository allowlist - see GitHubConfig.Allow. Nil denies everything.
	Allow *RepoAllow
	// Attribution - see GitHubConfig.Attribution. Nil counts every route through the commit.
	Attribution *impact.Ledger
}

// NewGitLabCommenter returns a Commenter that posts to GitLab merge requests.
// The path's repo_slug is used as the URL-encoded project path ("group/project")
// and pr_number as the merge-request IID.
func NewGitLabCommenter(cfg GitLabConfig) *Commenter {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://gitlab.com/api/v4"
	}
	if cfg.Token == "" && !cfg.DryRun {
		slog.Warn("gitlab commenter: no token set, running in dry-run (comments logged, not posted)")
		cfg.DryRun = true
	}
	return newCommenter(&gitlabPoster{cfg: cfg, http: &http.Client{Timeout: 10 * time.Second}}, cfg.Allow).withJudge(cfg.Attribution)
}

type gitlabPoster struct {
	cfg  GitLabConfig
	http *http.Client
}

type glNote struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
}

func (g *gitlabPoster) forge() string { return "gitlab" }
func (g *gitlabPoster) enabled() bool { return !g.cfg.DryRun && g.cfg.Token != "" }

func (g *gitlabPoster) headers() map[string]string {
	return map[string]string{"PRIVATE-TOKEN": g.cfg.Token}
}

func (g *gitlabPoster) notesURL(ref prRef) string {
	// project path must be URL-encoded, e.g. group%2Fproject
	return fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes",
		g.cfg.BaseURL, url.PathEscape(ref.slug), ref.number)
}

// list pages through every comment on the MR (same rationale as the GitHub poster: the marker may
// sit beyond the first page), the oldest first, as GitHub gives them. What GitLab notes by itself,
// such as a new commit, stays out: it takes any number of those.
func (g *gitlabPoster) list(ctx context.Context, ref prRef, each func(commentID, body string)) error {
	return pages(ctx, g.http, g.notesURL(ref)+"?sort=asc&activity_filter=only_comments&per_page=100", g.headers(),
		func(h http.Header, notes int) bool {
			if next := h.Values("X-Next-Page"); len(next) > 0 {
				return next[0] != ""
			}
			return notes > 0
		},
		func(n glNote) { each(strconv.FormatInt(n.ID, 10), n.Body) })
}

func (g *gitlabPoster) create(ctx context.Context, ref prRef, body string) (string, error) {
	var made glNote
	err := requestJSON(ctx, g.http, http.MethodPost, g.notesURL(ref), g.headers(), map[string]string{"body": body}, &made)
	return strconv.FormatInt(made.ID, 10), err
}

func (g *gitlabPoster) update(ctx context.Context, ref prRef, commentID, body string) error {
	url := g.notesURL(ref) + "/" + commentID
	return requestJSON(ctx, g.http, http.MethodPut, url, g.headers(), map[string]string{"body": body}, nil)
}
