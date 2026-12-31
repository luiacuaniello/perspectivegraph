package action

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/impact"
	remediationpkg "github.com/luiacuaniello/perspectivegraph/internal/remediation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// prRef identifies a pull/merge request to comment on. slug is "owner/repo"
// (GitHub) or "group/project" (GitLab); number is the PR or MR number.
type prRef struct {
	slug   string
	number int
}

// poster abstracts the forge-specific REST calls. The shared Commenter handles
// rendering, deduplication, and upsert; each forge only implements list/create/
// update against its own API.
type poster interface {
	forge() string
	enabled() bool // false → dry-run (log instead of call)
	// list gives every comment on the pull request to each, page by page.
	list(ctx context.Context, ref prRef, each func(commentID, body string)) error
	create(ctx context.Context, ref prRef, body string) (commentID string, err error)
	update(ctx context.Context, ref prRef, commentID, body string) error
}

// Commenter posts (or updates) a comment on the PR/MR that introduced a finding
// sitting on a critical attack path. It satisfies analyzer.Sink.
//
// The analyzer fires every few seconds, so the commenter is idempotent on two
// levels: an in-memory hash skips the API when nothing changed, and a
// hidden marker lets it update the existing comment instead of posting anew
// (which survives restarts).
//
// It comments on the paths that count against the change - the merge gate's rule, see
// impact.Ledger - and says why: a route the change opened, or one it made likelier. A
// route that was there before the change is not its to answer for, and a comment on
// every one of them is the noise that teaches a team to stop reading.
type Commenter struct {
	*delivery[[]onPR]
	p      poster
	allow  *RepoAllow                   // where writes are permitted; nil denies everything
	judge  *impact.Ledger               // nil: every route through the change counts
	posted map[string]map[prRef]*posted // by tenant, for the pull requests its last pass spoke of
}

// posted is what is remembered of one pull request.
type posted struct {
	all     string            // hash of what the last pass had to say, once it is said
	refused map[string]string // route -> hash of its text, where the forge did not take it
}

// maxCommentPages bounds the marker search, at 100 comments per page: 5,000 are the most that GitLab
// takes on one merge request. The engine would write again what it has not found.
const maxCommentPages = 50

// maxComments bounds the comments made on one pull request, one for each route. A change that
// opens a hundred routes says one thing, and a forge limits the comments an hour takes.
const maxComments = 10

// maxTried bounds the comments on one route that the engine tries to edit, the latest first.
// Anybody can write one that looks like the engine's, and each try is a call.
const maxTried = 5

func newCommenter(p poster, allow *RepoAllow) *Commenter {
	c := &Commenter{p: p, allow: allow, posted: map[string]map[prRef]*posted{}}
	c.delivery = newDelivery("comment", c.errands)
	return c
}

func (c *Commenter) withJudge(l *impact.Ledger) *Commenter {
	c.judge = l
	return c
}

// permitted reports whether this comment may be posted at all. The slug comes from a
// node property, so it is attacker-influenceable input choosing a write destination -
// see repoguard.go. Dry-run is exempt because it makes no outbound call: the demo
// keeps printing what it would post without anyone having to configure an allowlist.
func (c *Commenter) permitted(slug string) bool {
	if !c.p.enabled() || c.allow.Permit(slug) {
		return true
	}
	slog.Warn("pr comment refused: repository not allowed",
		"forge", c.p.forge(), "slug", slug, "hint", "add it to REPO_ALLOWLIST")
	return false
}

// onPR is what a pass has to say on one pull request: the routes that count against it, the
// likeliest first.
type onPR struct {
	ref    prRef
	routes []onRoute
}

// onRoute is the text of the comment on one route, as it stands on the page.
type onRoute struct{ path, body string }

func (c *Commenter) OnCriticalPaths(ctx context.Context, tenant string, paths []analyzer.AttackPath) {
	c.hear(ctx, tenant, c.judged(tenant, paths), !c.p.enabled())
}

// judged is what the pass has to say. It is settled during the pass: the ledger judges by the
// latest one, and by the time the forge listens there may be another.
func (c *Commenter) judged(tenant string, paths []analyzer.AttackPath) []onPR {
	var out []onPR
	at := map[prRef]int{}
	for _, p := range paths {
		for _, t := range prsOn(p) {
			if !c.permitted(t.slug) {
				continue
			}
			v, counts := c.verdict(tenant, t, p)
			if !counts {
				continue // there before this change: not its to answer for
			}
			ref := prRef{slug: t.slug, number: t.number}
			i, ok := at[ref]
			if !ok {
				i = len(out)
				at[ref] = i
				out = append(out, onPR{ref: ref})
			}
			// One route can come once for each commit on it (analyzer.Sink).
			if !slices.ContainsFunc(out[i].routes, func(r onRoute) bool { return r.path == p.ID }) {
				out[i].routes = append(out[i].routes, onRoute{p.ID, strings.TrimSpace(marker(p.ID) + "\n" + commentBody(p, v))})
			}
		}
	}
	return out
}

// errands is one for each pull request on which there is something new to say. A pull request that
// the pass does not speak of is forgotten.
func (c *Commenter) errands(tenant string, prs []onPR) []errand {
	var errands []errand
	before, now := c.posted[tenant], make(map[prRef]*posted, len(prs))
	c.posted[tenant] = now
	for _, pr := range prs {
		on := before[pr.ref]
		if on == nil {
			on = &posted{refused: map[string]string{}}
		}
		now[pr.ref] = on
		h := hashString(fmt.Sprint(pr.routes))
		if on.all == h {
			continue
		}
		errands = append(errands, errand{fmt.Sprintf("%s\x00%s#%d", tenant, pr.ref.slug, pr.ref.number), func(ctx context.Context) error {
			err := c.upsert(ctx, pr, on.refused)
			if err == nil {
				on.all = h
			}
			return err
		}})
	}
	return errands
}

// verdict judges a path against a pull request through the commits of it the path
// carries - a later push may have restamped some of its assets and not others. The
// strongest reason wins, so the comment does not flip between two on alternate passes.
func (c *Commenter) verdict(tenant string, t prOnPath, p analyzer.AttackPath) (impact.Verdict, bool) {
	var best impact.Verdict
	for _, sha := range t.shas {
		v := c.judge.Judge(tenant, t.slug, sha, p)
		if v.Counts && rank(v.Change) > rank(best.Change) {
			best = v
		}
	}
	return best, best.Counts
}

func rank(ch impact.Change) int {
	switch ch {
	case impact.Introduced:
		return 4
	case impact.Worsened:
		return 3
	case impact.Later:
		return 2
	case impact.Recorded:
		return 1
	}
	return 0
}

const markerStart, markerEnd = "<!-- perspectivegraph:attack-path:", " -->"

// marker is what the comment on a route begins with, and is found by. The id has a part of two asset
// names in it, and a name can hold anything: what would end the marker, or its line, is an underscore
// here. The hash that ends the id still tells one from another.
func marker(route string) string {
	return markerStart + strings.Map(func(r rune) rune {
		if r == '>' || unicode.IsControl(r) {
			return '_'
		}
		return r
	}, route) + markerEnd
}

// on is the route that a comment is about, -1 for none of these. The marker counts where the comment
// begins with it: further down it is in the answer of somebody who quotes one. 1.44.1 wrote the id
// into it as it was.
func (pr onPR) on(comment string) int {
	if !strings.HasPrefix(comment, markerStart) {
		return -1
	}
	return slices.IndexFunc(pr.routes, func(r onRoute) bool {
		return strings.HasPrefix(comment, marker(r.path)) || strings.HasPrefix(comment, markerStart+r.path+markerEnd)
	})
}

// comment is one that the engine may have written: where it stands on the page, its id and text.
type comment struct {
	place    int
	id, body string
	theirs   bool // it may not be edited, and what it says of its route is true
}

// upsert says what a pass has to say on one pull request: a comment for each route. Those that
// exist are brought up to date, new ones are made while there are fewer than maxComments, and the
// last one says how many routes have none.
//
// A forge may let a token edit only what it wrote itself, and it may not take a text. Either leaves
// one route more without a comment, and changes what the last one has to say. So it makes one call
// at a time, and looks again at the whole page after each.
func (c *Commenter) upsert(ctx context.Context, pr onPR, refused map[string]string) error {
	hashes := map[string]string{} // by route
	for _, r := range pr.routes {
		hashes[r.path] = hashString(r.body)
	}
	maps.DeleteFunc(refused, func(route, hash string) bool { return hashes[route] != hash })

	there, places := map[string][]comment{}, 0 // by route, the oldest first
	if c.p.enabled() {
		err := c.p.list(ctx, pr.ref, func(id, body string) {
			body = strings.TrimSpace(body)
			if i := pr.on(body); i >= 0 {
				places++
				route := pr.routes[i].path
				on := append(there[route], comment{place: places, id: id, body: body})
				there[route] = on[max(0, len(on)-maxTried):]
			}
		})
		if err != nil {
			return err
		}
	}

	notTaken := 0
	for {
		left := unsaid(pr.routes, there, refused)
		if len(left) == 0 {
			return nil
		}
		route, text, at := left[0].route, left[0].text, left[0].at
		log := slog.With("forge", c.p.forge(), "slug", pr.ref.slug, "number", pr.ref.number, "path", route)
		on, old := there[route], comment{}
		if at >= 0 {
			old = on[at]
		}
		id, err := c.write(ctx, log, pr.ref, old.id, text)
		switch {
		case err == nil && at < 0:
			places++
			there[route] = []comment{{place: places, id: id, body: text}}
		case err == nil:
			on[at].body = text
		case away(err):
			return err
		case httpx.Refused(err):
			refused[route] = hashes[route]
			if notTaken++; notTaken == maxComments {
				return err // not about one text any more
			}
			metrics.OutboundFailures.WithLabelValues(c.kind).Inc()
			log.Error("the forge did not take this comment: not sent again while its text stays the same", "err", httpx.Reason(err))
		case at < 0:
			return err
		case sansOthers(old.body) == sansOthers(text):
			on[at].theirs = true
		default:
			// Somebody else's. The one before it may be the engine's, or the engine makes its own.
			there[route] = slices.Delete(on, at, at+1)
		}
	}
}

// write gives a comment its text, or makes one where there is no id.
func (c *Commenter) write(ctx context.Context, log *slog.Logger, ref prRef, id, text string) (string, error) {
	var err error
	switch {
	case !c.p.enabled():
		log.Info("pr commenter (dry-run)")
		fmt.Printf("\n--- would comment on %s %s#%d ---\n%s\n", c.p.forge(), ref.slug, ref.number, text)
	case id == "":
		if id, err = c.p.create(ctx, ref, text); err == nil {
			log.Info("created PR comment")
		}
	default:
		if err = c.p.update(ctx, ref, id, text); err == nil {
			log.Info("updated PR comment")
		}
	}
	return id, err
}

// others begins the line on the routes that have no comment.
const others = "\n\n**Other routes that count against this change: "

func sansOthers(text string) string {
	text, _, _ = strings.Cut(text, others)
	return text
}

// edit is one thing left to write: the text for a route, and which of the comments on that route
// gets it, -1 for a new one.
type edit struct {
	route, text string
	at          int
}

// unsaid lists what the page does not say yet, in the order in which it is written. The comment
// that ends the page has the number of the routes without one. The other texts settle that number,
// so they go first, and a number further up goes out when the end has its own.
func unsaid(routes []onRoute, there map[string][]comment, refused map[string]string) []edit {
	room := maxComments
	for _, r := range routes {
		if slices.ContainsFunc(there[r.path], func(c comment) bool { return !c.theirs }) {
			room--
		}
	}
	var said []onRoute
	last, end := "", 0 // the route of the comment that ends the page, and its place
	for _, r := range routes {
		on := there[r.path]
		if refused[r.path] != "" || len(on) == 0 && room <= 0 {
			continue
		}
		if len(on) == 0 {
			room--
			last, end = r.path, math.MaxInt
		}
		for _, c := range on {
			if !c.theirs && c.place > end {
				last, end = r.path, c.place
			}
		}
		said = append(said, r)
	}

	var texts, number, stale []edit
	for _, r := range said {
		text := r.body
		if without := len(routes) - len(said); without > 0 && r.path == last {
			text += fmt.Sprintf("%s%d.** The board lists them.", others, without)
		}
		put := func(at int, old comment) {
			e := edit{r.path, text, at}
			switch {
			case old.theirs || old.body == text:
			case r.path == last:
				number = append(number, e)
			case sansOthers(old.body) == text:
				stale = append(stale, e)
			default:
				texts = append(texts, e)
			}
		}
		if len(there[r.path]) == 0 {
			put(-1, comment{})
		}
		for at, old := range slices.Backward(there[r.path]) {
			put(at, old)
		}
	}
	return slices.Concat(texts, number, stale)
}

// ── comment rendering (forge-agnostic) ──────────────────────────────

// prOnPath is a pull/merge request whose context a path carries, with the commits of it
// stamped on the path's nodes.
type prOnPath struct {
	slug   string
	number int
	shas   []string
}

// prsOn lists the distinct pull/merge requests a path carries - every one, not the
// first: a route through two changes is a question for each of them.
func prsOn(p analyzer.AttackPath) []prOnPath {
	var out []prOnPath
	at := map[prRef]int{}
	for _, n := range p.Nodes {
		s, _ := n.Properties[ontology.PropRepoSlug].(string)
		num := toInt(n.Properties[ontology.PropPRNumber])
		if num <= 0 || !ValidSlug(s) {
			continue
		}
		sha, _ := n.Properties[ontology.PropCommitSHA].(string)
		ref := prRef{slug: s, number: num}
		i, ok := at[ref]
		if !ok {
			i = len(out)
			at[ref] = i
			out = append(out, prOnPath{slug: s, number: num})
		}
		if !slices.Contains(out[i].shas, sha) {
			out[i].shas = append(out[i].shas, sha)
		}
	}
	return out
}

func commentBody(p analyzer.AttackPath, v impact.Verdict) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## 🚨 PerspectiveGraph - reachable attack path detected\n\n")
	if p.RuntimeConfirmed {
		// By the hour: a sensor that goes on firing would have the comment written again each pass.
		when := ""
		if at := p.LastAlert(); !at.IsZero() {
			when = fmt.Sprintf(", the last time on %s and %s UTC", at.Format("2006-01-02 between 15:00"), at.Add(time.Hour).Format("15:00"))
		}
		fmt.Fprintf(&b, "> ⚡ **Runtime alert** - a runtime sensor (Falco) fired on an asset of this path%s. "+
			"It can be an attack, a test or harmless activity: look at the alert.\n\n", when)
	}
	entry := "an internet-exposed entry point"
	if p.Entry() == analyzer.EntryCredential {
		entry = "an identity, if its credentials leak,"
	}
	confidence := ""
	if p.ConfidenceLabel != "" {
		confidence = ", with " + p.ConfidenceLabel + " confidence"
	}
	fmt.Fprintf(&b, "This change sits on an **open attack path** "+
		"(estimated exploit likelihood **%.0f%%**%s) from %s "+
		"to a sensitive asset (%s).\n\n", p.Score*100, confidence, entry, remediationpkg.CodeSpan(p.Target().Name))
	switch v.Change {
	case impact.Introduced:
		fmt.Fprintf(&b, "**This change opens it:** nothing led from %s to %s before it.\n\n",
			remediationpkg.CodeSpan(p.Source().Name), remediationpkg.CodeSpan(p.Target().Name))
	case impact.Worsened:
		fmt.Fprintf(&b, "**This change makes it likelier:** %.0f%% before it, %.0f%% now.\n\n",
			v.PreviousScore*100, p.Score*100)
	case impact.Later:
		b.WriteString("**This route appeared through this change's assets after it arrived**, with no other " +
			"pull request arriving on it at the time - the rest of a large report, or a change made outside " +
			"a pull request. It runs through this change, so it counts.\n\n")
	}

	path := strings.TrimLeft(RenderPath(p), "\n")
	fence := strings.Repeat("`", max(3, remediationpkg.LongestRun(path, '`')+1))
	b.WriteString("**Path**\n" + fence + "\n")
	b.WriteString(path)
	b.WriteString(fence + "\n\n")

	if fixes := remediationpkg.Hints(p); len(fixes) > 0 {
		b.WriteString("**Suggested remediation**\n")
		for _, f := range fixes {
			fmt.Fprintf(&b, "- %s\n", remediationpkg.OneLine(f))
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "<sub>Posted by PerspectiveGraph · path %s. Cut any one edge on the path "+
		"to break it - you don't have to fix every finding.</sub>\n", remediationpkg.CodeSpan(p.ID))
	return b.String()
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

// hashString is a non-cryptographic content fingerprint used only to skip
// re-posting an unchanged PR comment (in-memory equality). SHA-256 (over SHA-1)
// keeps SAST/due-diligence scanners quiet, at no functional cost.
func hashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// pages asks for a list page by page, and gives each entry to each. more says whether another page
// follows, by the header of the answer and the number of entries. A short page is not the last one
// for that: a forge can cut the pages first, and then take out what the token may not see.
func pages[T any](ctx context.Context, client *http.Client, address string, headers map[string]string, more func(h http.Header, entries int) bool, each func(T)) error {
	var header http.Header
	heard := *client
	heard.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, err := cmp.Or(client.Transport, http.DefaultTransport).RoundTrip(r)
		if err == nil {
			header = resp.Header
		}
		return resp, err
	})
	for page := 1; page <= maxCommentPages; page++ {
		var entries []T
		if err := requestJSON(ctx, &heard, http.MethodGet, fmt.Sprintf("%s&page=%d", address, page), headers, nil, &entries); err != nil {
			return err
		}
		for _, e := range entries {
			each(e)
		}
		if !more(header, len(entries)) {
			break
		}
	}
	return nil
}

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

// requestJSON marshals in (when set) and delegates to the shared httpx helper.
func requestJSON(ctx context.Context, client *http.Client, method, url string, headers map[string]string, in, out any) error {
	var body []byte
	contentType := ""
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body, contentType = b, "application/json"
	}
	return httpx.Do(ctx, client, method, url, headers, contentType, body, out)
}
