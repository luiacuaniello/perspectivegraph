package action

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// pass hands a pass to the sink and waits until the forge has heard of it.
func (c *Commenter) pass(ctx context.Context, tenant string, paths []analyzer.AttackPath) {
	_ = c.tell(ctx, tenant, c.judged(tenant, paths))
}

func (s *StatusReporter) pass(ctx context.Context, tenant string, paths []analyzer.AttackPath) {
	_ = s.tell(ctx, tenant, s.judged(tenant, paths))
}

// timedForge takes its time over each status, and answers with what answer gives.
type timedForge struct {
	takes  time.Duration
	answer func(sha, state string) error
	start  time.Time

	mu    sync.Mutex
	calls []string // "0s a=failure", the moment being the one it was asked at
}

func (f *timedForge) forge() string { return "github" }
func (f *timedForge) enabled() bool { return true }
func (f *timedForge) postStatus(ctx context.Context, _, sha, state, _, _ string) error {
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf("%v %s=%s", time.Since(f.start), sha, state))
	f.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(f.takes):
	}
	return f.answer(sha, state)
}

func (f *timedForge) said() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ", ")
}

// red is a pass in which each commit has a route that counts against it.
func red(commits ...string) (paths []analyzer.AttackPath) {
	for _, sha := range commits {
		p := pathWithPR("acme/web", sha, "db")
		p.ID = "ap-" + sha
		paths = append(paths, p)
	}
	return paths
}

// onForge runs a test against a status reporter whose forge has a clock of its own.
func onForge(t *testing.T, takes time.Duration, answer func(sha, state string) error, f func(ctx context.Context, r *StatusReporter, forge *timedForge)) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		forge := &timedForge{takes: takes, answer: answer, start: time.Now()}
		f(ctx, newStatusReporter(forge, mustAllow(t, "acme/*"), ""), forge)
		stop()
	})
}

func fine(string, string) error { return nil }

// A forge that does not answer costs the analysis nothing, of this tenant and of the others. It
// is left alone for a minute, and then longer, instead of being asked for every commit on every
// pass. The commit that got no answer goes last, so that it cannot be what holds up the rest.
func TestAForgeThatDoesNotAnswerHoldsUpNothing(t *testing.T) {
	failures := func() (n int) {
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		_, after, _ := strings.Cut(rec.Body.String(), `perspectivegraph_outbound_failures_total{kind="status"} `)
		_, _ = fmt.Sscan(after, &n)
		return n
	}
	before := failures()
	var up atomic.Bool
	onForge(t, 10*time.Second, func(string, string) error {
		if !up.Load() {
			return errors.New("no answer")
		}
		return nil
	}, func(ctx context.Context, r *StatusReporter, forge *timedForge) {
		began := time.Now()
		for range 5 {
			r.OnCriticalPaths(ctx, "acme", red("a", "b"))
			synctest.Wait()
			r.OnCriticalPaths(ctx, "globex", red("c"))
		}
		if waited := time.Since(began); waited != 0 {
			t.Errorf("the analysis waited %v for the forge", waited)
		}
		time.Sleep(4 * time.Minute)
		if got, want := forge.said(), "0s a=failure, 1m10s c=failure, 3m20s b=failure"; got != want {
			t.Errorf("asked while it was down: %s\nwant: %s", got, want)
		}
		up.Store(true)
		time.Sleep(10 * time.Minute)
		if got := forge.said(); strings.Count(got, "=") != 6 || !strings.HasSuffix(got, "c=failure, 7m40s a=failure, 7m50s b=failure") {
			t.Errorf("all the calls: %s\nwant each commit red once the forge is back", got)
		}
	})
	if n := failures() - before; n != 3 {
		t.Errorf("counted %d failures, want 3", n)
	}
}

// What a later pass says replaces what an earlier one had left to say: b's route is closed by
// the time the forge gets to it, and b is not turned red.
func TestAPassThatANewerOneReplacedSaysNoMore(t *testing.T) {
	onForge(t, 10*time.Second, fine, func(ctx context.Context, r *StatusReporter, forge *timedForge) {
		r.OnCriticalPaths(ctx, "acme", red("a", "b"))
		time.Sleep(5 * time.Second)
		r.OnCriticalPaths(ctx, "acme", red("a", "c"))
		time.Sleep(time.Minute)
		if got, want := forge.said(), "0s a=failure, 10s c=failure"; got != want {
			t.Errorf("said %s, want %s", got, want)
		}
		// Nor in a replica that has lost the tenant to another one.
		r.whileHeld(func(_ context.Context, tenant string) bool { return tenant != "acme" })
		r.OnCriticalPaths(ctx, "acme", nil)
		r.OnCriticalPaths(ctx, "globex", red("d"))
		time.Sleep(time.Minute)
		if got, want := forge.said(), "0s a=failure, 10s c=failure, 1m5s d=failure"; got != want {
			t.Errorf("without the tenant: said %s, want %s", got, want)
		}
	})
}

// A commit that is gone is refused each time. That is no reason to leave the others waiting, nor
// to ask for it on every pass.
func TestWhatTheForgeRefusesIsNotAskedOnEveryPass(t *testing.T) {
	onForge(t, 0, func(sha, _ string) error {
		if sha == "gone" {
			return &httpx.StatusError{Code: 422}
		}
		return nil
	}, func(ctx context.Context, r *StatusReporter, forge *timedForge) {
		for i := range 12 {
			r.OnCriticalPaths(ctx, "acme", red("gone", fmt.Sprintf("new%d", i)))
			time.Sleep(time.Minute)
		}
		got := forge.said()
		if n := strings.Count(got, "gone="); n != 2 || !strings.Contains(got, "10m0s gone=") {
			t.Errorf("asked %d times about the commit that is gone, want 2, ten minutes apart: %s", n, got)
		}
		if n := strings.Count(got, "=failure") - 2; n != 12 || !strings.Contains(got, "5m0s new5=failure") {
			t.Errorf("%d of the 12 other commits turned red, each in the pass that found it: %s", n, got)
		}
	})
}

// A status that got no answer may be there all the same. Its commit turns green when the route
// is closed: it used to be forgotten, and stayed red for good.
func TestAStatusThatMayHaveArrivedIsClearedLater(t *testing.T) {
	onForge(t, time.Second, func(_, state string) error {
		if state == "failure" {
			return errors.New("the answer was lost")
		}
		return nil
	}, func(ctx context.Context, r *StatusReporter, forge *timedForge) {
		r.OnCriticalPaths(ctx, "acme", red("a"))
		time.Sleep(30 * time.Second)
		r.OnCriticalPaths(ctx, "acme", nil)
		time.Sleep(5 * time.Minute)
		if got, want := forge.said(), "0s a=failure, 1m1s a=success"; got != want {
			t.Errorf("said %s, want %s", got, want)
		}
	})
}

// What concerns the forge ends the round; what concerns one pull request does not.
func TestWhatIsTheForgesOwnTrouble(t *testing.T) {
	limit := fmt.Errorf("%w: You have exceeded a secondary rate limit", &httpx.StatusError{Code: 403})
	pace := fmt.Errorf("%w: Validation Failed: was submitted too quickly", &httpx.StatusError{Code: 422})
	for want, errs := range map[bool][]error{
		true:  {errors.New("dial tcp: no route to host"), &httpx.StatusError{Code: 502}, &httpx.StatusError{Code: 401}, &httpx.StatusError{Code: 429}, limit, pace},
		false: {&httpx.StatusError{Code: 403}, &httpx.StatusError{Code: 404}, &httpx.StatusError{Code: 422}},
	} {
		for _, err := range errs {
			if got := away(err); got != want {
				t.Errorf("%d %q: the forge's own trouble %v, want %v", httpx.Status(err), err, got, want)
			}
		}
	}
}

// memoryForge keeps the comments of one pull request.
type memoryForge struct {
	refuse func() error
	bad    string // a text that the forge does not take

	mu       sync.Mutex
	comments []string // the id is the place in the list
	foreign  []int    // the ids of those that the token may not edit
	calls    []string
}

// another writes comments with a token of its own.
func (f *memoryForge) another(bodies ...string) {
	for _, body := range bodies {
		f.foreign = append(f.foreign, len(f.comments))
		f.comments = append(f.comments, body)
	}
}

func (f *memoryForge) forge() string { return "github" }
func (f *memoryForge) enabled() bool { return true }

// call notes a call, and does what it asks for unless it is refused.
func (f *memoryForge) call(what string, do func()) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, what)
	if f.refuse != nil {
		if err := f.refuse(); err != nil {
			return err
		}
	}
	do()
	return nil
}

func (f *memoryForge) list(_ context.Context, _ prRef, each func(id, body string)) error {
	return f.call("list", func() {
		for i, body := range f.comments {
			each(strconv.Itoa(i), body)
		}
	})
}

func (f *memoryForge) create(_ context.Context, _ prRef, body string) (id string, err error) {
	bad := f.takes(body)
	err = f.call("create", func() {
		if bad == nil {
			id = strconv.Itoa(len(f.comments))
			f.comments = append(f.comments, body)
		}
	})
	return id, cmp.Or(err, bad)
}

func (f *memoryForge) takes(body string) error {
	if f.bad != "" && strings.Contains(body, f.bad) {
		return &httpx.StatusError{Code: http.StatusUnprocessableEntity}
	}
	return nil
}

func (f *memoryForge) update(_ context.Context, _ prRef, id, body string) error {
	at, _ := strconv.Atoi(id)
	err := f.takes(body)
	if slices.Contains(f.foreign, at) {
		err = &httpx.StatusError{Code: http.StatusForbidden}
	}
	return cmp.Or(f.call("update", func() {
		if err == nil {
			f.comments[at] = body
		}
	}), err)
}

// heard is what was asked of the forge since the last time, and the comments there are.
func (f *memoryForge) heard() (calls string, comments []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls, f.calls = strings.Join(f.calls, " "), nil
	return calls, slices.Clone(f.comments)
}

var shortForm = regexp.MustCompile(`(?s)attack-path:(\S+) -->(?:.*likelihood \*\*(\d+%))?(?:.*against this change: (\d+))?`)

// inShort is what comments say: the route, the estimate, and the number of other routes.
func inShort(comments ...string) string {
	var out []string
	for _, body := range comments {
		m := shortForm.FindStringSubmatch(body)
		if m[2] == "" {
			m[2] = "old"
		}
		out = append(out, strings.TrimSpace(strings.Join(m[1:], " ")))
	}
	return strings.Join(out, ", ")
}

func routesOn(n int) (paths []analyzer.AttackPath) {
	for i := range n {
		p := samplePath(0.9 - float64(i)/100)
		p.ID = fmt.Sprintf("ap-%d", i)
		paths = append(paths, p)
	}
	return paths
}

// A change that opens a hundred routes gets ten comments, and the last says how many routes
// have none. The comments of the pull request are read once, not once for each route.
func TestTheCommentsOnOneChangeAreFew(t *testing.T) {
	ctx := context.Background()
	forge := &memoryForge{}
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c := start()
	c.pass(ctx, "default", routesOn(100))
	calls, comments := forge.heard()
	if calls != "list"+strings.Repeat(" create", maxComments) {
		t.Fatalf("calls: %s", calls)
	}
	const more = "**Other routes that count against this change: 90.**"
	for i, body := range comments {
		if !strings.Contains(body, fmt.Sprintf("attack-path:ap-%d -->", i)) || strings.Contains(body, more) != (i == maxComments-1) {
			t.Errorf("comment %d:\n%s", i, body)
		}
	}

	// The same routes in another order, here and after a restart: nothing to say.
	turned := routesOn(100)
	slices.Reverse(turned[5:])
	for what, c := range map[string]*Commenter{"another order": c, "another order after a restart": start()} {
		c.pass(ctx, "default", turned)
		if calls, comments := forge.heard(); calls != "list" || len(comments) != maxComments {
			t.Errorf("%s: calls %q, %d comments, want them read and left as they are", what, calls, len(comments))
		}
	}
}

// before is how the engine's comment on a route read in another release.
func before(route string) string {
	return "<!-- perspectivegraph:attack-path:" + route + " -->\nThis change sits on a **verified attack path**"
}

// The comments that exist are brought up to date however many they are, and those made count
// against the limit. The last one names the number of routes that have none, and no other.
func TestEveryCommentThatExistsIsKeptUpToDate(t *testing.T) {
	for _, c := range []struct {
		old, routes int
		calls       string
		without     string // how many routes have no comment
	}{
		{12, 12, "list" + strings.Repeat(" update", 12), ""},
		{12, 14, "list" + strings.Repeat(" update", 12), "2"},
		{8, 14, "list" + strings.Repeat(" update", 8) + " create create", "4"},
	} {
		forge := &memoryForge{}
		for i := range c.old {
			forge.comments = append(forge.comments, before(fmt.Sprintf("ap-%d", i)))
		}
		newCommenter(forge, mustAllow(t, "acme/*")).pass(context.Background(), "default", routesOn(c.routes))
		calls, comments := forge.heard()
		if calls != c.calls {
			t.Errorf("%d comments and %d routes: calls %q, want %q", c.old, c.routes, calls, c.calls)
		}
		for i, body := range comments {
			if strings.Contains(body, "verified") {
				t.Errorf("%d comments and %d routes: number %d has the old words", c.old, c.routes, i)
			}
			_, says, _ := strings.Cut(body, "**Other routes that count against this change: ")
			if says, _, _ = strings.Cut(says, "."); (i == len(comments)-1 && says != c.without) || (i < len(comments)-1 && says != "") {
				t.Errorf("%d comments and %d routes: number %d says that %q have none, want %q in the last", c.old, c.routes, i, says, c.without)
			}
		}
	}
}

// Another token wrote the first comments, or a contributor did, to keep the engine quiet. The
// engine makes its own beside those, once, and says the rest.
func TestACommentThatCannotBeEditedHoldsUpNoOther(t *testing.T) {
	forge := &memoryForge{}
	forge.another(before("ap-0"), before("ap-0"), before("ap-3"))
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c, routes := start(), routesOn(5)
	c.pass(context.Background(), "default", routes)
	if calls, comments := forge.heard(); calls != "list update update create create create update create create" || len(comments) != 8 {
		t.Fatalf("%d comments after %q", len(comments), calls)
	}
	for _, again := range []*Commenter{c, start()} {
		for i := range routes {
			routes[i].Score -= 0.05
		}
		again.pass(context.Background(), "default", routes)
		calls, comments := forge.heard()
		if calls != "list"+strings.Repeat(" update", 8) || len(comments) != 8 {
			t.Fatalf("the routes are less likely now: %d comments after %q, want each tried and none made", len(comments), calls)
		}
		for i, body := range comments {
			if strings.Contains(body, "verified") != (i < 3) {
				t.Errorf("comment %d, the first three being somebody else's, reads\n%s", i, body)
			}
		}
	}
}

// An answer that quotes one of the engine's comments has its marker too, further down. It is
// somebody's own words, and stays as it is where the token may edit it.
func TestAnAnswerThatQuotesTheEngineStaysAsItIs(t *testing.T) {
	forge := &memoryForge{}
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c, routes := start(), routesOn(1)
	c.pass(context.Background(), "default", routes)
	_, comments := forge.heard()
	answer := "> " + strings.ReplaceAll(comments[0], "\n", "\n> ") + "\n\nWe accept this one."
	forge.comments = append(forge.comments, answer)
	for _, c := range []*Commenter{c, start()} {
		routes[0].Score -= 0.1
		forge.comments[0] = "\n" + forge.comments[0] // white space before the marker is nothing
		c.pass(context.Background(), "default", routes)
		calls, comments := forge.heard()
		if got, want := inShort(comments[0]), fmt.Sprintf("ap-0 %.0f%%", routes[0].Score*100); calls != "list update" || got != want {
			t.Errorf("calls %q, and the engine's comment says %s, want %s", calls, got, want)
		}
		if comments[1] != answer {
			t.Errorf("the answer reads now\n%s", comments[1])
		}
	}
}

// The id of a route has a part of two asset names in it, and whoever sends the assets names them.
// Whatever it holds, the marker ends with its line, and the comment is found again after a restart. One
// that 1.44.1 wrote is found too, though that had the id as it was.
func TestACommentIsFoundWhateverTheAssetsAreCalled(t *testing.T) {
	ids := []string{
		"ap-edge-Customer Records-1a2b3c4d",
		"ap-edge-one\ntwo\r\nthree\x00-2a2b3c4d",
		"ap-edge-a --><b>bold-3a2b3c4d",
		"ap-edge-a--!>b-4a2b3c4d",
		"ap-edge-a--_b-5a2b3c4d",
		"ap-%s-100%-6a2b3c4d",
		"ap-règle-données 🔑-7a2b3c4d",
		"ap-" + strings.Repeat("a long name ", 200) + "-8a2b3c4d",
	}
	for _, old := range []int{0, len(ids)} { // comments that 1.44.1 left
		forge := &memoryForge{}
		for _, id := range ids[:old] {
			forge.comments = append(forge.comments, before(id))
		}
		for _, score := range []float64{0.9, 0.8} {
			var paths []analyzer.AttackPath
			for _, id := range ids {
				p := samplePath(score)
				p.ID = id
				paths = append(paths, p)
			}
			newCommenter(forge, mustAllow(t, "acme/*")).pass(context.Background(), "default", paths)
			calls, comments := forge.heard()
			if len(comments) != len(ids) {
				t.Fatalf("%d old comments, at %.1f: %d comments after %q, want one for each of the %d routes", old, score, len(comments), calls, len(ids))
			}
			for i, body := range comments {
				line, _, _ := strings.Cut(body, "\n")
				if end := strings.Index(body, "-->"); end != len(line)-len("-->") {
					t.Errorf("%q: the marker ends at %d, and its line reads %q", ids[i], end, line)
				}
				if !strings.Contains(body, fmt.Sprintf("likelihood **%.0f%%**", score*100)) {
					t.Errorf("%q: at %.1f the comment reads\n%s", ids[i], score, body)
				}
			}
		}
	}
}

// The estimate goes up and comes back, beside comments of another bot that say what it was. The
// engine's own says what it is, each time.
func TestTheEnginesOwnCommentSaysWhatIsTrue(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		forge := &memoryForge{}
		c := newCommenter(forge, mustAllow(t, "acme/*"))
		copyOf := func(score float64) string {
			return c.judged("default", []analyzer.AttackPath{samplePath(score)})[0].routes[0].body
		}
		forge.another(copyOf(0.90))
		for i, step := range []struct {
			score       float64
			calls, page string // the engine's comment is the second one
		}{
			{0.90, "list", "90%"},
			{0.95, "list update create", "90% 95%"},
			{0.90, "list update", "90% 90%"},
			{0.95, "list update update update", "90% 95% 90%"},
			{0.90, "list update", "90% 90% 90%"},
		} {
			if i == 3 {
				forge.another(copyOf(0.90))
			}
			if restarts {
				c = newCommenter(forge, mustAllow(t, "acme/*"))
			}
			c.pass(context.Background(), "default", []analyzer.AttackPath{samplePath(step.score)})
			calls, comments := forge.heard()
			var page []string
			for _, body := range comments {
				page = append(page, strings.Fields(inShort(body))[1])
			}
			if got := strings.Join(page, " "); calls != step.calls || got != step.page {
				t.Errorf("restarts %v, step %d: calls %q and the page %s, want %q and %s", restarts, i, calls, got, step.calls, step.page)
			}
		}
	}
}

// What another bot says stands where it is true: the engine does not say it twice, and counts it.
func TestACommentOfAnotherThatIsTrueStands(t *testing.T) {
	forge := &memoryForge{}
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c, routes := start(), routesOn(13)
	for _, r := range c.judged("default", routes)[0].routes[:12] {
		forge.another(r.body)
	}
	for i, c := range []*Commenter{c, start()} {
		c.pass(context.Background(), "default", routes)
		if calls, comments := forge.heard(); len(comments) != 13 || inShort(comments[12]) != "ap-12 78%" {
			t.Errorf("start %d: after %q the engine says %s, want ap-12 78%% alone", i, calls, inShort(comments[12:]...))
		}
	}
}

// Forty comments are there from another bot. The engine makes ten beside them, on the likeliest
// routes, and the last of its own has the number of the others - also when another comment follows.
func TestTheLimitHoldsBesideTheCommentsOfAnother(t *testing.T) {
	forge := &memoryForge{}
	for i := range 40 {
		forge.another(before(fmt.Sprintf("ap-%d", i)))
	}
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c, routes := start(), routesOn(40)
	for i, step := range []struct {
		c    *Commenter
		made int
		own  string
	}{
		{c, 10, "ap-0 90%, ap-1 89%, ap-2 88%, ap-3 87%, ap-4 86%, ap-5 85%, ap-6 84%, ap-7 83%, ap-8 82%, ap-9 81% 30"},
		{c, 0, "ap-0 85%, ap-1 84%, ap-2 83%, ap-3 82%, ap-4 81%, ap-5 80%, ap-6 79%, ap-7 78%, ap-8 77%, ap-9 76% 30"},
		{start(), 0, "ap-0 80%, ap-1 79%, ap-2 78%, ap-3 77%, ap-4 76%, ap-5 75%, ap-6 74%, ap-7 73%, ap-8 72%, ap-9 71% 30"},
	} {
		step.c.pass(context.Background(), "default", routes)
		calls, comments := forge.heard()
		if made := strings.Count(calls, " create"); made != step.made {
			t.Errorf("step %d: %d new comments, want %d: %s", i, made, step.made, calls)
		}
		if got := inShort(comments[40:50]...); got != step.own {
			t.Errorf("step %d: the engine's comments say\n%s, want\n%s", i, got, step.own)
		}
		if i == 0 {
			forge.another(before("ap-3"))
		}
		for i := range routes {
			routes[i].Score -= 0.05
		}
	}
}

// A text that the forge does not take is one comment less, and not the end of the others: a route that
// opens a minute later has its own at once. The text is not sent again while it stays the same.
func TestATextThatTheForgeRefusesHoldsUpNoOther(t *testing.T) {
	forge := &memoryForge{comments: []string{before("ap-1")}}
	start := func() *Commenter { return newCommenter(forge, mustAllow(t, "acme/*")) }
	c, routes := start(), routesOn(4)
	for i, step := range []struct {
		routes      []analyzer.AttackPath
		bad         string
		calls, page string
	}{
		{routes[:3], "ap-1", "list create update create", "ap-1 old, ap-0 90%, ap-2 88% 1"},
		{routes[:3], "ap-1", "", "ap-1 old, ap-0 90%, ap-2 88% 1"},
		{routes[:4], "ap-1", "list create update", "ap-1 old, ap-0 90%, ap-2 88%, ap-3 87% 1"},
		{routes[1:4], "ap-1", "list", "ap-1 old, ap-0 90%, ap-2 88%, ap-3 87% 1"},
		{routesOn(5), "ap-4", "list update create", "ap-1 89%, ap-0 90%, ap-2 88%, ap-3 87% 1"}, // after a restart
		{routesOn(6), "ap-5", "list create update", "ap-1 89%, ap-0 90%, ap-2 88%, ap-3 87% 2"},
	} {
		if i == 4 {
			c = start()
		}
		forge.bad = "attack-path:" + step.bad + " "
		c.pass(context.Background(), "default", step.routes)
		if calls, comments := forge.heard(); calls != step.calls || inShort(comments...) != step.page {
			t.Errorf("step %d: calls %q and the page %s\nwant %q and %s", i, calls, inShort(comments...), step.calls, step.page)
		}
		if len(c.refused) != 0 {
			t.Errorf("step %d: the pull request is left alone for a while", i)
		}
	}

	// Another text is another matter.
	routes = routesOn(6)
	routes[4].Score = 0.5
	c.pass(context.Background(), "default", routes)
	if calls, comments := forge.heard(); calls != "list create update" || inShort(comments[4:]...) != "ap-4 50% 1" {
		t.Errorf("the refused text has changed: calls %q and the page %s", calls, inShort(comments...))
	}
}

// Where the forge takes none of ten texts, it is not about a text any more: the pull request is left
// alone for ten minutes. Each text is sent once all the same.
func TestAPullRequestThatTakesNoTextIsLeftAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		forge := &memoryForge{bad: "attack-path"}
		c := newCommenter(forge, mustAllow(t, "acme/*"))
		for minute := range 40 {
			c.pass(t.Context(), "default", routesOn(25))
			want := map[int]string{0: "list" + strings.Repeat(" create", 10), 10: "list" + strings.Repeat(" create", 10), 20: "list" + strings.Repeat(" create", 5)}
			if calls, _ := forge.heard(); calls != want[minute] {
				t.Errorf("minute %d: calls %q, want %q", minute, calls, want[minute])
			}
			time.Sleep(time.Minute)
		}
	})
}

// Anybody can write comments that look like the engine's. Of those on one route it tries the last
// few, and makes its own.
func TestAHundredCopiesCostFewCalls(t *testing.T) {
	forge := &memoryForge{}
	for range 100 {
		forge.another(before("ap-0"))
	}
	c, routes := newCommenter(forge, mustAllow(t, "acme/*")), routesOn(1)
	for _, want := range []string{"list" + strings.Repeat(" update", maxTried) + " create", "list" + strings.Repeat(" update", maxTried)} {
		c.pass(context.Background(), "default", routes)
		calls, comments := forge.heard()
		if got := fmt.Sprintf("ap-0 %.0f%%", routes[0].Score*100); calls != want || len(comments) != 101 || inShort(comments[100]) != got {
			t.Errorf("%d comments after %q, the last being %s, want %q and %s", len(comments), calls, inShort(comments[len(comments)-1]), want, got)
		}
		routes[0].Score -= 0.1
	}
}

// Whatever call is the last one before the forge goes away or the engine stops, the page is the same
// in the end: what is there is not made twice, and the number is where it belongs.
func TestTheCommentsGoOnFromWhereTheyStood(t *testing.T) {
	ctx, routes := context.Background(), routesOn(14)
	play := func(cut int, restart bool) (page string, calls int) {
		forge := &memoryForge{comments: []string{before("ap-3"), before("ap-0")}}
		forge.another(before("ap-1"), before("ap-11"))
		c := newCommenter(forge, mustAllow(t, "acme/*"))
		forge.refuse = func() error {
			if calls++; calls >= cut {
				return &httpx.StatusError{Code: http.StatusBadGateway}
			}
			return nil
		}
		c.pass(ctx, "default", routes)
		forge.refuse = nil
		if restart {
			c = newCommenter(forge, mustAllow(t, "acme/*"))
		}
		c.pass(ctx, "default", routes)
		forge.heard()
		c.pass(ctx, "default", routes)
		again, comments := forge.heard()
		if again != "" {
			t.Errorf("cut at call %d: %q for the same routes again", cut, again)
		}
		return inShort(comments...), calls
	}
	whole, calls := play(math.MaxInt, false)
	if want := "ap-3 87%, ap-0 90%, ap-1 old, ap-11 old, ap-1 89%, ap-2 88%, ap-4 86%, ap-5 85%, ap-6 84%, ap-7 83%, ap-8 82%, ap-9 81% 4"; whole != want {
		t.Fatalf("the page reads %s\nwant %s", whole, want)
	}
	for cut := 1; cut <= calls; cut++ {
		for _, restart := range []bool{false, true} {
			if got, _ := play(cut, restart); got != whole {
				t.Errorf("cut at call %d, restart %v: the page reads %s\nwant %s", cut, restart, got, whole)
			}
		}
	}
}

// A forge that takes no comment at all is not asked for each route. And one that did not answer an
// edit may have made it: a new comment would say the same twice.
func TestAForgeThatTakesNothingIsAskedOnce(t *testing.T) {
	for _, c := range []struct {
		there []string
		code  int
		calls string
	}{
		{nil, http.StatusForbidden, "list create"},
		{[]string{before("ap-0"), before("ap-0")}, http.StatusBadGateway, "list update"},
	} {
		forge := &memoryForge{comments: c.there}
		forge.refuse = func() error {
			if len(forge.calls) == 2 {
				return &httpx.StatusError{Code: c.code}
			}
			return nil
		}
		newCommenter(forge, mustAllow(t, "acme/*")).pass(context.Background(), "default", routesOn(5))
		if calls, comments := forge.heard(); calls != c.calls || len(comments) != len(c.there) {
			t.Errorf("%d: %d comments after %q, want %q", c.code, len(comments), calls, c.calls)
		}
	}
}

// The same routes again are no reason to call the forge. A route that comes once for each commit
// on it (analyzer.Sink) is one comment, and each tenant has its own to say on a pull request.
func TestTheSamePassAgainCallsNobody(t *testing.T) {
	forge := &memoryForge{}
	c := newCommenter(forge, mustAllow(t, "acme/*"))
	for range 2 {
		c.pass(context.Background(), "default", []analyzer.AttackPath{samplePath(0.9), samplePath(0.4)})
		c.pass(context.Background(), "globex", routesOn(2))
	}
	if calls, _ := forge.heard(); calls != "list create list create create" {
		t.Errorf("calls %q, want one comment for the first tenant's route, two for the other's, and none written again", calls)
	}

	// What is remembered of a pull request goes when a pass does not speak of it.
	c.pass(context.Background(), "default", nil)
	if mine, others := len(c.posted["default"]), len(c.posted["globex"]); mine != 0 || others != 1 {
		t.Errorf("%d pull requests of the first tenant are remembered and %d of the other, want 0 and 1", mine, others)
	}
}

// GitHub says "too many" with a 403. What was asked goes on after the pause, from where it stood.
func TestTheCommentsGoOnAfterARateLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		var left atomic.Int32
		left.Store(5)
		forge := &memoryForge{refuse: func() error {
			if left.Add(-1) < 0 {
				return fmt.Errorf("%w: You have exceeded a secondary rate limit", &httpx.StatusError{Code: 403})
			}
			return nil
		}}
		c := newCommenter(forge, mustAllow(t, "acme/*"))
		c.OnCriticalPaths(ctx, "default", routesOn(8))
		synctest.Wait()
		if calls, comments := forge.heard(); len(comments) != 4 || calls != "list create create create create create" {
			t.Fatalf("%d comments after %q, want 4, and no call after the refusal", len(comments), calls)
		}
		left.Store(100)
		time.Sleep(time.Minute)
		synctest.Wait()
		if calls, comments := forge.heard(); len(comments) != 8 || calls != "list create create create create" {
			t.Errorf("%d comments after %q, want the other 4 made and none written twice", len(comments), calls)
		}
	})
}
