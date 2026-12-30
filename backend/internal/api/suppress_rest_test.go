package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// authOn is an Authenticator that reports itself enabled without doing any real
// authentication: these tests exercise the handlers' ROLE checks, and the principal is
// injected directly into the context the way the auth middleware would.
type authOn struct{}

func (authOn) Enabled() bool { return true }
func (authOn) Authenticate(r *http.Request) (auth.Principal, bool) {
	return auth.PrincipalFromContext(r.Context()), true
}

func newAPI(t *testing.T, opts ...func(*API)) (*API, *suppress.Store) {
	t.Helper()
	m, err := graph.NewManager(context.Background(), func(context.Context, string) (graph.Store, error) {
		return memory.New(), nil
	})
	if err != nil {
		t.Fatalf("graph manager: %v", err)
	}
	st, err := suppress.New("")
	if err != nil {
		t.Fatalf("suppress store: %v", err)
	}
	a := New(m, analyzer.NewService(m, time.Second, nil), nil).WithSuppress(st)
	for _, o := range opts {
		o(a)
	}
	return a, st
}

// analysed has the engine finish its first analysis of a tenant: a verdict on a path waits for it.
func analysed(t *testing.T, a *API, tenant string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := a.manager.For(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = a.analyzer.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); a.analyzer.Status(tenant).Passes == 0; time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no analysis of tenant %q", tenant)
		}
	}
}

// asRole issues a request carrying an authenticated principal of the given role.
func asRole(method, target, body string, role auth.Role) *http.Request {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, target, nil)
	} else {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	return r.WithContext(auth.WithPrincipal(r.Context(),
		auth.Principal{Subject: "tester", Role: role, Tenant: "acme"}))
}

func serve(t *testing.T, a *API, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := a.Handler()
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// Suppressing a path takes it off the board - it is how a finding stops being reported.
// With auth on, that must be an admin-only act, or any read-only token could quietly
// hide the very attack paths the product exists to surface.
func TestSuppressionWritesRequireAdminWhenAuthIsOn(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })

	body := `{"pathId":"p1","reason":"accept-risk","owner":"sec@acme.test"}`
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"create as viewer", asRole(http.MethodPost, "/suppressions", body, auth.RoleViewer)},
		{"delete as viewer", asRole(http.MethodDelete, "/suppressions/p1", "", auth.RoleViewer)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := serve(t, a, tc.req); rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403 - a viewer could hide findings", rec.Code)
			}
		})
	}
}

// Reading the board is not privileged: an analyst has to be able to see what was
// suppressed and by whom, which is the point of keeping the record at all.
func TestSuppressionListIsReadableByAViewer(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	if rec := serve(t, a, asRole(http.MethodGet, "/suppressions", "", auth.RoleViewer)); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
}

func TestAdminCanSuppressAndUnsuppress(t *testing.T) {
	a, st := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })

	body := `{"pathId":"p1","reason":"accept-risk","owner":"sec@acme.test","note":"compensating control"}`
	rec := serve(t, a, asRole(http.MethodPost, "/suppressions", body, auth.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body)
	}
	if got, _ := st.List(context.Background(), "acme"); len(got) != 1 || got[0].PathID != "p1" {
		t.Fatalf("store holds %+v", got)
	}

	// 204: the un-suppression carries no body to return.
	if rec := serve(t, a, asRole(http.MethodDelete, "/suppressions/p1", "", auth.RoleAdmin)); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: status %d: %s", rec.Code, rec.Body)
	}
	if got, _ := st.List(context.Background(), "acme"); len(got) != 0 {
		t.Fatalf("record survived the delete: %+v", got)
	}
}

// A suppression without a reason or an owner is an untraceable decision, so the store
// rejects it - and the handler has to pass that back as the caller's fault, with the
// reason, rather than a 500.
func TestInvalidSuppressionIs400WithTheReason(t *testing.T) {
	a, _ := newAPI(t)
	for _, tc := range []struct{ name, body string }{
		{"no reason", `{"pathId":"p1","owner":"sec@acme.test"}`},
		{"no owner", `{"pathId":"p1","reason":"accept-risk"}`},
		{"no path", `{"reason":"accept-risk","owner":"sec@acme.test"}`},
		{"unknown reason", `{"pathId":"p1","reason":"because-i-said-so","owner":"sec@acme.test"}`},
		{"a year of five digits", `{"pathId":"p1","reason":"accept-risk","owner":"sec@acme.test","expiresAt":"9999-12-31T23:59:59-01:00"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/suppressions", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400 (body %s)", rec.Code, rec.Body)
			}
			if strings.TrimSpace(rec.Body.String()) == "" {
				t.Error("400 carried no reason for the caller to act on")
			}
		})
	}
}

func TestMalformedSuppressionBodyIs400(t *testing.T) {
	a, _ := newAPI(t)
	rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/suppressions", strings.NewReader(`{not json`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

// ttlDays is the ergonomic alternative to an RFC3339 timestamp; it has to produce a real
// expiry, or a "temporary" suppression silently becomes permanent.
func TestTTLDaysSetsAnExpiry(t *testing.T) {
	a, st := newAPI(t)
	body := `{"pathId":"p1","reason":"accept-risk","owner":"sec@acme.test","ttlDays":7}`
	if rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/suppressions", strings.NewReader(body))); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	got, _ := st.List(context.Background(), "")
	if len(got) != 1 || got[0].ExpiresAt == nil {
		t.Fatalf("no expiry recorded: %+v", got)
	}
	if d := time.Until(*got[0].ExpiresAt); d < 6*24*time.Hour || d > 8*24*time.Hour {
		t.Errorf("expiry is %v away, want about 7 days", d)
	}
}

// With auth off (the demo profile) the board stays usable without a principal, or
// `make demo` would not work out of the box.
func TestSuppressionWritesAreOpenWhenAuthIsOff(t *testing.T) {
	a, _ := newAPI(t)
	body := `{"pathId":"p1","reason":"accept-risk","owner":"sec@acme.test"}`
	if rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/suppressions", strings.NewReader(body))); rec.Code != http.StatusOK {
		t.Fatalf("status %d with auth disabled: %s", rec.Code, rec.Body)
	}
}

func TestSuppressionListReportsPersistence(t *testing.T) {
	a, _ := newAPI(t)
	rec := serve(t, a, httptest.NewRequest(http.MethodGet, "/suppressions", nil))
	var got struct {
		Suppressions []any `json:"suppressions"`
		Persistent   bool  `json:"persistent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, rec.Body)
	}
	if got.Persistent {
		t.Error("an in-memory store reported itself persistent, which would hide that decisions are lost on restart")
	}
}

// Suppressing a route takes that route off the board and no other: the next one between the
// same two assets, which nobody decided on, is shown in its place. The merge gate takes no
// notice of triage: a commit on that next route has opened nothing.
func TestSuppressingARouteShowsTheNextOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		a, st := newAPI(t)
		store, err := a.manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "cloudnet", ObservedAt: time.Now(),
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true}},
				{ID: "web", Label: ontology.LabelContainer, Name: "web"},
				{ID: "vpn", Label: ontology.LabelContainer, Name: "vpn", Properties: map[string]any{
					ontology.PropRepoSlug: testSlug, ontology.PropCommitSHA: testSHA}},
				{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}}},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: "lb", To: "web", ExploitProbability: 0.9},
				{Type: ontology.EdgeExposes, From: "lb", To: "vpn", ExploitProbability: 0.5},
				{Type: ontology.EdgeAssumes, From: "web", To: "role", ExploitProbability: 0.9},
				{Type: ontology.EdgeAssumes, From: "vpn", To: "role", ExploitProbability: 0.9}},
		}); err != nil {
			t.Fatal(err)
		}
		a.analyzer.WithDecisions(func(ctx context.Context, tenant string) (map[string]bool, error) {
			decided := map[string]bool{}
			active, err := st.ActiveSet(ctx, tenant)
			for id := range active {
				decided[id] = true
			}
			return decided, err
		})
		done := make(chan struct{})
		go func() { defer close(done); _ = a.analyzer.Run(ctx) }()
		defer func() { stop(); <-done }()

		board := func() (id, shown string) {
			t.Helper()
			time.Sleep(2 * time.Second) // a pass runs every second
			synctest.Wait()
			got := query(t, a, `{ attackPaths { id suppressed nodes { name } } posture { criticalPaths activePaths suppressedPaths }
				status { paths } prVerdict(slug: "`+testSlug+`", sha: "`+testSHA+`") { analysed criticalPaths } }`)
			for _, p := range got["attackPaths"].([]any) {
				p := p.(map[string]any)
				if id == "" {
					id = p["id"].(string)
				}
				shown += fmt.Sprintf("%v suppressed %v, ", p["nodes"].([]any)[1].(map[string]any)["name"], p["suppressed"])
			}
			return id, shown + fmt.Sprint(got["posture"], got["status"], got["prVerdict"])
		}
		id, shown := board()
		if want := "web suppressed false, map[activePaths:1 criticalPaths:1 suppressedPaths:0] map[paths:1] map[analysed:true criticalPaths:0]"; shown != want {
			t.Fatalf("before: %s\nwant    %s", shown, want)
		}
		if _, err := st.Put(ctx, suppress.Record{PathID: id, Tenant: graph.DefaultTenant, Reason: suppress.ReasonMitigatingControl, Owner: "ana"}); err != nil {
			t.Fatal(err)
		}
		_, shown = board()
		if want := "web suppressed true, vpn suppressed false, map[activePaths:1 criticalPaths:2 suppressedPaths:1] map[paths:2] map[analysed:true criticalPaths:0]"; shown != want {
			t.Errorf("with the first suppressed: %s\nwant %s", shown, want)
		}
	})
}

// The two boards, counting how often they are read in full.
type countedSuppressions struct {
	suppress.Suppressions
	reads *int
}

type countedTickets struct {
	ticket.Tickets
	reads *int
}

func (c countedSuppressions) List(ctx context.Context, tenant string) ([]suppress.Record, error) {
	*c.reads++
	return c.Suppressions.List(ctx, tenant)
}

func (c countedTickets) List(ctx context.Context, tenant string) ([]ticket.Ticket, error) {
	*c.reads++
	return c.Tickets.List(ctx, tenant)
}

// A decision whose time has run out, and a ticket closed on a path that is there all the same:
// the path is back on the board, and says what was decided on it.
func TestAPathBackOnTheBoardSaysWhatWasDecided(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := fanInAPI(t, 3)
		ids := pathIDs(t, a, "")
		st, _ := suppress.New("")
		tk, _ := ticket.New("", "")
		reads := 0
		a.WithSuppress(countedSuppressions{st, &reads}).WithTickets(countedTickets{tk, &reads})

		ctx := context.Background()
		until := time.Now().Add(time.Second)
		if _, err := st.Put(ctx, suppress.Record{PathID: ids[0], Reason: suppress.ReasonAcceptRisk, Owner: "secops", Note: "see RISK-12", ExpiresAt: &until}); err != nil {
			t.Fatal(err)
		}
		work := func(owner string) (closed func()) {
			t.Helper()
			opened, err := tk.Create(ctx, ticket.Ticket{PathID: ids[1], Owner: owner})
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond)
			return func() {
				if _, err := tk.Close(ctx, graph.DefaultTenant, opened.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
		board := func() string {
			t.Helper()
			reads = 0
			ask := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(
				`{"query":"{ attackPaths { suppressed lapsedSuppression { reason owner note } ticket { owner } closedTicket { owner } } }"}`))
			ask.Header.Set("Content-Type", "application/json")
			rec := serve(t, a, ask)
			if reads != 2 {
				t.Errorf("%d reads of the boards for one page, want each of the two once", reads)
			}
			var out bytes.Buffer
			if err := json.Compact(&out, rec.Body.Bytes()); err != nil {
				t.Fatal(err)
			}
			return out.String()
		}
		row := func(suppressed bool, lapsed, open, closed string) string {
			return fmt.Sprintf(`{"closedTicket":%s,"lapsedSuppression":%s,"suppressed":%v,"ticket":%s}`, closed, lapsed, suppressed, open)
		}
		nothing := row(false, "null", "null", "null")
		check := func(when, first, second string) {
			t.Helper()
			if got, want := board(), `{"data":{"attackPaths":[`+first+","+second+","+nothing+`]}}`; got != want {
				t.Errorf("%s:\ngot  %s\nwant %s", when, got, want)
			}
		}

		done := work("ana")
		check("both in force", row(true, "null", "null", "null"), row(false, "null", `{"owner":"ana"}`, "null"))

		time.Sleep(time.Second)
		done()
		lapsed := row(false, `{"note":"see RISK-12","owner":"secops","reason":"accept-risk"}`, "null", "null")
		check("after them", lapsed, row(false, "null", "null", `{"owner":"ana"}`))

		done = work("bob")
		check("with a second ticket open", lapsed, row(false, "null", `{"owner":"bob"}`, "null"))
		done()
		check("with that one closed too", lapsed, row(false, "null", "null", `{"owner":"bob"}`))
	})
}

// The open pages of a team poll the marker and load again when it moves, and what a colleague
// decides is in no graph. A marker that moves on its own would have every page load at every poll.
func TestTheMarkerMovesWithTheBoards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the tickets are of one instant, and in no order
		a, _ := testAPI(t)
		ctx := context.Background()
		st, _ := suppress.New("")
		tk, _ := ticket.New("", "")
		tests, _ := validation.New("")
		a.WithSuppress(st).WithTickets(tk).WithValidation(tests)
		seen := map[string]string{}
		moved := func(what string, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			for i := range 20 {
				got := a.view(viewerCtx()).fingerprint("7")
				if by, known := seen[got]; known != (i > 0) || !strings.HasPrefix(got, "7") {
					t.Fatalf("asked for the %d. time after %s, the marker is %q (seen after: %q)", i+1, what, got, by)
				}
				seen[got] = what
			}
		}
		moved("nothing", nil)
		_, err := st.Put(ctx, suppress.Record{PathID: "ap-1", Reason: suppress.ReasonAcceptRisk, Owner: "secops"})
		moved("a suppression", err)
		_, err = st.Put(ctx, suppress.Record{PathID: "ap-1", Reason: suppress.ReasonAcceptRisk, Owner: "secops", Note: "see RISK-12"})
		moved("a word on it", err)
		var last ticket.Ticket
		for i := range 8 {
			last, err = tk.Create(ctx, ticket.Ticket{PathID: fmt.Sprint("ap-", i), Owner: "team"})
			moved(fmt.Sprint("ticket ", i), err)
		}
		_, err = tk.Close(ctx, graph.DefaultTenant, last.ID)
		moved("a closed ticket", err)
		_, err = tests.Put(ctx, validation.Record{PathID: "ap-2", Outcome: validation.Confirmed, Source: "caldera"})
		moved("a test result", err)
		_, err = tests.Put(ctx, validation.Record{PathID: "ap-2", Outcome: validation.Confirmed, Source: "caldera"})
		moved("the same result once more", err)
		moved("the suppression taken back", st.Delete(ctx, graph.DefaultTenant, "ap-1"))
		_, err = st.Put(ctx, suppress.Record{PathID: "ap-3", Reason: suppress.ReasonDuplicate, Owner: "secops", ExpiresAt: new(time.Now().Add(time.Hour))})
		moved("one for an hour", err)
		time.Sleep(time.Hour)
		moved("the end of it", nil)

		if got := a.view(viewerCtx()).fingerprint(""); got != "" {
			t.Errorf("before the first pass the marker is %q, want none", got)
		}
	})
}

type oneTicket struct {
	ticket.Tickets
	t *ticket.Ticket
}

func (o oneTicket) List(context.Context, string) ([]ticket.Ticket, error) {
	return []ticket.Ticket{*o.t}, nil
}

// "Not sent to the tracker" stands beside a ticket until the tracker takes it: also on the page of
// whoever did not press the button.
func TestTheMarkerMovesWhenTheTrackerAnswers(t *testing.T) {
	a, _ := testAPI(t)
	tk := ticket.Ticket{ID: "tk-1", PathID: "ap-1", Owner: "team", Status: ticket.StatusOpen}
	a.WithTickets(oneTicket{t: &tk})
	marker := func() string { return a.view(viewerCtx()).fingerprint("7") }
	waiting := marker()
	tk.SendError = "it answered 502 Bad Gateway"
	refused := marker()
	tk.SendError, tk.SentAt = "", new(time.Now())
	if taken := marker(); waiting == refused || refused == taken || taken == waiting {
		t.Errorf("no answer yet: %s, refused: %s, taken: %s", waiting, refused, taken)
	}
}

// awayTickets and awayVerdicts are stores that cannot be read, as failingDecisions is.
type awayTickets struct{ ticket.Tickets }
type awayVerdicts struct{ validation.Verdicts }

var errAway = errors.New("the database went away")

func (failingDecisions) List(context.Context, string) ([]suppress.Record, error) { return nil, errAway }
func (awayTickets) List(context.Context, string) ([]ticket.Ticket, error)        { return nil, errAway }
func (awayVerdicts) Mark(context.Context, string) (string, error)                { return "", errAway }
func (awayVerdicts) List(context.Context, string) ([]validation.Record, error)   { return nil, errAway }
func (awayVerdicts) Get(context.Context, string, string) (validation.Record, bool, error) {
	return validation.Record{}, false, errAway
}

// The poll of a page used to end in an error when one board could not be read. The page took the
// engine for gone, and showed none of what the engine could still tell it.
func TestABoardThatCannotBeReadCostsNoMoreThanItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // the time stands still: no other pass moves the marker, or logs
		var log bytes.Buffer
		was := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		defer slog.SetDefault(was)

		a := seededAPI(t)
		synctest.Wait()
		st, _ := suppress.New("")
		tk, _ := ticket.New("", "")
		tests, _ := validation.New("")
		readable := func() { a.WithSuppress(st).WithTickets(tk).WithValidation(tests) }
		readable()
		polled := func() any {
			return query(t, a, `{ status { fingerprint stale } }`)["status"].(map[string]any)["fingerprint"]
		}
		pass := polled()
		for board, away := range map[string]func(){
			"suppressions": func() { a.WithSuppress(failingDecisions{}) },
			"tickets":      func() { a.WithTickets(awayTickets{}) },
			"test results": func() { a.WithValidation(awayVerdicts{}) },
		} {
			log.Reset()
			away()
			gone, cancel := context.WithCancel(viewerCtx())
			cancel()
			a.view(gone).fingerprint("7")
			if log.Len() > 0 {
				t.Errorf("%s: logged for a page that is gone: %s", board, log.String())
			}
			for range 3 {
				if got := polled(); got != fmt.Sprint(pass, ":unread") {
					t.Errorf("without the %s the marker is %v, want the pass's and a fixed word", board, got)
				}
			}
			readable()
			for range 3 {
				if got := polled(); got != pass {
					t.Errorf("with the %s back the marker is %v, want %v", board, got, pass)
				}
			}
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if len(lines) != 2 || !strings.Contains(lines[0], errAway.Error()) || !strings.Contains(lines[1], "can be read again") {
				t.Errorf("without the %s for three polls, and with them for three, the log has %q, want one line for each", board, lines)
			}
		}

		a.WithValidation(awayVerdicts{})
		h, err := a.Handler()
		if err != nil {
			t.Fatal(err)
		}
		res := postGraphQL(t, h, `{ attackPaths { nodes { name } validation { outcome } } }`)
		got, _ := json.Marshal(res.Data)
		if want := `{"attackPaths":[{"nodes":[{"name":"edge-alb"},{"name":"payments"},{"name":"payments-admin"}],"validation":null}]}`; string(got) != want || len(res.Errors) != 1 {
			t.Errorf("without the test results the routes are %s, with the errors %v, want\n%s and one error", got, res.Errors, want)
		}

		// Whoever loads the routes without asking for the marker is told once too.
		load := func() {
			for range 5 {
				if len(a.view(viewerCtx()).shownPaths()) != 1 {
					t.Fatal("the route is gone")
				}
			}
		}
		a.view(viewerCtx()).logUnread("the test results of the attack paths", nil)
		log.Reset()
		load()
		a.WithValidation(tests)
		load()
		lines := strings.Split(strings.TrimSpace(log.String()), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], errAway.Error()) || !strings.Contains(lines[1], "can be read again") {
			t.Errorf("five loads without the test results and five with them leave %q, want one line for each", lines)
		}
		log.Reset()
		a.WithSuppress(failingDecisions{})
		for range 3 {
			polled()
			load()
		}
		if n := strings.Count(log.String(), "\n"); n != 1 {
			t.Errorf("polls without the suppressions, with loads of the routes in between, leave %d lines, want one:\n%s", n, log.String())
		}
	})
}
