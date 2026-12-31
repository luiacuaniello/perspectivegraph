package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
)

// withBoards attaches in-memory ticket and validation stores to an API under test.
func withBoards(t *testing.T, a *API) (*ticket.Store, *validation.Store) {
	t.Helper()
	tk, err := ticket.New("", "")
	if err != nil {
		t.Fatalf("ticket store: %v", err)
	}
	vs, err := validation.New("")
	if err != nil {
		t.Fatalf("validation store: %v", err)
	}
	a.WithTickets(tk).WithValidation(vs)
	return tk, vs
}

// ── tickets ─────────────────────────────────────────────────────────────────

// A ticket is the closed-loop half of the product: it asserts someone owns a path and
// will fix it. Opening or closing one under a read-only token would let anyone declare
// work done, so with auth on both are admin-only.
func TestTicketWritesRequireAdminWhenAuthIsOn(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	withBoards(t, a)

	body := `{"pathId":"p1","title":"cut edge-alb → payments-admin","owner":"sec@acme.test"}`
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"create as viewer", asRole(http.MethodPost, "/tickets", body, auth.RoleViewer)},
		{"close as viewer", asRole(http.MethodPost, "/tickets/t1/close", "", auth.RoleViewer)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := serve(t, a, tc.req); rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403", rec.Code)
			}
		})
	}
}

func TestTicketListIsReadableByAViewer(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	withBoards(t, a)
	if rec := serve(t, a, asRole(http.MethodGet, "/tickets", "", auth.RoleViewer)); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
}

func TestAdminCanOpenAndCloseATicket(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	tk, _ := withBoards(t, a)

	body := `{"pathId":"p1","title":"cut the route","owner":"sec@acme.test","route":"edge-alb → payments-admin"}`
	rec := serve(t, a, asRole(http.MethodPost, "/tickets", body, auth.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("create: status %d: %s", rec.Code, rec.Body)
	}
	var created struct {
		ID     string `json:"id"`
		PathID string `json:"path_id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("create response is not JSON: %v (%s)", err, rec.Body)
	}
	if created.ID == "" {
		t.Fatalf("no ticket id returned, so the caller cannot close it later: %s", rec.Body)
	}
	if got, _ := tk.List(context.Background(), "acme"); len(got) != 1 {
		t.Fatalf("store holds %d tickets, want 1", len(got))
	}

	if rec := serve(t, a, asRole(http.MethodPost, "/tickets/"+created.ID+"/close", "", auth.RoleAdmin)); rec.Code != http.StatusOK {
		t.Fatalf("close: status %d: %s", rec.Code, rec.Body)
	}
}

// Closing something that does not exist is the caller's mistake, and must be
// distinguishable from a server fault or they will retry forever.
func TestClosingAnUnknownTicketIs404(t *testing.T) {
	a, _ := newAPI(t)
	withBoards(t, a)
	rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/tickets/does-not-exist/close", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404: %s", rec.Code, rec.Body)
	}
}

// A ticket with no path or no owner is not accountable work, so the store refuses it
// and the handler has to report that as a 400 carrying the reason.
func TestInvalidTicketIs400WithTheReason(t *testing.T) {
	a, _ := newAPI(t)
	withBoards(t, a)
	for _, tc := range []struct{ name, body string }{
		{"no path", `{"title":"x","owner":"sec@acme.test"}`},
		{"no owner", `{"pathId":"p1","title":"x"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/tickets", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "ticket:") {
				t.Errorf("400 does not carry the store's reason: %s", rec.Body)
			}
		})
	}
}

func TestMalformedTicketBodyIs400(t *testing.T) {
	a, _ := newAPI(t)
	withBoards(t, a)
	rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/tickets", strings.NewReader(`{oops`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

// ── validations ─────────────────────────────────────────────────────────────

// Verdicts are what the whole calibration report is computed from. If a read-only token
// could file them, anyone could make the engine look as well-calibrated as they liked -
// which would quietly destroy the one number the product asks to be judged on.
func TestValidationWritesRequireAdminWhenAuthIsOn(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	withBoards(t, a)

	body := `{"pathId":"p1","outcome":"confirmed","source":"caldera"}`
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"record as viewer", asRole(http.MethodPost, "/validations", body, auth.RoleViewer)},
		{"delete as viewer", asRole(http.MethodDelete, "/validations/v1", "", auth.RoleViewer)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := serve(t, a, tc.req); rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403 - a viewer could forge the calibration dataset", rec.Code)
			}
		})
	}
}

func TestAdminCanRecordAndDeleteAValidation(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	_, vs := withBoards(t, a)
	analysed(t, a, "acme")

	body := `{"pathId":"p1","outcome":"confirmed","source":"caldera","predictedScore":0.55}`
	rec := serve(t, a, asRole(http.MethodPost, "/validations", body, auth.RoleAdmin))
	if rec.Code != http.StatusOK {
		t.Fatalf("record: status %d: %s", rec.Code, rec.Body)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("no verdict id returned: %v (%s)", err, rec.Body)
	}
	if got, _ := vs.List(context.Background(), "acme"); len(got) != 1 {
		t.Fatalf("store holds %d verdicts, want 1", len(got))
	}

	rec = serve(t, a, asRole(http.MethodDelete, "/validations/"+created.ID, "", auth.RoleAdmin))
	if rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		t.Fatalf("delete: status %d: %s", rec.Code, rec.Body)
	}
	if got, _ := vs.List(context.Background(), "acme"); len(got) != 0 {
		t.Fatalf("verdict survived the delete: %+v", got)
	}
}

// The store's vocabulary is closed on purpose - an outcome or scope it does not know
// would silently land in the wrong calibration track, or in none at all.
func TestInvalidVerdictIs400WithTheReason(t *testing.T) {
	a, _ := newAPI(t)
	withBoards(t, a)
	analysed(t, a, auth.DefaultTenant)
	for _, tc := range []struct{ name, body string }{
		{"unknown outcome", `{"pathId":"p1","outcome":"probably","source":"caldera"}`},
		{"unknown scope", `{"pathId":"p1","outcome":"confirmed","scope":"galaxy","source":"caldera"}`},
		{"no source", `{"pathId":"p1","outcome":"confirmed"}`},
		{"no path", `{"outcome":"confirmed","source":"caldera"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/validations", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "validation:") {
				t.Errorf("400 does not carry the store's reason: %s", rec.Body)
			}
		})
	}
}

// The scopes exist so that verdicts about different events are graded separately; all
// three have to be accepted over the wire or a whole track is unreachable by API.
func TestEveryScopeIsAcceptedOverTheWire(t *testing.T) {
	a, _ := newAPI(t)
	_, vs := withBoards(t, a)
	analysed(t, a, auth.DefaultTenant)
	for _, scope := range []string{"path", "target", "edge"} {
		body := `{"pathId":"p-` + scope + `","outcome":"confirmed","scope":"` + scope + `","source":"harness","predictedScore":0.4}`
		rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/validations", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Errorf("scope %q rejected with %d: %s", scope, rec.Code, rec.Body)
		}
	}
	if got, _ := vs.List(context.Background(), ""); len(got) != 3 {
		t.Errorf("stored %d verdicts, want one per scope", len(got))
	}
}

func TestMalformedVerdictBodyIs400(t *testing.T) {
	a, _ := newAPI(t)
	withBoards(t, a)
	rec := serve(t, a, httptest.NewRequest(http.MethodPost, "/validations", strings.NewReader(`{`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

// The boards as the stores in the database give them when they hold nothing: no list.
type noSuppressions struct{ suppress.Suppressions }
type noTickets struct{ ticket.Tickets }
type noVerdicts struct{ validation.Verdicts }

func (noSuppressions) List(context.Context, string) ([]suppress.Record, error) { return nil, nil }
func (noTickets) List(context.Context, string) ([]ticket.Ticket, error)        { return nil, nil }
func (noVerdicts) List(context.Context, string) ([]validation.Record, error)   { return nil, nil }

// A board with nothing on it is an empty list, wherever it is kept.
func TestAnEmptyBoardIsAnEmptyList(t *testing.T) {
	a, sup := newAPI(t)
	tk, vs := withBoards(t, a)
	inMemory := func() { a.WithSuppress(sup).WithTickets(tk).WithValidation(vs) }
	inTheDatabase := func() {
		a.WithSuppress(noSuppressions{sup}).WithTickets(noTickets{tk}).WithValidation(noVerdicts{vs})
	}
	for store, use := range map[string]func(){"in memory": inMemory, "in the database": inTheDatabase} {
		use()
		for _, board := range []string{"suppressions", "tickets", "validations"} {
			rec := serve(t, a, httptest.NewRequest(http.MethodGet, "/"+board, nil))
			var got map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("GET /%s: %v", board, err)
			}
			if string(got[board]) != "[]" {
				t.Errorf("GET /%s, kept %s: %q is %s, want []", board, store, board, got[board])
			}
		}
	}
}

// A write that the store cannot save changes nothing, and is answered as a failure of the
// server. The log says why: an operator with a full disk found nothing in it.
func TestAWriteThatCannotBeSavedChangesNothing(t *testing.T) {
	var log bytes.Buffer
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(was)

	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "stores")
	sup, err1 := suppress.New(filepath.Join(dir, "suppressions.json"))
	tk, err2 := ticket.New(filepath.Join(dir, "tickets.json"), "")
	vs, err3 := validation.New(filepath.Join(dir, "validations.json"))
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	a, _ := newAPI(t, func(a *API) { a.WithSuppress(sup).WithTickets(tk).WithValidation(vs) })
	analysed(t, a, auth.DefaultTenant)
	send := func(method, target, body string) *httptest.ResponseRecorder {
		return serve(t, a, httptest.NewRequest(method, target, strings.NewReader(body)))
	}
	for _, w := range [][2]string{
		{"/suppressions", `{"pathId":"p1","reason":"accept-risk","owner":"alice"}`},
		{"/tickets", `{"pathId":"p1","owner":"alice"}`},
		{"/validations", `{"pathId":"p1","outcome":"confirmed","source":"bas"}`},
	} {
		if rec := send(http.MethodPost, w[0], w[1]); rec.Code != http.StatusOK {
			t.Fatalf("POST %s: %d %s", w[0], rec.Code, rec.Body)
		}
	}
	tickets, _ := tk.List(ctx, "default")
	verdicts, _ := vs.List(ctx, "default")
	boards := func() string {
		return send(http.MethodGet, "/suppressions", "").Body.String() + send(http.MethodGet, "/tickets", "").Body.String() +
			send(http.MethodGet, "/validations", "").Body.String()
	}
	before := boards()

	// A file where the directory was: nothing can be written there, by root either.
	if err := errors.Join(os.Rename(dir, dir+".away"), os.WriteFile(dir, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct{ method, target, body, file string }{
		{http.MethodPost, "/suppressions", `{"pathId":"p2","reason":"accept-risk","owner":"bob"}`, "suppressions.json"},
		{http.MethodDelete, "/suppressions/p1", "", "suppressions.json"},
		{http.MethodPost, "/tickets", `{"pathId":"p2","owner":"bob"}`, "tickets.json"},
		{http.MethodPost, "/tickets/" + tickets[0].ID + "/close", "", "tickets.json"},
		{http.MethodPost, "/validations", `{"pathId":"p2","outcome":"refuted","source":"bas"}`, "validations.json"},
		{http.MethodDelete, "/validations/" + verdicts[0].ID, "", "validations.json"},
		{http.MethodPost, "/validations/import", `{"findings":[{"outcome":"wrong","pathId":"p1"},{"outcome":"missed","route":"a → b"},{"outcome":"missed","route":"a → c"}]}`, "validations.json"},
	} {
		log.Reset()
		rec := send(w.method, w.target, w.body)
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "see the server log") {
			t.Errorf("%s %s: %d %s, want 500 and a word about the log", w.method, w.target, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), dir) || !strings.Contains(log.String(), w.file) {
			t.Errorf("%s %s: the answer is %s and the log %q, want the file named in the log alone", w.method, w.target, rec.Body, log.String())
		}
	}
	if after := boards(); after != before {
		t.Errorf("after the refusals the boards are\n%s\nand were\n%s", after, before)
	}
}

// everyRun lists each run of a test, as the store in PostgreSQL does.
type everyRun struct {
	validation.Verdicts
	runs []validation.Record
}

func (e everyRun) List(context.Context, string) ([]validation.Record, error) { return e.runs, nil }

// The board shows a verdict that a later test replaced for what it is, so that whoever counts
// the list finds what the figures say.
func TestTheVerdictBoardMarksWhatALaterTestReplaced(t *testing.T) {
	a, _ := newAPI(t)
	_, vs := withBoards(t, a)
	a.WithValidation(everyRun{vs, []validation.Record{ // newest first
		{ID: "vd-3", PathID: "ap-1", Outcome: validation.Confirmed, Source: "bas"},
		{ID: "vd-2", PathID: "ap-1", Outcome: validation.Refuted, Source: "bas", Scope: validation.ScopeTarget},
		{ID: "vd-1", PathID: "ap-1", Outcome: validation.Refuted, Source: "bas"},
	}})
	rec := serve(t, a, httptest.NewRequest(http.MethodGet, "/validations", nil))
	var got struct {
		Validations []struct {
			ID       string
			PathID   string `json:"path_id"`
			Replaced *bool
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"vd-3", "vd-2", "vd-1"} {
		if len(got.Validations) != 3 || got.Validations[i].ID != want || got.Validations[i].PathID != "ap-1" {
			t.Fatalf("the board lists %+v, want every run", got.Validations)
		}
		if marked := got.Validations[i].Replaced != nil; marked != (want == "vd-1") {
			t.Errorf("%s: replaced = %v", want, got.Validations[i].Replaced)
		}
	}
}

func TestValidationListIsReadableByAViewer(t *testing.T) {
	a, _ := newAPI(t, func(a *API) { a.WithAuth(authOn{}, nil) })
	withBoards(t, a)
	if rec := serve(t, a, asRole(http.MethodGet, "/validations", "", auth.RoleViewer)); rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
}

// ── what a decision may say ─────────────────────────────────────────────────

// A script that triages over the API was told 200 for what cannot be meant: a negative or
// misspelt limit made a suppression that never ends, and one that ended in 2020 hid nothing.
func TestADecisionThatCannotBeMeantIsRefused(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	const limits, dates = "ttlDays has to be from 1 to 1000000: leave it out", "expiresAt has to be a date to come, in RFC3339 as 20"
	for _, tc := range []struct{ url, body, want string }{
		{"/suppressions", `"reason":"accept-risk","owner":"ana","ttlDays":-7`, limits},
		{"/suppressions", `"reason":"accept-risk","owner":"ana","ttlDays":9000000000000000000`, limits},
		{"/suppressions", `"reason":"accept-risk","owner":"ana","expiresAt":"2020-01-01T00:00:00Z"`, dates},
		{"/suppressions", `"reason":"accept-risk","owner":"ana","expiresAt":"2030-01-01"`, dates},
		{"/suppressions", `"reason":"accept-risk","owner":"ana","ttl_days":30`,
			`unknown field \"ttl_days\": this request takes pathId, reason, owner, note, expiresAt, ttlDays`},
		{"/suppressions", `"reason":"accept-risk","owner":"ana","ttlDays":"30"`, "the value of ttlDays has the wrong type: this request takes pathId, "},
		{"/suppressions", `"reason":"accepted-risk","owner":"ana"`, `(want accept-risk|false-positive|mitigating-control|duplicate): \"accepted-risk\"`},
		{"/tickets", `"owner":"ana","assignee":"bruno"`, `unknown field \"assignee\": this request takes pathId, title, owner, route`},
		{"/validations", `"outcome":"confirmed","source":"caldera","detectd":true`, `unknown field \"detectd\": this request takes pathId, outcome, source, evidence, `},
		{"/validations", `"outcome":"passed","source":"caldera"`, `(want confirmed|refuted|partial|missed): \"passed\"`},
	} {
		rec := serve(t, a, httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(`{"pathId":"`+path+`",`+tc.body+`}`)))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s {%s}: %d %s, want 400 with %q", tc.url, tc.body, rec.Code, rec.Body, tc.want)
		}
	}
	for _, url := range []string{"/suppressions", "/tickets", "/validations"} {
		if rec := serve(t, a, httptest.NewRequest(http.MethodGet, url, nil)); strings.Contains(rec.Body.String(), path) {
			t.Errorf("GET %s after nothing but refusals: %s", url, rec.Body)
		}
	}
}

// What a script may mean stays possible: a limit in days or a date, none at all, and a decision on
// a path that is not listed now. That last one was answered like any other, though it is what a
// mistyped id looks like, so the answer has a warning.
func TestADecisionWrittenAheadIsTakenWithAWarning(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	send := func(url, id, rest string) map[string]any {
		t.Helper()
		rec := serve(t, a, httptest.NewRequest(http.MethodPost, url, strings.NewReader(`{"pathId":"`+id+`","owner":"ana"`+rest+`}`)))
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s on %s%s: %d %v %s", url, id, rest, rec.Code, err, rec.Body)
		}
		return got
	}
	for rest, ends := range map[string]bool{
		"": false, `,"ttlDays":0`: false, `,"ttlDays":1`: true, `,"ttlDays":1000000`: true, `,"expiresAt":"9999-01-01T00:00:00Z"`: true,
	} {
		if got := send("/suppressions", path, `,"reason":"accept-risk"`+rest); (got["expires_at"] != nil) != ends || got["warning"] != nil {
			t.Errorf("a suppression with %q: %v; want an end: %v, and no warning", rest, got, ends)
		}
	}
	for url, rest := range map[string]string{"/suppressions": `,"reason":"accept-risk"`, "/tickets": ""} {
		if got := send(url, "ap-no-such-route", rest); got["warning"] != notListedNow || got["path_id"] != "ap-no-such-route" {
			t.Errorf("%s on a path that is not listed: %v, want it taken, with a warning", url, got)
		}
		if got := send(url, path, rest); got["warning"] != nil {
			t.Errorf("%s on a listed path has the warning %q", url, got["warning"])
		}
	}

	// Before the first pass no path is listed: that is no news about this one.
	a.analyzer = analyzer.NewService(a.manager, time.Second, nil)
	if got := send("/suppressions", path, `,"reason":"accept-risk"`); got["warning"] != nil {
		t.Errorf("before the first pass: the warning %q", got["warning"])
	}
}

// The list of decisions had an id for the path, which says nothing once the path is closed.
func TestASuppressionNamesItsPath(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	serve(t, a, httptest.NewRequest(http.MethodPost, "/suppressions", strings.NewReader(`{"pathId":"`+path+`","reason":"accept-risk","owner":"ana"}`)))
	a.analyzer = analyzer.NewService(a.manager, time.Second, nil) // it lists no path
	var got struct{ Suppressions []suppress.Record }
	rec := serve(t, a, httptest.NewRequest(http.MethodGet, "/suppressions", nil))
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Suppressions) != 1 {
		t.Fatalf("the decisions: %v %s", err, rec.Body)
	}
	if names := got.Suppressions[0].RouteNames; !slices.Equal(names, []string{"alb-payments", "payments-secrets-db"}) {
		t.Errorf("the decision names %q, want the assets on its path", names)
	}
}
