package api

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/ticket"
)

// A ticket that the tracker refused looked like any other, on the route and in the answer. Asked
// again, the engine gives back the ticket there is, and has it sent. The answer says that it was
// there, and the audit log has one opening of it: it had one more for each request.
func TestATicketSaysWhetherTheTrackerHasIt(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	audited := &capRecorder{}
	a.audit = audited
	var status atomic.Int32
	tracker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, `{"html_url":"https://tracker.example/issues/7"}`)
	}))
	defer tracker.Close()
	tickets, err := ticket.New("", tracker.URL)
	if err != nil {
		t.Fatal(err)
	}
	a.WithTickets(tickets)

	const refused = "it answered 503 Service Unavailable"
	for i, step := range []struct {
		status                 int32
		owner                  string
		existing               bool
		sendError, externalURL string
	}{
		{http.StatusServiceUnavailable, "ana", false, refused, ""},
		{http.StatusServiceUnavailable, "bruno", true, refused, ""},
		{http.StatusCreated, "bruno", true, "", "https://tracker.example/issues/7"},
	} {
		status.Store(step.status)
		rec := post(t, a.createTicket, unscopedAdmin(), "/tickets", `{"pathId":"`+path+`","owner":"`+step.owner+`"}`)
		var got struct {
			Owner       string `json:"owner"`
			Existing    bool   `json:"existing"`
			SendError   string `json:"send_error"`
			ExternalURL string `json:"external_url"`
			SentAt      string `json:"sent_at"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d %v %s", i+1, rec.Code, err, rec.Body)
		}
		if got.Owner != "ana" || got.Existing != step.existing || got.SendError != step.sendError ||
			got.ExternalURL != step.externalURL || (got.SentAt != "") != (step.sendError == "") {
			t.Errorf("request %d answered %s, want %+v on ana's ticket", i+1, rec.Body, step)
		}

		for _, p := range query(t, a, `{ attackPaths { id ticket { owner sentAt sendError externalUrl } } }`)["attackPaths"].([]any) {
			if p := p.(map[string]any); p["id"] == path {
				tk, _ := p["ticket"].(map[string]any)
				why, _ := tk["sendError"].(string)
				if tk["owner"] != "ana" || why != step.sendError || (tk["sentAt"] != nil) != (why == "") || tk["externalUrl"] != step.externalURL {
					t.Errorf("after request %d the route's ticket is %v, want %+v on ana's ticket", i+1, tk, step)
				}
			}
		}
	}
	if opened := slices.DeleteFunc(slices.Clone(audited.actions), func(a string) bool { return a != "ticket.create" }); len(opened) != 1 {
		t.Errorf("the audit log has %d openings of one ticket", len(opened))
	}
}

// A route leaves the list when its fix works, and a ticket is closed by hand after it. The board
// says of each open ticket how its route stands, so that whoever works through it sees which are
// done. A route that a likelier one hides is not listed either, and is not done.
func TestTheBoardSaysWhichRoutesAreResolved(t *testing.T) {
	a, listed, _ := twoAppAPI(t)
	h, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	h.ObservePass(auth.DefaultTenant, []history.Observation{{ID: "ap-fixed"}, {ID: "ap-behind"}}, 0)
	h.ObservePass(auth.DefaultTenant, []history.Observation{{ID: "ap-behind", Hidden: true}}, 0)
	a.WithHistory(h)

	for _, id := range []string{listed, "ap-fixed", "ap-behind", "ap-from-before", "ap-done"} {
		tk, err := a.ticket.Create(t.Context(), ticket.Ticket{PathID: id, Owner: "ana"})
		if err != nil {
			t.Fatal(err)
		}
		if id == "ap-done" {
			if _, err := a.ticket.Close(t.Context(), auth.DefaultTenant, tk.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	states := func() map[string]string {
		got := map[string]string{}
		for _, tk := range board(t, a, unscopedAdmin()) {
			got[tk.PathID] = tk.RouteState
			if tk.RouteResolvedAt != nil {
				got[tk.PathID] += " with a date"
			}
		}
		return got
	}
	want := map[string]string{listed: "open", "ap-fixed": "resolved with a date", "ap-behind": "open", "ap-from-before": "unlisted", "ap-done": ""}
	if got := states(); !maps.Equal(got, want) {
		t.Errorf("the routes of the tickets are %v, want %v", got, want)
	}

	// A history that cannot be read says nothing of a route that is not listed. It is asked once: each
	// question to a database that is away can take seconds.
	away := &awayHistory{Temporal: h}
	a.WithHistory(away)
	want = map[string]string{listed: "open", "ap-fixed": "", "ap-behind": "", "ap-from-before": "", "ap-done": ""}
	if got := states(); !maps.Equal(got, want) || away.asked != 1 {
		t.Errorf("without the history the routes are %v, want %v; it was asked %d times", got, want, away.asked)
	}

	// An engine that has not looked yet lists no route at all, which says nothing of any.
	a.analyzer = analyzer.NewService(a.manager, time.Second, nil)
	for id, state := range states() {
		if state != "" {
			t.Errorf("before the first pass the route %s is %q, want nothing said", id, state)
		}
	}
}

// An administrator of one application opened a ticket, the fix worked, and the ticket was gone
// from their board and could not be closed: a route that is not listed is in no application.
func TestAScopedAdminClosesTheTicketOfAFixedRoute(t *testing.T) {
	a, path, _ := twoAppAPI(t)
	rec := post(t, a.createTicket, scopedAdmin("payments"), "/tickets", `{"pathId":"`+path+`","owner":"ana"}`)
	var opened map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &opened); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %v %s", rec.Code, err, rec.Body)
	}
	if opened["route"] != "alb-payments → payments-secrets-db" {
		t.Errorf("the ticket's route is %v, want the names on the path: the request had none", opened["route"])
	}
	if opened["apps"] != nil {
		t.Errorf("the answer names the applications on the route: %v", opened["apps"])
	}
	id := opened["id"].(string)

	a.analyzer = analyzer.NewService(a.manager, time.Second, nil) // it lists no route
	for app, want := range map[string]int{"web": 0, "payments": 1} {
		if got := board(t, a, scopedAdmin(app)); len(got) != want || (want == 1 && (got[0].ID != id || got[0].Apps != nil)) {
			t.Errorf("the board of %s: %+v, want %d", app, got, want)
		}
	}
	closeAs := func(app string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/tickets/"+id+"/close", nil).WithContext(scopedAdmin(app))
		req.SetPathValue("id", id)
		a.closeTicket(rec, req)
		return rec.Code
	}
	if code := closeAs("web"); code != http.StatusNotFound {
		t.Errorf("an administrator of another application got %d, want 404", code)
	}
	if code := closeAs("payments"); code != http.StatusOK {
		t.Errorf("the administrator whose route it was got %d, want 200", code)
	}
}

func board(t *testing.T, a *API, ctx context.Context) []listedTicket {
	t.Helper()
	rec := httptest.NewRecorder()
	a.listTickets(rec, httptest.NewRequest(http.MethodGet, "/tickets", nil).WithContext(ctx))
	var got struct{ Tickets []listedTicket }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GET /tickets: %d %v %s", rec.Code, err, rec.Body)
	}
	return got.Tickets
}
