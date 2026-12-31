package ticket

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// onEachStore runs a test against both backends: what the tracker did is the same story, wherever
// the ticket is kept.
func onEachStore(t *testing.T, webhookURL string, f func(t *testing.T, s Tickets)) {
	t.Run("file", func(t *testing.T) {
		s, err := New(filepath.Join(t.TempDir(), "tickets.json"), webhookURL)
		if err != nil {
			t.Fatal(err)
		}
		f(t, s)
	})
	t.Run("postgres", func(t *testing.T) {
		s := pgStore(t)
		s.webhookURL = webhookURL
		f(t, s)
	})
}

// A ticket that the tracker refused looked like one it took, and was never sent again. It says so
// now, and asking for it once more sends the same ticket once more, until the tracker takes it.
func TestATicketKnowsWhetherTheTrackerTookIt(t *testing.T) {
	var status atomic.Int32
	var got atomic.Pointer[[]map[string]any]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		all := append(*got.Load(), body)
		got.Store(&all)
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, `{"id":7,"url":"https://api.tracker.example/issues/7","html_url":"https://tracker.example/issues/7"}`)
	}))
	defer srv.Close()

	onEachStore(t, srv.URL, func(t *testing.T, s Tickets) {
		ctx := context.Background()
		got.Store(new([]map[string]any))
		status.Store(http.StatusServiceUnavailable)
		saved := func() Ticket {
			t.Helper()
			tk, ok, err := s.OpenForPath(ctx, "acme", "ap-1")
			if err != nil || !ok {
				t.Fatalf("the open ticket: %v, %v", ok, err)
			}
			return tk
		}

		first, err := s.Create(ctx, Ticket{Tenant: "acme", PathID: "ap-1", Owner: "ana", Apps: []string{"acme/web", "shop"}})
		if err != nil {
			t.Fatalf("a tracker that refuses must not lose the ticket: %v", err)
		}
		for what, tk := range map[string]Ticket{"answered": first, "saved": saved()} {
			if !slices.Equal(tk.Apps, []string{"acme/web", "shop"}) {
				t.Errorf("%s: applications %v, want the two it was opened with", what, tk.Apps)
			}
			if tk.SendError != "it answered 503 Service Unavailable" || tk.SentAt != nil || tk.ExternalURL != "" {
				t.Errorf("%s: send error %q, sent at %v, page %q; want it known that the tracker refused", what, tk.SendError, tk.SentAt, tk.ExternalURL)
			}
		}

		status.Store(http.StatusCreated)
		again, err := s.Create(ctx, Ticket{Tenant: "acme", PathID: "ap-1", Owner: "bruno"})
		if err != nil || again.ID != first.ID || again.Owner != "ana" {
			t.Fatalf("asked again: %+v, %v; want ana's ticket", again, err)
		}
		for what, tk := range map[string]Ticket{"answered": again, "saved": saved()} {
			if tk.SendError != "" || tk.SentAt == nil || tk.ExternalURL != "https://tracker.example/issues/7" {
				t.Errorf("%s: send error %q, sent at %v, page %q; want it taken, with its page", what, tk.SendError, tk.SentAt, tk.ExternalURL)
			}
		}
		if _, err := s.Create(ctx, Ticket{Tenant: "acme", PathID: "ap-1", Owner: "bruno"}); err != nil {
			t.Fatal(err)
		}
		sent := *got.Load()
		if len(sent) != 2 || sent[0]["id"] != first.ID || sent[1]["id"] != first.ID {
			t.Fatalf("the tracker got %v, want this ticket twice: refused, then taken", sent)
		}
		if sent[0]["title"] == "" || sent[0]["send_error"] != nil || sent[0]["apps"] != nil {
			t.Errorf("the tracker got %v, want a title, and not the engine's own notes", sent[0])
		}
	})
}

// Two clicks are one ticket in the tracker too: a second request does not send what is on its way.
// A restart in the middle leaves the ticket waiting, and that one is sent when it is asked for.
func TestATicketOnItsWayIsNotSentTwice(t *testing.T) {
	arrived, answer := make(chan struct{}, 3), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		if calls.Add(1) == 1 {
			<-answer
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	release := sync.OnceFunc(func() { close(answer) })
	defer release()

	path := filepath.Join(t.TempDir(), "tickets.json")
	s, err := New(path, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(context.Background())
	first := make(chan Ticket)
	go func() {
		tk, _ := s.Create(ctx, Ticket{PathID: "ap-1", Owner: "ana"})
		first <- tk
	}()
	<-arrived
	leave() // whoever asked closes the page: the ticket is still sent, and still noted
	second, err := s.Create(context.Background(), Ticket{PathID: "ap-1", Owner: "bruno"})
	if err != nil || second.Owner != "ana" || second.SendError == "" || len(arrived) != 0 {
		t.Fatalf("the second request: %+v, %v, %d more calls; want ana's ticket, not sent yet, and no call", second, err, len(arrived))
	}
	restarted, err := New(path, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Close(context.Background(), "default", second.ID); err != nil {
		t.Fatal(err)
	}
	release()
	if tk := <-first; tk.SentAt == nil || tk.SendError != "" || tk.Status != StatusClosed {
		t.Errorf("the first request: %+v, want the ticket taken, and closed as it was meanwhile", tk)
	}

	restarted.now = func() time.Time { return time.Now().Add(time.Hour) }
	if tk, err := restarted.Create(context.Background(), Ticket{PathID: "ap-1", Owner: "ana"}); err != nil || tk.SentAt == nil || len(arrived) != 1 {
		t.Errorf("asked again after the restart: %+v, %v, %d calls; want it sent", tk, err, len(arrived))
	}
}

// The link is the page that the tracker names. It is for people to open, so nothing but a web
// address will do, and it does not carry the webhook's own credentials.
func TestTheLinkComesFromTheTrackersAnswer(t *testing.T) {
	const page = "https://tracker.example/issues/7"
	for name, tc := range map[string]struct{ body, location, want string }{
		"the page before the address for programs": {body: `{"url":"https://api.tracker.example/7","html_url":"` + page + `"}`, want: page},
		"url":                           {body: `{"url":"` + page + `"}`, want: page},
		"self":                          {body: `{"id":"10000","key":"ED-24","self":"` + page + `"}`, want: page},
		"the header":                    {location: page, want: page},
		"the header, on the same host":  {body: "created", location: "/issues/7", want: "HOST/issues/7"},
		"one that is not a web address": {body: `{"html_url":"javascript:alert(1)","url":"/issues/7","self":"` + page + `"}`, want: page},
		"one of another type":           {body: `{"html_url":{"a":1},"url":7,"self":"` + page + `"}`, want: page},
		"none":                          {body: `{"html_url":"ftp://tracker.example/7","url":"https://"}`},
		"nothing":                       {},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if tc.location != "" {
				w.Header().Set("Location", tc.location)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, tc.body)
		}))
		s, _ := New("", strings.Replace(srv.URL, "http://", "http://bot:hunter2@", 1))
		tk, err := s.Create(context.Background(), Ticket{PathID: "ap-1", Owner: "ana"})
		if want := strings.Replace(tc.want, "HOST", srv.URL, 1); err != nil || tk.SentAt == nil || tk.ExternalURL != want {
			t.Errorf("%s: page %q, sent at %v, %v; want %q", name, tk.ExternalURL, tk.SentAt, err, want)
		}
		srv.Close()
	}
}

// What stands on the ticket is for everybody who may read the board, and the log is kept for long:
// neither gives the webhook's address, which is a credential.
func TestWhyATicketWasNotSentNamesNoAddress(t *testing.T) {
	var logged bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)

	away := httptest.NewServer(http.NotFoundHandler())
	away.Close()
	// The host that a redirect leads to is what the address in the settings has to be changed to.
	leadsTo := func(page http.HandlerFunc) (from, host string) {
		to := httptest.NewServer(page)
		t.Cleanup(to.Close)
		srv := httptest.NewServer(http.RedirectHandler(strings.Replace(to.URL, "http://", "http://bot:hunter2@", 1)+"/hunter2", http.StatusFound))
		t.Cleanup(srv.Close)
		return srv.URL, strings.TrimPrefix(to.URL, "http://")
	}
	signIn, signInHost := leadsTo(func(http.ResponseWriter, *http.Request) {})
	moved, movedHost := leadsTo(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusMethodNotAllowed) })
	for host, want := range map[string]string{
		away.URL:                       "it did not answer",
		"http://bot:hunter2/x@tracker": "it did not answer",
		signIn:                         "it sent the ticket on to " + signInHost + ", which did not get it",
		moved:                          "it sent the ticket on to " + movedHost + ", which did not get it",
	} {
		logged.Reset()
		s, _ := New("", host+"/hooks/hunter2")
		tk, err := s.Create(context.Background(), Ticket{PathID: "ap-1", Owner: "ana"})
		if err != nil || tk.SendError != want || tk.SentAt != nil {
			t.Errorf("%q, %v, %v; want %q", tk.SendError, tk.SentAt, err, want)
		}
		if out := logged.String(); !strings.Contains(out, tk.ID) || strings.Contains(out, "hunter2") {
			t.Errorf("the log says %q, want the ticket named and the address not", out)
		}
	}
}
