package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
)

func sampleDrift() DriftEvent {
	return DriftEvent{
		Tenant: "acme",
		Appeared: []PathSummary{
			{ID: "ap-1", Route: "edge-alb → payments → admin", Score: 0.62, RuntimeConfirmed: true, KEV: true},
		},
		Resolved: []PathSummary{{ID: "ap-2", Route: "old → path", Score: 0.3}},
	}
}

func TestWebhookSlackFormat(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := New(srv.URL, "slack").Notify(context.Background(), sampleDrift()); err != nil {
		t.Fatal(err)
	}
	text, _ := got["text"].(string)
	for _, want := range []string{"1 new critical", "edge-alb → payments → admin", "62%", "⚡runtime", "🔥KEV", "1 path resolved"} {
		if !strings.Contains(text, want) {
			t.Errorf("slack text missing %q; got:\n%s", want, text)
		}
	}
}

func TestWebhookGenericFormat(t *testing.T) {
	var got DriftEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := New(srv.URL, "generic").Notify(context.Background(), sampleDrift()); err != nil {
		t.Fatal(err)
	}
	if got.Tenant != "acme" || len(got.Appeared) != 1 || got.Appeared[0].ID != "ap-1" {
		t.Errorf("generic payload not the raw DriftEvent: %+v", got)
	}
}

// The receiver missed one event, so it is told what the two changed together: a route that came
// and went meanwhile is none of its news, nor is one that went and came back.
func TestTwoEventsJoinIntoWhatTheyChangedTogether(t *testing.T) {
	routes := func(ids string, score float64) (list []PathSummary) {
		for _, id := range strings.Fields(ids) {
			list = append(list, PathSummary{ID: id, Score: score})
		}
		return list
	}
	got := Join(
		DriftEvent{Tenant: "acme", Appeared: routes("new gone again", 0.1), Resolved: routes("closed back", 0.1)},
		DriftEvent{Tenant: "acme", Appeared: routes("back later again", 0.2), Resolved: routes("gone late", 0.2)})
	want := DriftEvent{Tenant: "acme",
		Appeared: append(routes("new", 0.1), routes("later again", 0.2)...),
		Resolved: append(routes("closed", 0.1), routes("late", 0.2)...)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("joined into %+v, want %+v", got, want)
	}
	if again := Join(DriftEvent{Appeared: routes("a", 0.1)}, DriftEvent{Resolved: routes("a", 0.1)}); !again.Empty() {
		t.Errorf("a route that came and went is told as %+v", again)
	}
}

// A chat refuses a message that is too long, and would refuse it at every try.
func TestAChatMessageNamesTheFirstRoutesAndCountsTheRest(t *testing.T) {
	var ev DriftEvent
	for i := range 250 {
		ev.Appeared = append(ev.Appeared, PathSummary{ID: fmt.Sprint(i), Route: fmt.Sprintf("edge → web-%d. → admin", i)})
	}
	text := slackText(ev, ev)
	for _, want := range []string{"250 new critical", "web-0.", "web-19.", "• and 230 more"} {
		if !strings.Contains(text, want) {
			t.Errorf("the message does not say %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "\n"); n != 21 || strings.Contains(text, "web-20.") {
		t.Errorf("the message has %d lines, want the count, 20 routes and the rest", n+1)
	}
	ev.Appeared = ev.Appeared[:20]
	if text = slackText(ev, ev); strings.Contains(text, "more") || !strings.Contains(text, "web-19.") {
		t.Errorf("20 routes are not named in full:\n%s", text)
	}
}

// Discord takes 2,000 characters, and other receivers have limits of their own. One that refuses
// the names is sent the numbers, and what it says to those is the answer.
func TestAReceiverThatRefusesTheNamesGetsTheNumbers(t *testing.T) {
	ev := DriftEvent{Tenant: "acme", Resolved: []PathSummary{{ID: "old"}}}
	for i := range 25 {
		ev.Appeared = append(ev.Appeared, PathSummary{ID: fmt.Sprint(i), Route: fmt.Sprintf("edge → %s-%d → admin", strings.Repeat("web", 40), i)})
	}
	for _, c := range []struct {
		format string
		limit  int // of characters
		code   int // the answer above it
		posts  int
		says   string // in the last one
		err    int
	}{
		{"slack", 4000, 400, 1, "webweb-19", 0},
		{"slack", 2000, 400, 2, "25 new critical attack paths", 0},
		{"generic", 2000, 413, 2, `"appeared":null,"resolved":null,"appeared_total":25,"resolved_total":1`, 0},
		{"generic", 9000, 413, 1, `"appeared_total":25,"resolved_total":1`, 0},
		{"slack", 10, 400, 2, "25 new critical attack paths", 400},
		{"slack", 2000, 503, 1, "webweb-19", 503}, // it is away: the whole alert waits
	} {
		var bodies []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(body))
			if len([]rune(string(body))) > c.limit {
				w.WriteHeader(c.code)
			}
		}))
		err := New(srv.URL, c.format).Notify(context.Background(), ev)
		srv.Close()
		if httpx.Status(err) != c.err || len(bodies) != c.posts || !strings.Contains(bodies[len(bodies)-1], c.says) {
			t.Errorf("%s, %d characters at most: error %v after %d posts, the last\n%s", c.format, c.limit, err, len(bodies), bodies[len(bodies)-1])
		}
		if last := bodies[len(bodies)-1]; c.posts == 2 && strings.Contains(last, "webweb") {
			t.Errorf("%s: the second post has the names too:\n%s", c.format, last)
		}
	}
}

func TestEmptyAndNoop(t *testing.T) {
	// empty drift never posts
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("empty drift must not post")
	}))
	defer srv.Close()
	if err := New(srv.URL, "slack").Notify(context.Background(), DriftEvent{}); err != nil {
		t.Fatal(err)
	}
	if New("", "").Enabled() {
		t.Error("no URL → Noop, must be disabled")
	}
}
