package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDisabledIsPassThrough(t *testing.T) {
	l := New(0, 1) // rps 0 → disabled
	if l.Enabled() {
		t.Fatal("rps 0 must disable the limiter")
	}
	var nilLim *Limiter
	if nilLim.Enabled() {
		t.Fatal("nil limiter must be disabled")
	}
	// Middleware on a nil/disabled limiter returns the handler unchanged.
	called := 0
	h := nilLim.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called++ }))
	for i := 0; i < 100; i++ {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}
	if called != 100 {
		t.Errorf("disabled limiter throttled requests: %d/100", called)
	}
}

func TestBurstThenThrottle(t *testing.T) {
	// 1 rps, burst 3 → first 3 from an IP pass, the 4th is rejected.
	l := New(1, 3)
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))

	req := func() int {
		r := httptest.NewRequest("POST", "/ingest/trivy", nil)
		r.RemoteAddr = "10.0.0.1:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 3; i++ {
		if code := req(); code != 200 {
			t.Fatalf("request %d within burst should pass, got %d", i+1, code)
		}
	}
	if code := req(); code != http.StatusTooManyRequests {
		t.Errorf("4th request over budget should be 429, got %d", code)
	}
}

// Ten a minute is one every six seconds, and the refusal says so: a client that comes back when
// it is told to is served, and one second sooner is not.
func TestRetryAfterIsWhenTheNextRequestPasses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(10.0/60, 10).WithMaxClients(1)
		h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
		ask := func(ip, want string) {
			t.Helper()
			r := httptest.NewRequest("GET", "/ai/summary", nil)
			r.RemoteAddr = ip + ":1"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if got := strings.TrimSpace(strconv.Itoa(w.Code) + " " + w.Header().Get("Retry-After")); got != want {
				t.Errorf("%s was answered %q, want %q", ip, got, want)
			}
		}
		// The second address finds the table full, so its bucket is the shared one.
		for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
			for range 10 {
				ask(ip, "200")
			}
			ask(ip, "429 6")
			ask(ip, "429 6")
			time.Sleep(5 * time.Second)
			ask(ip, "429 1")
			time.Sleep(time.Second)
			ask(ip, "200")
			ask(ip, "429 6")
		}
	})
}

func TestPerIPIsolation(t *testing.T) {
	l := New(1, 1)
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	hit := func(ip string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if hit("1.1.1.1") != 200 || hit("2.2.2.2") != 200 {
		t.Error("each IP gets its own bucket")
	}
	if hit("1.1.1.1") != http.StatusTooManyRequests {
		t.Error("the same IP exhausts its own bucket")
	}
}
