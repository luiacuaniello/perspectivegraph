package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDoDecodesASuccessfulResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "payments", "hops": 5})
	}))
	defer srv.Close()

	var out struct {
		Name string `json:"name"`
		Hops int    `json:"hops"`
	}
	if err := Do(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, "", nil, &out); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if out.Name != "payments" || out.Hops != 5 {
		t.Fatalf("decoded %+v", out)
	}
}

func TestDoSendsBodyHeadersAndContentType(t *testing.T) {
	var (
		gotBody, gotAuth, gotCT, gotMethod string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(b)
		gotBody, gotAuth, gotCT, gotMethod = string(b), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.Method
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	err := Do(context.Background(), srv.Client(), http.MethodPost, srv.URL,
		map[string]string{"Authorization": "Bearer t"}, "application/json", []byte(`{"a":1}`), nil)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if gotMethod != http.MethodPost || gotBody != `{"a":1}` {
		t.Errorf("method=%q body=%q", gotMethod, gotBody)
	}
	if gotAuth != "Bearer t" || gotCT != "application/json" {
		t.Errorf("auth=%q content-type=%q", gotAuth, gotCT)
	}
}

// A 2xx with no out is a valid "fire and forget" call - webhooks and status posts use
// it - and must not be turned into an error by trying to decode an empty body.
func TestDoAcceptsSuccessWithNoDecodeTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	if err := Do(context.Background(), srv.Client(), http.MethodPost, srv.URL, nil, "", nil, nil); err != nil {
		t.Fatalf("204 with no out returned %v", err)
	}
}

// A failed call must say what the server actually complained about; an opaque status
// turns a fixable misconfiguration (bad token, wrong project) into a support ticket.
func TestDoSurfacesTheServersErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("token lacks repo scope"))
	}))
	defer srv.Close()

	err := Do(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, "", nil, nil)
	if err == nil {
		t.Fatal("a 403 returned no error")
	}
	if !strings.Contains(err.Error(), "token lacks repo scope") {
		t.Errorf("error %q does not carry the server's message", err)
	}
	if !strings.Contains(err.Error(), "403") || Status(fmt.Errorf("get repo: %w", err)) != http.StatusForbidden {
		t.Errorf("error %q does not carry the status", err)
	}
}

// Whoever repeats a refused call has to know how long the server asked to be left alone, and
// whoever reports it must not repeat the address: a chat's webhook is its own credential.
func TestARefusalSaysHowLongToWaitAndKeepsTheAddressOut(t *testing.T) {
	in := func(d time.Duration) string { return fmt.Sprint(time.Now().Add(d).Unix()) }
	for name, c := range map[string]struct {
		header   map[string]string
		min, max time.Duration
	}{
		"nothing asked":              {header: nil},
		"seconds":                    {header: map[string]string{"Retry-After": "90"}, min: 90 * time.Second, max: 90 * time.Second},
		"a date":                     {header: map[string]string{"Retry-After": time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}, min: 59 * time.Minute, max: time.Hour},
		"a date gone by":             {header: map[string]string{"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}},
		"a number below zero":        {header: map[string]string{"Retry-After": "-5"}},
		"GitHub's limit is used up":  {header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": in(10 * time.Minute)}, min: 9 * time.Minute, max: 10 * time.Minute},
		"GitHub's limit is not over": {header: map[string]string{"X-RateLimit-Remaining": "7", "X-RateLimit-Reset": in(10 * time.Minute)}},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range c.header {
				w.Header().Set(k, v)
			}
			http.Error(w, "too many", http.StatusTooManyRequests)
		}))
		err := fmt.Errorf("alert: %w", Do(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/hook/s3cret", nil, "", nil, nil))
		if got := Wait(err); got < c.min || got > c.max {
			t.Errorf("%s: wait %v, want between %v and %v", name, got, c.min, c.max)
		}
		if got := Reason(err); got != "429 Too Many Requests: too many" {
			t.Errorf("%s: the reason is %q", name, got)
		}
		srv.Close()
		err = Do(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/hook/s3cret", nil, "", nil, nil)
		if got := Reason(err); err == nil || Wait(err) != 0 || got == "" || strings.Contains(got, "s3cret") {
			t.Errorf("nobody answers: wait %v, the reason is %q", Wait(err), got)
		}
	}
	if got := Reason(errors.New("no such thing")); got != "no such thing" {
		t.Errorf("an error of another kind: %q", got)
	}
}

// A redirect that asks for a page leaves what was sent behind, and the page's 200 is no delivery.
// 307 and 308 send it on.
func TestWhatARedirectLeavesBehindIsNotDelivered(t *testing.T) {
	for code, arrives := range map[int]bool{301: false, 302: false, 303: false, 307: true, 308: true} {
		var got string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hook/s3cret" {
				http.Redirect(w, r, "/sign-in", code)
				return
			}
			body, _ := io.ReadAll(r.Body)
			got = r.Method + " " + string(body)
		}))
		defer srv.Close()
		err := Do(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/hook/s3cret", nil, "text/plain", []byte("news"), nil)
		if arrives {
			if err != nil || got != "POST news" {
				t.Errorf("%d: error %v, and the page got %q", code, err, got)
			}
			continue
		}
		if Status(err) != code || !strings.Contains(Reason(err), strings.TrimPrefix(srv.URL, "http://")) || strings.Contains(Reason(err), "s3cret") {
			t.Errorf("%d: status %d, the reason is %q", code, Status(err), Reason(err))
		}
		// A page that is asked for can be somewhere else.
		if err := Do(context.Background(), srv.Client(), http.MethodGet, srv.URL+"/hook/s3cret", nil, "", nil, nil); err != nil {
			t.Errorf("%d: a GET that was sent on: %v", code, err)
		}
	}
}

// What the receiver does not take for what it is gets the same answer each time. Everything else
// may be taken later.
func TestARefusalIsAboutWhatWasSent(t *testing.T) {
	for code, want := range map[int]bool{400: true, 413: true, 415: true, 422: true,
		302: false, 401: false, 403: false, 404: false, 408: false, 409: false, 410: false, 429: false, 500: false, 503: false} {
		if got := Refused(fmt.Errorf("alert: %w", &StatusError{Code: code})); got != want {
			t.Errorf("%d: refused %v, want %v", code, got, want)
		}
	}
	if Refused(nil) || Refused(errors.New("no answer")) {
		t.Error("no answer at all is taken for a refusal")
	}
}

// The error body is read under a cap, so a server that answers an error with megabytes
// cannot be used to blow up the caller's memory.
func TestDoCapsTheErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("x", 64<<10)))
	}))
	defer srv.Close()

	err := Do(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, "", nil, nil)
	if err == nil {
		t.Fatal("no error")
	}
	if len(err.Error()) > 8<<10 {
		t.Errorf("error message is %d bytes: the body cap is not being applied", len(err.Error()))
	}
}

func TestDoHonoursContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := Do(ctx, srv.Client(), http.MethodGet, srv.URL, nil, "", nil, nil); err == nil {
		t.Fatal("a cancelled context returned no error")
	}
}

func TestDoRejectsAnUnusableURL(t *testing.T) {
	if err := Do(context.Background(), http.DefaultClient, "GET", "://not a url", nil, "", nil, nil); err == nil {
		t.Fatal("a malformed URL returned no error")
	}
}

// Whoever mistypes an address asks for help with the line that the log has about it. The line says
// what is wrong, and repeats nothing of the address: its password can be anywhere in it.
func TestAnAddressThatCannotBeReadIsNotRepeated(t *testing.T) {
	for raw, want := range map[string]string{
		"writer:s3cret@search.example.com:9200":           "does not begin with http",
		"my_writer:s3cret@search.example.com:9200":        "does not begin with http",
		"https:///writer:s3cret@search.example.com":       "does not begin with http",
		"https://writer:s3cret@search.example.com:92x0":   `invalid port "..." after host - a password in an address has to be percent-encoded`,
		"https://writer:s3/cret@search.example.com:9200":  `invalid port "..." after host`,
		"https://writer:s3%cret@search.example.com:9200":  `invalid URL escape "..."`,
		"https://writer:s3 cret@search.example.com:9200":  "invalid userinfo",
		`https://writer:s3"c/ret@search.example.com:9200`: `invalid port "..." after host`,
	} {
		_, err := Address(raw)
		called := Do(context.Background(), http.DefaultClient, http.MethodPost, raw, nil, "", nil, nil)
		if err == nil || called == nil || !strings.Contains(err.Error(), want) || called.Error() != err.Error() {
			t.Errorf("%s\nread: %v\ncalled: %v\nwant both to say %s", raw, err, called, want)
			continue
		}
		for _, piece := range []string{"writer", "s3", "cret", "search"} {
			if strings.Contains(err.Error(), piece) {
				t.Errorf("%s: the error says %q", raw, err)
			}
		}
	}
	if u, err := Address("https://writer:s3%2Fcret@search.example.com:9200/x"); err != nil || u.Host != "search.example.com:9200" {
		t.Errorf("an address with an encoded password: %v, %v", u, err)
	}
}
