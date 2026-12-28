package threatintel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEdgeProbability(t *testing.T) {
	cases := []struct {
		name     string
		in       Intel
		fallback float64
		want     float64
	}{
		{"kev floors high over low epss", Intel{KEV: true, EPSS: 0.2}, 0.7, 0.95},
		{"kev keeps very high epss", Intel{KEV: true, EPSS: 0.97}, 0.7, 0.97},
		{"epss wins when no kev", Intel{EPSS: 0.43}, 0.7, 0.43},
		{"fallback when no intel", Intel{}, 0.7, 0.7},
	}
	for _, c := range cases {
		if got := c.in.EdgeProbability(c.fallback); got != c.want {
			t.Errorf("%s: EdgeProbability(%v) = %v, want %v", c.name, c.fallback, got, c.want)
		}
	}
}

func TestTraversalFromEPSS(t *testing.T) {
	defer SetTraversalGamma(1.0) // restore the identity for the other tests

	SetTraversalGamma(1.0) // default: EPSS used as-is
	if got := TraversalFromEPSS(0.43); got != 0.43 {
		t.Errorf("identity: TraversalFromEPSS(0.43) = %v, want 0.43", got)
	}

	SetTraversalGamma(0.5) // opt-in lift
	lifted := TraversalFromEPSS(0.04)
	if !(lifted > 0.04 && lifted <= 1) {
		t.Errorf("lift: TraversalFromEPSS(0.04) = %v, want in (0.04, 1]", lifted)
	}
	if TraversalFromEPSS(0.5) <= TraversalFromEPSS(0.1) {
		t.Error("lift must be monotone increasing in EPSS")
	}
	if TraversalFromEPSS(0) != 0 || TraversalFromEPSS(1) != 1 {
		t.Error("lift must fix the endpoints 0 and 1")
	}
	if got := (Intel{EPSS: 0.04}).EdgeProbability(0.7); got != lifted {
		t.Errorf("EdgeProbability should apply the traversal map: got %v, want %v", got, lifted)
	}
	// KEV is observed exploitation, not a prediction to lift.
	if got := (Intel{KEV: true, EPSS: 0.2}).EdgeProbability(0.7); got != 0.95 {
		t.Errorf("KEV branch must not be lifted: got %v, want 0.95", got)
	}
}

func TestLiveScoresMergesKEVandEPSS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "known_exploited"):
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2021-44228"}]}`))
		case strings.Contains(r.URL.Path, "epss"):
			// echoes EPSS only for the log4shell CVE
			_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2021-44228","epss":"0.94358","percentile":"0.99964"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	src := New(true, srv.URL+"/known_exploited.json", srv.URL+"/epss")
	if !src.Enabled() {
		t.Fatal("source should be enabled")
	}
	got := src.Scores(context.Background(), []string{"CVE-2021-44228", "CVE-2000-0001"})

	log4shell, ok := got["CVE-2021-44228"]
	if !ok {
		t.Fatal("expected intel for CVE-2021-44228")
	}
	if !log4shell.KEV {
		t.Error("CVE-2021-44228 should be flagged KEV")
	}
	if log4shell.EPSS < 0.94 || log4shell.EPSS > 0.95 {
		t.Errorf("EPSS = %v, want ~0.9436", log4shell.EPSS)
	}
	if in := got["CVE-2000-0001"]; in != (Intel{KEVRead: true, EPSSRead: true}) {
		t.Errorf("a CVE neither feed lists = %+v, want both read and nothing found", in)
	}

	// Second call serves from cache without re-hitting the server (closed check
	// is implicit: TTL is hours, so no new request is needed - just verify it
	// still returns the data).
	again := src.Scores(context.Background(), []string{"CVE-2021-44228"})
	if !again["CVE-2021-44228"].KEV {
		t.Error("cached lookup lost the KEV flag")
	}
}

func TestNewDisabledReturnsNoop(t *testing.T) {
	src := New(false, "", "")
	if src.Enabled() {
		t.Fatal("disabled source must not be enabled")
	}
	if got := src.Scores(context.Background(), []string{"CVE-2021-44228"}); got != nil {
		t.Errorf("Noop.Scores = %v, want nil", got)
	}
}

// feeds is a KEV and an EPSS that answer, or fail, as the test says.
type feeds struct {
	kev, epss         string   // the next answers; "" is a 503
	kevAsked, epssFor []string // what was asked, one entry a request
}

func (f *feeds) source(t *testing.T) (*Live, *time.Time) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := f.kev
		if r.URL.Path == "/epss" {
			answer = f.epss
			f.epssFor = append(f.epssFor, r.URL.Query().Get("cve"))
		} else {
			f.kevAsked = append(f.kevAsked, r.URL.Path)
		}
		if answer == "" {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	l := New(true, srv.URL+"/kev", srv.URL+"/epss").(*Live)
	at := time.Date(2026, 1, 10, 8, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return at }
	return l, &at
}

const (
	kevListsA  = `{"vulnerabilities":[{"cveID":"CVE-2024-0001","dateAdded":"2026-01-02"}]}`
	epssKnowsA = `{"data":[{"cve":"CVE-2024-0001","epss":"0.4","percentile":"0.9"}]}`
)

// A feed that cannot be read says nothing. It used to be remembered as "no feed lists this
// CVE" for six hours, and what the graph knew from before was replaced by it.
func TestAFeedThatFailsIsNotAnAnswer(t *testing.T) {
	var f feeds
	l, at := f.source(t)
	ask := func() (listed, other Intel) {
		got := l.Scores(context.Background(), []string{"CVE-2024-0001", "CVE-2024-0002"})
		return got["CVE-2024-0001"], got["CVE-2024-0002"]
	}
	added := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	known := Intel{EPSS: 0.4, Percentile: 0.9, EPSSRead: true, KEV: true, KEVAdded: added, KEVRead: true}
	none := Intel{EPSSRead: true, KEVRead: true}

	steps := []struct {
		name          string
		after         time.Duration
		kev, epss     string
		listed, other Intel
		asked         int // requests to each feed so far
	}{
		{"both down", 0, "", "", Intel{}, Intel{}, 1},
		{"left alone for a while", retryAfter - time.Second, kevListsA, epssKnowsA, Intel{}, Intel{}, 1},
		{"back", time.Second, kevListsA, epssKnowsA, known, none, 2},
		{"cached", TTL - time.Second, "", "", known, none, 2},
		// What the catalog named, it still named. Everything else may have changed since.
		{"down again once the answers are old", time.Second, "", "", Intel{KEV: true, KEVAdded: added, KEVRead: true}, Intel{}, 3},
	}
	for _, s := range steps {
		*at = at.Add(s.after)
		f.kev, f.epss = s.kev, s.epss
		listed, other := ask()
		if listed != s.listed || other != s.other {
			t.Errorf("%s: the listed CVE = %+v, want %+v; the other = %+v, want %+v", s.name, listed, s.listed, other, s.other)
		}
		if len(f.kevAsked) != s.asked || len(f.epssFor) != s.asked {
			t.Errorf("%s: %d requests to KEV and %d to EPSS, want %d of each", s.name, len(f.kevAsked), len(f.epssFor), s.asked)
		}
	}
}

// An answer that parses and holds nothing - a proxy's page, a mirror not filled yet - is a
// failed read: no estate becomes safe because of it.
func TestAnEmptyAnswerIsNotAnAnswer(t *testing.T) {
	f := feeds{kev: `{}`, epss: `{}`}
	l, _ := f.source(t)
	if got := l.Scores(context.Background(), []string{"CVE-2024-0001"})["CVE-2024-0001"]; got != (Intel{}) {
		t.Errorf("got %+v, want nothing read", got)
	}
}

// Only the requests that failed are missing: EPSS is asked for a hundred CVEs at a time.
func TestOneFailedEPSSRequestLeavesTheOthersAnswers(t *testing.T) {
	var asked int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			_, _ = w.Write([]byte(kevListsA))
			return
		}
		if asked++; asked > 1 {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(epssKnowsA))
	}))
	defer srv.Close()
	var cves []string
	for i := range 3 * epssBatchSize {
		cves = append(cves, fmt.Sprintf("CVE-2024-%04d", i+1))
	}
	got := New(true, srv.URL+"/kev", srv.URL+"/epss").Scores(context.Background(), cves)
	read := 0
	for _, in := range got {
		if in.EPSSRead {
			read++
		}
	}
	if !got["CVE-2024-0001"].EPSSRead || read != epssBatchSize {
		t.Errorf("%d CVEs answered for, want the first %d", read, epssBatchSize)
	}
	if asked != 2 {
		t.Errorf("%d requests, want no more after the one that failed", asked)
	}
}

// The feeds list CVEs only. Any other id is not listed, whether they can be read or not,
// and is not sent to them.
func TestOnlyCVEIDsAreAsked(t *testing.T) {
	var f feeds
	l, _ := f.source(t)
	got := l.Scores(context.Background(), []string{"GHSA-jfh8-c2jp-5v3q", "CVE-2024-0001"})
	if in := got["GHSA-jfh8-c2jp-5v3q"]; in != (Intel{KEVRead: true, EPSSRead: true}) {
		t.Errorf("a GHSA id = %+v, want not listed", in)
	}
	if len(f.epssFor) != 1 || f.epssFor[0] != "CVE-2024-0001" {
		t.Errorf("asked EPSS for %q, want the CVE alone", f.epssFor)
	}
}
