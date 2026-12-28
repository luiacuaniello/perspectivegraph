package ingestion

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/clientip"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/ratelimit"
)

// ingestCount reads perspectivegraph_ingest_requests_total as Prometheus scrapes it: the
// value, or -1 where the series does not exist.
func ingestCount(t *testing.T, source, result string) int {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	_, after, ok := strings.Cut(rec.Body.String(), `perspectivegraph_ingest_requests_total{result="`+result+`",source="`+source+`"} `)
	if !ok {
		return -1
	}
	value, _, _ := strings.Cut(after, "\n")
	n, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A pipeline that ignores the answer to a report it sent looks, from the engine's side, like
// one that stopped sending. So a report that is not taken is counted under its collector and
// is a line in the log: which source, who sent it, and why.
func TestAReportThatIsNotTakenIsCountedAndLogged(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	proxy, err := clientip.New([]string{"192.0.2.1"}) // httptest's peer
	if err != nil {
		t.Fatal(err)
	}

	broken := &fakeCollector{source: "broken-report", err: errors.New("unexpected end of JSON input")}
	whole := &fakeCollector{source: "whole-report", produces: oneEvent("whole-report")}
	bus := &capturingPublisher{}
	h := NewServer(bus, broken, whole).WithClientIP(proxy).Handler()
	// Prometheus sees no increase in a series that appears with its first refusal.
	if n := ingestCount(t, "broken-report", "refused"); n != 0 {
		t.Errorf("before any report the count is %d, want the series at 0", n)
	}
	for _, tc := range []struct {
		path, body     string
		busErr         error
		source, result string
		log            string // what the line says, or "" for no line
	}{
		{"/ingest/broken-report", "{", nil, "broken-report", "refused", `status=400 remote=203.0.113.9 reason="unexpected end of JSON input"`},
		{"/ingest/whole-report", "{}", nil, "whole-report", "accepted", ""},
		{"/ingest/whole-report", "{}", errors.New("no servers available"), "whole-report", "failed", `status=502 remote=203.0.113.9 reason="publish failed"`},
		{"/ingest/hole-report", "{}", nil, "unknown", "refused", `status=404 remote=203.0.113.9 reason="unknown collector: hole-report`},
		{"/ingest/events", "{", nil, "events", "refused", `status=400 remote=203.0.113.9 reason="body must be an Event`},
	} {
		before := ingestCount(t, tc.source, tc.result)
		logged.Reset()
		bus.err = tc.busErr
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		do(h, req)
		if got := ingestCount(t, tc.source, tc.result); got != before+1 {
			t.Errorf("%s: %s %s went from %d to %d, want one more", tc.path, tc.source, tc.result, before, got)
		}
		line := `level=WARN msg="ingest: report not accepted" source=` + tc.source + " " + tc.log
		if said := strings.Contains(logged.String(), "report not accepted"); said != (tc.log != "") || said && !strings.Contains(logged.String(), line) {
			t.Errorf("%s: logged\n%swant %q", tc.path, logged.String(), tc.log)
		}
	}
	// What is turned away before anybody reads it counts the same: a wrong signature, a body too
	// large to check. One over the rate limit is not a refusal: its sender tries again.
	signed := NewServer(bus, whole).WithClientIP(proxy).WithHMAC(auth.NewHMACVerifier(map[string]string{"": "secret"}, 8, nil)).Handler()
	limited := NewServer(bus, whole).WithClientIP(proxy).WithRateLimit(ratelimit.New(1, 1)).Handler()
	bus.err = nil
	do(limited, httptest.NewRequest(http.MethodPost, "/ingest/whole-report", strings.NewReader("{}"))) // all that the limit takes
	for _, tc := range []struct {
		h            http.Handler
		body, result string
		log          string
	}{
		{signed, "{}", "refused", `status=401 remote=192.0.2.1 reason=`},
		{signed, "more than eight bytes", "refused", `status=413 remote=192.0.2.1 reason="request body too large"`},
		{limited, "{}", "limited", ""},
	} {
		before := ingestCount(t, "whole-report", tc.result)
		logged.Reset()
		do(tc.h, httptest.NewRequest(http.MethodPost, "/ingest/whole-report", strings.NewReader(tc.body)))
		if got := ingestCount(t, "whole-report", tc.result); before < 0 || got != before+1 {
			t.Errorf("%q: %s went from %d to %d, want one more", tc.body, tc.result, before, got)
		}
		if said := strings.Contains(logged.String(), "report not accepted"); said != (tc.log != "") || !strings.Contains(logged.String(), tc.log) {
			t.Errorf("%q: logged\n%swant %q", tc.body, logged.String(), tc.log)
		}
	}
	// A sender that hangs up got no answer, and a name it made up is never a series.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bus.err = context.Canceled
	do(h, httptest.NewRequest(http.MethodPost, "/ingest/whole-report", strings.NewReader("{}")).WithContext(ctx))
	if a, f := ingestCount(t, "whole-report", "accepted"), ingestCount(t, "whole-report", "failed"); a != 2 || f != 1 {
		t.Errorf("a report whose sender went away was counted: accepted %d, failed %d", a, f)
	}
	if got := ingestCount(t, "hole-report", "refused"); got != -1 {
		t.Errorf("a source the sender made up has a series of its own: %d", got)
	}
}
