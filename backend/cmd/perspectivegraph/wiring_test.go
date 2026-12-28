package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/action"
	"github.com/luiacuaniello/perspectivegraph/internal/config"
)

// What the start puts together. The parts have their tests, which stay green with a part left
// out here.

func TestTheProcessNamesTheSettingsItIgnores(t *testing.T) {
	t.Setenv("PG_ENV", "production") // with no credential, so that the start ends at once
	t.Setenv("API_TOKENS", "")
	t.Setenv("OIDC_JWKS_URL", "")
	t.Setenv("AUDIT_RETENTION", "90d")
	exit, stdout, _ := runBinary(t, "")
	if exit != 1 || !strings.Contains(stdout, "setting=AUDIT_RETENTION value=90d") {
		t.Errorf("exit %d, want 1 and the setting that is ignored in\n%s", exit, stdout)
	}
}

func TestADrawingHasNoPlaceInAJSONLog(t *testing.T) {
	for format, draw := range map[string]bool{"text": true, "json": false} {
		sinks, _, _, err := newSinks(config.Config{LogFormat: format, PRAttribution: "diff"})
		if err != nil {
			t.Fatal(err)
		}
		if console, ok := sinks[0].(action.ConsoleSink); !ok || console.Draw != draw {
			t.Errorf("LOG_FORMAT=%s: the console draws the paths: %v, want %v", format, console.Draw, draw)
		}
	}
}

// The log and the rate limit see the same sender: the one behind the proxy, not the proxy.
func TestTheWebhookKnowsItsSenderBehindAProxy(t *testing.T) {
	cfg := config.Config{TrustedProxyCIDRs: []string{"192.0.2.0/24"}, IngestHMACSecret: "secret", IngestRateRPS: 0.1}
	ips, hmac, err := newIngestAuth(cfg)
	if err != nil {
		t.Fatal(err)
	}
	limiter, _, _ := newLimiters(cfg, ips)
	logged := captureLog(t)
	h := newIngestServer(noBus{}, hmac, nil, limiter, ips).Handler()
	send := func(from string) int {
		req := httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader("{}"))
		req.Header.Set("X-Forwarded-For", from)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	first, again, other := send("203.0.113.7"), send("203.0.113.7"), send("203.0.113.8")
	if first != http.StatusUnauthorized || again != http.StatusTooManyRequests || other != http.StatusUnauthorized {
		t.Errorf("answered %d, %d and to another sender %d, want 401, 429 and 401", first, again, other)
	}
	if !strings.Contains(logged.String(), "remote=203.0.113.7") || !strings.Contains(logged.String(), "remote=203.0.113.8") {
		t.Errorf("the log does not name both senders:\n%s", logged.String())
	}
}

// A run that asked and settled nothing checked nothing, also when AWS did answer.
func TestARunThatSettlesNothingFails(t *testing.T) {
	if err := (answers{}).shortfall(3, 0); err == nil || !strings.Contains(err.Error(), "3 principal(s)") {
		t.Errorf("got %v, want an error that names how many were asked about", err)
	}
	if err := (answers{denied: 1}).shortfall(3, 1); err != nil {
		t.Errorf("one of three settled: %v", err)
	}
}
