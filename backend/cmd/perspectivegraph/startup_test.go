package main

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/coverage"
	"github.com/luiacuaniello/perspectivegraph/internal/cryptostore"
	"github.com/luiacuaniello/perspectivegraph/internal/leader"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// captureLog returns what the process logs from here on, as text.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &logged
}

// A setting that cannot be read is one line at error level: its name, its value, what is used
// instead and how to write it. Without one, a retention of 90d is no retention and nothing
// says so.
func TestTheStartNamesTheSettingsItIgnores(t *testing.T) {
	t.Setenv("AUDIT_RETENTION", "90d")
	t.Setenv("GOVERNANCE_BACKEND", "postgresql")
	logged := captureLog(t)
	reportIgnoredSettings(config.Load().IgnoredSettings)
	for _, want := range []string{
		`level=ERROR msg="setting ignored: its value cannot be used" setting=AUDIT_RETENTION value=90d using="0 (off)" want="2160h: the longest unit is h"`,
		`level=ERROR msg="setting ignored: its value cannot be used" setting=GOVERNANCE_BACKEND value=postgresql using=file want="file, postgres"`,
	} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("no line\n%s\nlogged:\n%s", want, logged.String())
		}
	}
	if got := strings.Count(logged.String(), "\n"); got != 2 {
		t.Errorf("%d lines for two settings:\n%s", got, logged.String())
	}
}

// Two failures say nothing of themselves that the other alerts read: a backend that is gone,
// and one that lost its database and started on memory. The shipped rules ask for both, by the
// names the backend exports.
func TestTheShippedAlertsSeeALostBackendAndALostDatabase(t *testing.T) {
	rules, err := os.ReadFile("../../../deploy/observability/prometheus-alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	metrics.BuildInfo.WithLabelValues("test", "test").Set(1)
	reportGraphStore(config.Config{}, backendMemoryDegraded)
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []struct{ expr, series string }{
		{`absent(perspectivegraph_build_info)`, `perspectivegraph_build_info{`},
		{`perspectivegraph_graph_store_info{backend="` + backendMemoryDegraded + `"} == 1`,
			`perspectivegraph_graph_store_info{backend="` + backendMemoryDegraded + `"} 1`},
	} {
		if !strings.Contains(rec.Body.String(), "\n"+want.series) {
			t.Errorf("/metrics has no %s", want.series)
		}
		rule := regexp.MustCompile(`expr: ` + regexp.QuoteMeta(want.expr) + `\n(?:\s+for: \w+\n)?\s+labels:\n\s+severity: critical\n`)
		if !rule.Match(rules) {
			t.Errorf("no critical alert on %s", want.expr)
		}
	}
}

// Without a path and without the governance database there is no audit log at all, and the
// start says so, as it does for every other store that nothing keeps.
func TestTheStartSaysThatNothingIsAudited(t *testing.T) {
	for _, tc := range []struct {
		path string
		off  bool
	}{{"", true}, {t.TempDir() + "/audit.log", false}} {
		logged := captureLog(t)
		var cl closers
		rec, err := openAuditLog(context.Background(), config.Config{AuditLogPath: tc.path}, nil, cryptostore.Nop(), leader.AlwaysLeader{}, &cl)
		if err != nil {
			t.Fatal(err)
		}
		_, nothing := rec.(audit.Nop)
		if said := strings.Contains(logged.String(), `level=WARN msg="audit log: off`); said != tc.off || nothing != tc.off {
			t.Errorf("path %q: records nothing %v, logged:\n%s", tc.path, nothing, logged.String())
		}
		cl.close()
	}
}

// What the start says of the governance state is true of the place it is in: in the database
// the key seals the details of the audit records alone, and nothing is kept on a file.
func TestTheStartSaysWhereTheGovernanceStateIs(t *testing.T) {
	db, err := sql.Open("postgres", "postgres://nobody@127.0.0.1:1/none") // opened, never used
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	path := t.TempDir() + "/history.json"
	for _, tc := range []struct {
		backend   string
		db        *sql.DB
		path      string
		want, not []string
	}{
		{"postgres", db, "", []string{"the details of the audit records are", "history store: postgres-backed"}, []string{"governance stores + audit log are", "file-backed", "in-memory"}},
		{"file", nil, path, []string{"governance stores + audit log are", `history store: file-backed" path=` + path}, []string{"the details of", "postgres-backed"}},
		{"file", nil, "", []string{"history store: in-memory only"}, []string{"-backed"}},
	} {
		logged := captureLog(t)
		cfg := config.Config{GovernanceBackend: tc.backend, HistoryPath: tc.path, StoreEncryptionKey: strings.Repeat("ab", 32)}
		sealer, _, err := newSealers(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openHistory(cfg, tc.db, sealer); err != nil {
			t.Fatal(err)
		}
		for _, want := range tc.want {
			if !strings.Contains(logged.String(), want) {
				t.Errorf("GOVERNANCE_BACKEND=%s, HISTORY_PATH=%q: no %q in\n%s", tc.backend, tc.path, want, logged.String())
			}
		}
		for _, not := range tc.not {
			if strings.Contains(logged.String(), not) {
				t.Errorf("GOVERNANCE_BACKEND=%s, HISTORY_PATH=%q: says %q in\n%s", tc.backend, tc.path, not, logged.String())
			}
		}
	}
}

// A start that stops over a value names the setting it is in.
func TestABadProxyAddressNamesItsSetting(t *testing.T) {
	_, _, err := newIngestAuth(config.Config{TrustedProxyCIDRs: []string{"10.0.0.0/8", "10.0.0.0/33"}})
	if err == nil || !strings.Contains(err.Error(), `TRUSTED_PROXY_CIDRS: "10.0.0.0/33"`) {
		t.Errorf("got %v, want the setting and the value", err)
	}
}

type noBus struct{}

func (noBus) Publish(context.Context, ontology.Event) error { return nil }

// A connector that cannot start is not left out: it stays in GET /connectors with the reason
// and fails every run, which the shipped alert counts. Its account or cluster would otherwise
// be missing from the board and nothing that is watched would say so. A name counts in any
// case.
func TestAConnectorThatCannotStartStaysInSight(t *testing.T) {
	logged := captureLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Run collects once and returns
	cov := coverage.New()
	sched := buildConnectors(ctx, config.Config{
		ConnectorsEnabled:  []string{"AWS", "azure", "k8s", "kubernetes"},
		AWSConnectorMode:   "live",
		AzureConnectorMode: "fixtures",
		AzureFixturesDir:   "../../testdata",
		ConnectorTenant:    "acme",
	}, noBus{}, leader.AlwaysLeader{}, cov)
	_ = sched.Run(ctx)
	if reported := cov.Snapshot("acme"); len(reported) != 4 {
		t.Errorf("the list of sources has %d connectors, want the 4 that ran: %+v", len(reported), reported)
	}
	why := map[string]string{ // empty: it ran
		"aws":        `unknown aws connector mode "live"`,
		"azure":      "",
		"k8s":        "no such connector, want aws, azure or kubernetes",
		"kubernetes": "K8S_CLUSTER_NAME is required",
	}
	status := sched.Status()
	if len(status) != len(why) {
		t.Errorf("%d connectors in sight, want %d: %+v", len(status), len(why), status)
	}
	for _, st := range status {
		want, ok := why[st.Source]
		if !ok || st.Runs != 1 || st.LastOK != (want == "") || !strings.Contains(st.LastError, want) {
			t.Errorf("%+v, want one run and the error %q", st, want)
		}
		if want != "" && !strings.Contains(logged.String(), `level=ERROR msg="connector cannot start, so it reads nothing" connector=`+st.Source) {
			t.Errorf("the start does not say that %s cannot start:\n%s", st.Source, logged.String())
		}
	}
}
