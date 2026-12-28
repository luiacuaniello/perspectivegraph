package config

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// TestPostgresDSNSSLMode pins that the DB sslmode is configurable (and no longer
// hardcoded to "disable"): the default stays "disable" for the bundled demo DB,
// but POSTGRES_SSLMODE flows into the DSN so a managed/external instance can be
// required to use TLS.
func TestPostgresDSNSSLMode(t *testing.T) {
	cases := map[string]string{
		"":            "sslmode='disable'",     // unset → safe demo default
		"disable":     "sslmode='disable'",     // explicit
		"require":     "sslmode='require'",     // encrypt
		"verify-full": "sslmode='verify-full'", // encrypt + verify cert
	}
	for val, want := range cases {
		t.Setenv("POSTGRES_SSLMODE", val)
		if dsn := buildPostgresDSN(&secretReader{}); !strings.Contains(dsn, want) {
			t.Errorf("POSTGRES_SSLMODE=%q → DSN %q, want it to contain %q", val, dsn, want)
		}
	}
}

// A password with a blank, a quote or a backslash in it is the operator's own, and Compose
// and the chart hand PostgreSQL the same value unchanged: the driver has to read it back from
// the connection string as it was set, or a right password is refused as a wrong one.
func TestPostgresDSNKeepsEveryCharacter(t *testing.T) {
	for _, odd := range []string{
		`pa\ss`, `corr ect-horse`, `'lead`, `x sslmode=require`, `it's`, `a=b`, `p@ss#1%`, `ends in \`, "two\nlines",
	} {
		t.Setenv("POSTGRES_USER", odd)
		t.Setenv("POSTGRES_PASSWORD", odd)
		t.Setenv("POSTGRES_DB", odd)
		got, err := pq.NewConfig(buildPostgresDSN(&secretReader{}))
		if err != nil {
			t.Errorf("%q: %v", odd, err)
			continue
		}
		if got.User != odd || got.Password != odd || got.Database != odd || got.SSLMode != pq.SSLModeDisable {
			t.Errorf("%q is read back as user %q, password %q, database %q, sslmode %q",
				odd, got.User, got.Password, got.Database, got.SSLMode)
		}
	}
	// A line end behind a value is no part of it.
	for _, key := range []string{"HOST", "PORT", "USER", "PASSWORD", "DB", "SSLMODE"} {
		t.Setenv("POSTGRES_"+key, map[string]string{"PORT": "5433", "SSLMODE": "disable"}[key]+"\r\n")
	}
	t.Setenv("POSTGRES_PASSWORD", " s3cret \n")
	if got := buildPostgresDSN(&secretReader{}); got != "host='' port='5433' user='' password=' s3cret ' dbname='' sslmode='disable'" {
		t.Errorf("with a line end behind each value: %s", got)
	}
}

// TestTLSConfigLoads checks the in-app TLS cert/key wiring (HTTP servers + NATS)
// is read from the env, so TLS/mTLS can be turned on without code changes.
func TestTLSConfigLoads(t *testing.T) {
	t.Setenv("TLS_CERT_FILE", "/etc/tls/tls.crt")
	t.Setenv("TLS_KEY_FILE", "/etc/tls/tls.key")
	t.Setenv("NATS_TLS_CA", "/etc/nats/ca.crt")
	t.Setenv("NATS_TLS_CERT", "/etc/nats/tls.crt")
	t.Setenv("NATS_TLS_KEY", "/etc/nats/tls.key")
	cfg := Load()
	if cfg.TLSCertFile != "/etc/tls/tls.crt" || cfg.TLSKeyFile != "/etc/tls/tls.key" {
		t.Errorf("HTTP TLS cert/key = %q/%q, want the configured paths", cfg.TLSCertFile, cfg.TLSKeyFile)
	}
	if cfg.NATSTLSCAFile != "/etc/nats/ca.crt" || cfg.NATSTLSCertFile != "/etc/nats/tls.crt" || cfg.NATSTLSKeyFile != "/etc/nats/tls.key" {
		t.Errorf("NATS TLS ca/cert/key = %q/%q/%q, want the configured paths", cfg.NATSTLSCAFile, cfg.NATSTLSCertFile, cfg.NATSTLSKeyFile)
	}
}

func TestGetdurRejectsNonPositiveAndMalformed(t *testing.T) {
	const def = 30 * time.Second
	cases := map[string]time.Duration{
		"10s":    10 * time.Second, // valid value wins
		"0s":     def,              // zero would panic time.NewTicker
		"-5s":    def,              // negative likewise
		"banana": def,              // malformed
		"":       def,              // empty → default
		"1m30s":  90 * time.Second, // composite durations parse
	}
	for val, want := range cases {
		t.Setenv("TEST_INTERVAL", val)
		if got := (&settingReader{}).getdur("TEST_INTERVAL", def); got != want {
			t.Errorf("getdur(%q) = %v, want %v", val, got, want)
		}
	}
}

// typedRe finds the settings that are read as a number, a duration, a switch or one of a few
// words.
var typedRe = regexp.MustCompile(`(?:getbool|getint|getfloat|getdur|getdurOrOff|oneOf)\("([A-Z0-9_]+)"`)

// A value that cannot be used is replaced by the default, and every setting this can happen to
// says so: an operator who wrote GRAPH_TTL=7d believed that pruning was on. The note goes to
// the log with the value in it, so no setting that holds a secret may be read this way.
func TestEverySettingThatCannotBeReadIsNoted(t *testing.T) {
	src := mustRead(t, "config.go")
	keys := map[string]bool{}
	for _, m := range typedRe.FindAllStringSubmatch(src, -1) {
		keys[m[1]] = true
		t.Setenv(m[1], "neither")
	}
	if len(keys) < 35 {
		t.Fatalf("only found %d typed settings in config.go - the regex has drifted from the code", len(keys))
	}
	for _, m := range regexp.MustCompile(`sec\.get\("([A-Z0-9_]+)"`).FindAllStringSubmatch(src, -1) {
		if keys[m[1]] {
			t.Errorf("%s holds a secret, and its value would be logged", m[1])
		}
	}

	for _, s := range Load().IgnoredSettings {
		if !keys[s.Key] {
			t.Errorf("%s: noted twice, or is no setting of this kind", s.Key)
		}
		delete(keys, s.Key)
		if s.Value != "neither" || s.Using == "" || s.Want == "" {
			t.Errorf("%+v: want the value as set, what is used instead and what the setting takes", s)
		}
	}
	for k := range keys {
		t.Errorf("%s=%q is replaced by the default without a word", k, "neither")
	}
}

// What the note says, and what is not noted: a value that is used as it is.
func TestIgnoredSettingsSayWhatIsUsedAndHowToWriteIt(t *testing.T) {
	for _, c := range []struct{ key, value, using, want string }{
		{"GRAPH_TTL", "7d", "0 (off)", "168h: the longest unit is h"},
		{"AUDIT_RETENTION", "90d", "0 (off)", "2160h: the longest unit is h"},
		{"COVERAGE_STALE_AFTER", "2 weeks", "24h0m0s", "336h: the longest unit is h"},
		{"AUDIT_READS_WINDOW", "1d", "1m0s", "24h: the longest unit is h"},
		{"CONNECTOR_INTERVAL", "15", "15m0s", "more than zero, with its unit: 30s, 15m or 168h"},
		{"ANALYZER_INTERVAL", "0", "30s", "more than zero, with its unit: 30s, 15m or 168h"},
		{"AUDIT_READS_WINDOW", "-1m", "1m0s", "0, or a number with its unit: 30s, 15m or 168h"},
		{"AUTH_LOCKOUT_THRESHOLD", "5x", "50", "a whole number"},
		{"INGEST_RATE_RPS", "10/s", "30", "a number, without a unit"},
		{"GRAPH_SWEEP", "enabled", "true", "true or false"},
		{"GOVERNANCE_BACKEND", "Postgres", "file", "file, postgres"},
		{"LOG_LEVEL", "DEBUG", "info", "info, debug, warn, error"},
		{"GRAPHQL_INTROSPECTION", "yes", "as if it were not set", "on, off"},

		{"GRAPH_TTL", "0", "", ""},
		{"GRAPH_TTL", "168h", "", ""},
		{"AUDIT_RETENTION", "0", "", ""},
		{"AUDIT_READS_WINDOW", "0", "", ""},
		{"GRAPH_SWEEP", "OFF", "", ""},
		{"GOVERNANCE_BACKEND", "postgres", "", ""},
		{"LOG_FORMAT", " JSON ", "", ""},
		{"GRAPHQL_INTROSPECTION", "On", "", ""},
		{"LOG_LEVEL", "", "", ""},
	} {
		t.Run(c.key+"="+c.value, func(t *testing.T) {
			t.Setenv(c.key, c.value)
			var want []IgnoredSetting
			if c.using != "" {
				want = []IgnoredSetting{{Key: c.key, Value: c.value, Using: c.using, Want: c.want}}
			}
			if got := Load().IgnoredSettings; !slices.Equal(got, want) {
				t.Errorf("noted %+v, want %+v", got, want)
			}
		})
	}
	// The value of another setting, pasted into this one, is not written out.
	for value, shown := range map[string]string{
		"https://hooks.example.com/services/T000/B000/s3cr3t": "(51 characters, not shown)",
		"postgres://pg:s3cr3t@db/pg":                          "(26 characters, not shown)",
		"pg:s3cr3t@db":                                        "(12 characters, not shown)",
		"6f1d2c3b4a59687786950a1b2c3d4e5f":                    "(32 characters, not shown)",
		"postgresql":                                          "postgresql",
	} {
		t.Setenv("ALERT_WEBHOOK_FORMAT", value)
		if got := Load().IgnoredSettings; len(got) != 1 || got[0].Value != shown {
			t.Errorf("%s: noted %+v, want the value given as %q", value, got, shown)
		}
	}
}

// NATS_URL's default is for a bus that is not embedded. With NATS_EMBEDDED_DIR set and
// NATS_URL not, the URL stays empty, so the two both set is always the operator's doing -
// which startup refuses - and never a default colliding with a choice.
func TestTheBusURLDefaultsOnlyWhenTheBusIsNotEmbedded(t *testing.T) {
	t.Setenv("NATS_URL", "")
	t.Setenv("NATS_EMBEDDED_DIR", "")
	if got := Load().NATSURL; got != "nats://localhost:4222" {
		t.Errorf("NATS_URL with neither set = %q, want the default nats://localhost:4222", got)
	}
	t.Setenv("NATS_EMBEDDED_DIR", "/var/lib/perspectivegraph/nats")
	if cfg := Load(); cfg.NATSURL != "" || cfg.NATSEmbeddedDir != "/var/lib/perspectivegraph/nats" {
		t.Errorf("with NATS_EMBEDDED_DIR set: NATSURL %q, NATSEmbeddedDir %q; want no URL and the directory",
			cfg.NATSURL, cfg.NATSEmbeddedDir)
	}
	t.Setenv("NATS_URL", "nats://bus.internal:4222")
	if cfg := Load(); cfg.NATSURL != "nats://bus.internal:4222" || cfg.NATSEmbeddedDir == "" {
		t.Errorf("with both set: NATSURL %q, NATSEmbeddedDir %q; want both kept for startup to refuse",
			cfg.NATSURL, cfg.NATSEmbeddedDir)
	}
}

// GRAPH_STORE is read as the backend compares it: an operator's " Tables" is tables, and
// nothing set is auto.
func TestGraphStoreIsReadAsCompared(t *testing.T) {
	for set, want := range map[string]string{"": "auto", " Tables ": "tables", "AGE": "age"} {
		t.Setenv("GRAPH_STORE", set)
		if got := Load().GraphStore; got != want {
			t.Errorf("GRAPH_STORE=%q read as %q, want %q", set, got, want)
		}
	}
}

// In an EKS pod with IRSA, AWS_ROLE_ARN is not the operator's to set: EKS puts the pod's own role
// there. The roles to read other accounts with come under the engine's own name, which wins.
func TestTheRolesToAssumeHaveANameOfTheirOwn(t *testing.T) {
	for _, c := range []struct{ own, sdk, want string }{
		{"", "", ""},
		{"", "arn:aws:iam::111111111111:role/a", "arn:aws:iam::111111111111:role/a"},
		{"arn:aws:iam::222222222222:role/b", "", "arn:aws:iam::222222222222:role/b"},
		{"arn:aws:iam::222222222222:role/b", "arn:aws:iam::111111111111:role/a", "arn:aws:iam::222222222222:role/b"},
	} {
		t.Setenv("AWS_CONNECTOR_ROLE_ARN", c.own)
		t.Setenv("AWS_ROLE_ARN", c.sdk)
		if got := Load().AWSRoleARN; got != c.want {
			t.Errorf("AWS_CONNECTOR_ROLE_ARN=%q AWS_ROLE_ARN=%q: %q, want %q", c.own, c.sdk, got, c.want)
		}
	}
}

// A quantile read from a histogram is never above the histogram's last bucket, so an alert that
// asks for more cannot fire. The one on slow passes asked for 60 s of a histogram that ended at 10.
func TestTheShippedAlertsAskForWhatTheirHistogramsReach(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "observability", "prometheus-alerts.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	asked := regexp.MustCompile(`expr: histogram_quantile\(.*\b(perspectivegraph_\w+)_bucket\b.*\) > (\S+)\n`).FindAllSubmatch(rules, -1)
	if len(asked) == 0 {
		t.Fatal("no rule of the shape this test reads")
	}
	for _, rule := range asked {
		threshold, err := strconv.ParseFloat(string(rule[2]), 64)
		if err != nil {
			t.Fatal(err)
		}
		last := 0.0
		for _, bucket := range regexp.MustCompile(`(?m)^`+string(rule[1])+`_bucket\{.*le="([0-9.]+)"`).FindAllStringSubmatch(rec.Body.String(), -1) {
			le, err := strconv.ParseFloat(bucket[1], 64)
			if err != nil {
				t.Fatal(err)
			}
			last = max(last, le)
		}
		if last <= threshold {
			t.Errorf("an alert asks for more than %v s of %s, whose last bucket is %v s: it cannot fire", threshold, rule[1], last)
		}
	}
}

// An alert on a series the backend does not export never fires, and an alert that a page names
// and the rules do not have is one somebody counts on. Neither says so by itself.
func TestTheShippedAlertsAreTheOnesThePagesName(t *testing.T) {
	read := func(path ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, path...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rules := read("deploy", "observability", "prometheus-alerts.yaml")
	exported := read("backend", "internal", "metrics", "metrics.go")
	for _, expr := range regexp.MustCompile(`(?m)^\s+expr: .*$`).FindAllString(rules, -1) {
		for _, series := range regexp.MustCompile(`perspectivegraph_\w+`).FindAllString(expr, -1) {
			name := strings.TrimSuffix(series, "_bucket")
			if !regexp.MustCompile(`Name:\s+"` + name + `"`).MatchString(exported) {
				t.Errorf("an alert reads %s, which the backend does not export", series)
			}
		}
	}
	for _, page := range [][]string{{"deploy", "observability", "README.md"}, {"docs", "OPERATIONS.md"}, {"docs", "SCALE.md"}} {
		named := regexp.MustCompile("`(PerspectiveGraph[A-Z]\\w+)`").FindAllStringSubmatch(read(page...), -1)
		if len(named) == 0 {
			t.Errorf("%s names no alert", strings.Join(page, "/"))
		}
		for _, alert := range named {
			if !strings.Contains(rules, "alert: "+alert[1]+"\n") {
				t.Errorf("%s names the alert %s, and the rules do not have it", strings.Join(page, "/"), alert[1])
			}
		}
	}
}

// What runs or is sent at intervals fails at most once per interval. Looked at over one interval,
// the count of failures goes back to nothing for a moment between two of them, so an alert that
// waits as long never fires, however long the failing has lasted: the shipped rules look back over
// two, and wait for two.
func TestTheShippedAlertsSpanTwoFailures(t *testing.T) {
	t.Setenv("CONNECTOR_INTERVAL", "")
	rules, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "observability", "prometheus-alerts.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manual, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "manual", "connect-your-own.md"))
	if err != nil {
		t.Fatal(err)
	}
	cron := regexp.MustCompile(`(?m)^\*/(\d+) \* \* \* \* kubectl get`).FindSubmatch(manual)
	if cron == nil {
		t.Fatal("the manual has no cluster's dump sent every so many minutes")
	}
	dump, _ := time.ParseDuration(string(cron[1]) + "m")
	for alert, every := range map[string]time.Duration{
		"PerspectiveGraphConnectorFailing": Load().ConnectorInterval,
		"PerspectiveGraphDeadLettering":    dump,
	} {
		m := regexp.MustCompile(`alert: ` + alert + `\n(?:\s+#.*\n)*\s+expr: .*\[(\w+)\]\)+ > 0\n\s+for: (\w+)\n`).FindSubmatch(rules)
		if m == nil {
			t.Errorf("%s: no rule of the shape this test reads", alert)
			continue
		}
		for _, span := range m[1:] {
			if d, err := time.ParseDuration(string(span)); err != nil || d != 2*every {
				t.Errorf("%s: a time of %s, %v, for a failure every %s", alert, span, err, every)
			}
		}
	}
}
