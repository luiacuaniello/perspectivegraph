package config

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// graph.ttl: 7d looks right and is no duration to Go, so the backend went on without the
// setting. The chart's schema refuses it before anything is installed. Its pattern has to
// agree with Go's parser in both directions: what it lets through is read, and a value that
// works is not turned away. And every duration of the chart needs the pattern, a new one too.
func TestTheChartTakesTheDurationsTheBackendReads(t *testing.T) {
	settings := chartSettings(t, `getdur(?:OrOff)?`)
	if len(settings) < 9 {
		t.Fatalf("found %d durations in config.go: the expression has drifted from the code", len(settings))
	}
	checkPatterns(t, settings, func(v string) bool {
		d, err := time.ParseDuration(v)
		return v == "" || err == nil && d >= 0
	}, "", "0", "0s", "30s", "15m", "168h", "2160h", "1h30m", "1.5m", ".5h", "5.h", "+5m", "250ms", "5us", "5µs", "5μs", "5ns",
		"7d", "90d", "1w", "15", "-5m", "h", ".h", "+", "5 m", "5m ", "5M", "1H", "1e3s", "1h30", "24h0", "off", "1,5h")
}

// The chart takes some numbers and switches as text too, and "5x" or "yse" would leave the
// backend on its default just the same.
func TestTheChartTakesTheNumbersAndSwitchesTheBackendReads(t *testing.T) {
	for reader, read := range map[string]func(*settingReader){
		"getint":   func(s *settingReader) { s.getint("A_SETTING", 0) },
		"getfloat": func(s *settingReader) { s.getfloat("A_SETTING", 0) },
		"getbool":  func(s *settingReader) { s.getbool("A_SETTING", false) },
	} {
		checkPatterns(t, chartSettings(t, reader), func(v string) bool {
			t.Setenv("A_SETTING", v)
			s := &settingReader{}
			read(s)
			return len(s.ignored) == 0
		}, "", "0", "1", "2", "12", "+5", "-1", "1000000", "0.35", ".5", "5.", "1e3", "5x", "1,5", " 5", "e3", ".",
			"true", "True", "FALSE", "yes", "No", "on", "OFF", "yse", "t", "none")
	}
}

// chartSetting is a value of the chart that fills a setting of the backend.
type chartSetting struct {
	key, value string
	schema     map[string]any
}

// chartSettings finds the settings config.go reads with reader, an expression, that the
// chart's ConfigMap fills from one value.
func chartSettings(t *testing.T, reader string) (found []chartSetting) {
	t.Helper()
	root := repoRoot(t)
	chart := filepath.Join(root, "deploy", "helm", "perspectivegraph")
	template := mustRead(t, chart, "templates", "config.yaml")
	var schema map[string]any
	if err := json.Unmarshal([]byte(mustRead(t, chart, "values.schema.json")), &schema); err != nil {
		t.Fatal(err)
	}
	for _, key := range regexp.MustCompile(reader+`\("([A-Z_]+)"`).FindAllStringSubmatch(mustRead(t, root, "backend", "internal", "config", "config.go"), -1) {
		value := regexp.MustCompile(`(?m)^ *` + key[1] + `: .*?\.Values\.([A-Za-z.]+)`).FindStringSubmatch(template)
		if value == nil {
			t.Errorf("%s: the chart's ConfigMap does not set it", key[1])
			continue
		}
		at := schema
		for _, name := range strings.Split(value[1], ".") {
			properties, _ := at["properties"].(map[string]any)
			at, _ = properties[name].(map[string]any)
		}
		found = append(found, chartSetting{key: key[1], value: value[1], schema: at})
	}
	return found
}

// checkPatterns asks of every setting that the chart takes as text, that its pattern lets
// through the values the backend reads, and no others.
func checkPatterns(t *testing.T, settings []chartSetting, reads func(string) bool, values ...string) {
	t.Helper()
	for _, s := range settings {
		types, ok := s.schema["type"].([]any)
		if !ok {
			types = []any{s.schema["type"]}
		}
		if !slices.Contains(types, any("string")) {
			continue
		}
		pattern, _ := s.schema["pattern"].(string)
		if pattern == "" {
			t.Errorf("%s (%s): the chart's schema takes any text, so a typo reaches the backend", s.value, s.key)
			continue
		}
		takes := regexp.MustCompile(pattern)
		for _, v := range values {
			if read := reads(v); takes.MatchString(v) != read {
				t.Errorf("%s: %q: the chart takes it: %t, the backend reads it: %t", s.value, v, !read, read)
			}
		}
	}
}
