package config

import (
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// A configuration key is only real if an operator can actually set it on the deployment
// they run. This test holds the three deploy surfaces to the one source of truth - the
// keys config.go reads - because the failure when they drift apart is silent and
// expensive: the operator follows OPERATIONS.md, puts the value in .env or values.yaml,
// and the process never sees it.
//
// It was written after finding exactly that. CORS_ALLOWED_ORIGINS and
// AUTH_LOCKOUT_THRESHOLD are prescribed for production by the runbook, and neither was
// passed through by docker-compose: an operator who restricted CORS got no CORS
// restriction, and nothing anywhere said so. Eighteen keys were missing from Compose and
// sixteen from Helm.

var keyRe = regexp.MustCompile(`(?:getenv|sec\.get|getbool|getint|getfloat|getdur|getdurOrOff|getlist)\("([A-Z0-9_]+)"`)

// exempt lists keys that legitimately do not need to appear on every surface, with the
// reason. Anything not listed here, or in notOnHelm, must be reachable from all three.
var exempt = map[string]string{
	"HUGGINGFACE_API_KEY": "accepted only as an alias for HF_TOKEN, which is exposed",
}

// notOnHelm lists keys the chart leaves out on purpose, with the reason. They must still
// be reachable from .env.example and Compose.
var notOnHelm = map[string]string{
	"NATS_EMBEDDED_DIR": "the chart runs NATS as a StatefulSet every replica shares; a bus inside one process serves that process alone",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	// internal/config -> backend -> repo root
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// requireBash skips a test that runs one of the repository's scripts where there is no
// bash to run it with. The scripts are bash on purpose (`[[ =~ ]]`, here-strings) and CI
// runs on ubuntu-latest, which has it; the case this guards is a local run inside a
// golang:*-alpine container, where the suite otherwise fails on a missing interpreter and
// says nothing about the code under test.
func requireBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash on this host; the scripts these assertions run need it (CI's ubuntu-latest has it)")
	}
}

func mustRead(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatalf("reading %v: %v", parts, err)
	}
	return string(b)
}

// keysReadByTheBackend is the source of truth: what config.go actually looks up.
func keysReadByTheBackend(t *testing.T) []string {
	t.Helper()
	src := mustRead(t, "config.go")
	seen := map[string]bool{}
	for _, m := range keyRe.FindAllStringSubmatch(src, -1) {
		if _, skip := exempt[m[1]]; !skip {
			seen[m[1]] = true
		}
	}
	if len(seen) < 50 {
		t.Fatalf("only found %d keys in config.go - the extraction regex has drifted from the code", len(seen))
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestDeploySurfacesExposeEveryConfigKey(t *testing.T) {
	root := repoRoot(t)
	keys := keysReadByTheBackend(t)

	helm := mustRead(t, root, "deploy", "helm", "perspectivegraph", "templates", "config.yaml") +
		mustRead(t, root, "deploy", "helm", "perspectivegraph", "templates", "backend.yaml")

	surfaces := map[string]string{
		".env.example":       mustRead(t, root, ".env.example"),
		"docker-compose.yml": mustRead(t, root, "docker-compose.yml"),
		"deploy/helm":        helm,
	}

	for name, content := range surfaces {
		content = stripComments(content)
		var missing []string
		for _, k := range keys {
			if _, ok := notOnHelm[k]; ok && name == "deploy/helm" {
				continue
			}
			// The key must appear as a DECLARATION - `KEY=`, `KEY:` or `name: KEY` -
			// not merely be mentioned. A first version of this test used a substring
			// match and was satisfied by the key appearing in a comment, which meant
			// it would have missed the very drift it exists to catch: deleting the
			// real passthrough left the comment behind, and the test stayed green.
			declared := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(k) + `\s*[:=]|name:\s*` + regexp.QuoteMeta(k) + `\b`)
			if !declared.MatchString(content) {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			t.Errorf("%s does not expose %d key(s) the backend reads, so setting them there does nothing:\n  %s",
				name, len(missing), strings.Join(missing, "\n  "))
		}
	}
	// An exemption outlives its reason silently: a key the chart came to expose would stay
	// listed as one it leaves out.
	for k := range notOnHelm {
		if regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(k) + `\s*:`).MatchString(stripComments(helm)) {
			t.Errorf("the chart sets %s now: drop it from notOnHelm", k)
		}
	}
}

// liveConfigKeys is every key a configuration surface may legitimately mention: what the
// backend reads, plus the exemptions, plus the ones compose hands to other images.
func liveConfigKeys(t *testing.T) map[string]bool {
	t.Helper()
	live := map[string]bool{}
	for _, k := range keysReadByTheBackend(t) {
		live[k] = true
	}
	for k := range exempt {
		live[k] = true
	}
	// Keys consumed by compose itself or by other images, not by our backend.
	for _, k := range []string{
		"POSTGRES_USER", "POSTGRES_DB", "POSTGRES_HOST", "POSTGRES_PORT", // read via buildPostgresDSN's helpers
		"COMPOSE_PROJECT_NAME", "DOCKER_BUILDKIT",
		"BACKEND_TLS_NAME", "BACKEND_CA_FILE", // the dashboard's, read by frontend/backend-tls.sh
	} {
		live[k] = true
	}
	return live
}

// The reverse drift: a surface advertising a key the backend stopped reading. Harmless at
// runtime, but it is a promise the software no longer keeps, and an operator will spend an
// afternoon wondering why it has no effect.
func TestEnvExampleDoesNotAdvertiseDeadKeys(t *testing.T) {
	root := repoRoot(t)
	live := liveConfigKeys(t)

	var dead []string
	for _, m := range regexp.MustCompile(`(?m)^([A-Z0-9_]+)=`).FindAllStringSubmatch(mustRead(t, root, ".env.example"), -1) {
		k := m[1]
		if !live[k] && !strings.HasSuffix(k, "_FILE") {
			dead = append(dead, k)
		}
	}
	if len(dead) > 0 {
		sort.Strings(dead)
		t.Errorf(".env.example documents %d key(s) the backend no longer reads:\n  %s",
			len(dead), strings.Join(dead, "\n  "))
	}
}

// The configuration reference is the page an operator actually reads - .env.example is a
// file in the repository, the manual is what the documentation site publishes - so it is a
// surface too, held to the same source both ways. A key missing from it is a setting nobody
// finds; a row for a key the backend stopped reading is a promise the software no longer
// keeps. A key counts as documented only where a table row opens with it - the name, then
// its default and Helm value under it - not by being mentioned in prose.
func TestConfigurationReferenceDocumentsEveryKey(t *testing.T) {
	root := repoRoot(t)
	doc := mustRead(t, root, "docs", "manual", "configuration.md")

	documented := map[string]bool{}
	for _, m := range regexp.MustCompile("(?m)^\\| `([A-Z0-9_]+)`<br>Default: ").FindAllStringSubmatch(doc, -1) {
		documented[m[1]] = true
	}

	var missing []string
	for _, k := range keysReadByTheBackend(t) {
		if !documented[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		t.Errorf("docs/manual/configuration.md has no row for %d key(s) the backend reads:\n  %s",
			len(missing), strings.Join(missing, "\n  "))
	}

	live := liveConfigKeys(t)
	var dead []string
	for k := range documented {
		if !live[k] {
			dead = append(dead, k)
		}
	}
	if len(dead) > 0 {
		sort.Strings(dead)
		t.Errorf("docs/manual/configuration.md documents %d key(s) the backend no longer reads:\n  %s",
			len(dead), strings.Join(dead, "\n  "))
	}
}

// Every secret must be reachable through <KEY>_FILE, or the Docker and Kubernetes paths
// that avoid putting credentials in the environment cannot cover it.
func TestEverySecretAcceptsAFileVariant(t *testing.T) {
	secrets := []string{
		"POSTGRES_PASSWORD", "API_TOKENS", "INGEST_HMAC_SECRET", "INGEST_HMAC_SECRETS",
		"STORE_ENCRYPTION_KEY", "EXPORT_SIGNING_KEY", "GITHUB_TOKEN", "GITLAB_TOKEN",
		"ANTHROPIC_API_KEY", "HF_TOKEN", "TICKET_WEBHOOK_URL", "ALERT_WEBHOOK_URL",
		"NATS_PASSWORD", "OTEL_EXPORTER_OTLP_HEADERS",
	}
	src := mustRead(t, "config.go")
	for _, k := range secrets {
		if !strings.Contains(src, `sec.get("`+k+`"`) {
			t.Errorf("%s is a credential but is read with getenv, so %s_FILE does not work "+
				"and it cannot be supplied as a mounted secret", k, k)
		}
	}
}

// Who runs this in an isolated network writes firewall rules from section 8 of the runbook. So
// a setting that holds an address the engine calls, or the key to a service outside, has to be
// named there.
func TestTheRunbookNamesEverySettingThatReachesOut(t *testing.T) {
	_, section, _ := strings.Cut(mustRead(t, repoRoot(t), "docs", "OPERATIONS.md"), "\n## 8. ")
	section, _, found := strings.Cut(section, "\n## 9. ")
	if !found {
		t.Fatal("docs/OPERATIONS.md has no section 8 followed by a section 9: point this test at the list of what can leave")
	}
	reachesOut := regexp.MustCompile(`_(URL|DSN|ENDPOINT|TOKEN|API_KEY)$`)
	for _, k := range keysReadByTheBackend(t) {
		// The engine writes DASHBOARD_URL into its messages, as a link. It never opens it.
		if reachesOut.MatchString(k) && k != "DASHBOARD_URL" && !strings.Contains(section, "`"+k+"`") {
			t.Errorf("section 8 of docs/OPERATIONS.md does not say what %s opens", k)
		}
	}
}

// stripComments removes whole-line comments so a key named in prose cannot pass for a
// key an operator can actually set.
func stripComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// The production profile is a fourth configuration surface, and until this test it was
// the one nothing guarded: .env.example, docker-compose and the chart are checked above,
// while .env.production.example - the file an operator actually copies when going to
// production - could silently omit a control added later. It did: the audit retention
// window, the governance backend, the lockout threshold and the SSO role mapping were all
// missing, so a deployment built from it kept records forever, lost its lockouts on every
// deploy, and let SSO users in with no role.
//
// It is a curated profile, not an exhaustive list, so this does not demand every key.
// It demands the ones that decide security posture, and it refuses keys the backend no
// longer reads - the two ways a starting point misleads the person starting from it.
func TestProductionExampleCoversTheSecurityKnobs(t *testing.T) {
	root := repoRoot(t)
	prod := mustRead(t, root, ".env.production.example")

	mustHave := []string{
		"PG_ENV",                 // the fail-closed switch itself
		"API_TOKENS",             // API authentication
		"INGEST_HMAC_SECRET",     // ingest authenticity
		"POSTGRES_SSLMODE",       // the connection carries the attack map
		"STORE_ENCRYPTION_KEY",   // at rest
		"AUDIT_LOG_PATH",         // who looked at the map
		"AUDIT_RETENTION",        // and for how long that is kept
		"GOVERNANCE_BACKEND",     // whether the audit chain and lockouts are durable
		"AUTH_LOCKOUT_THRESHOLD", // brute force
		"OIDC_GROUP_ROLES",       // without it, SSO authenticates people into nothing
		"SCRUB_INGEST",           // secrets out of ingested payloads
	}
	var missing []string
	for _, k := range mustHave {
		if !regexp.MustCompile(`(?m)^` + k + `=`).MatchString(prod) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		t.Errorf(".env.production.example omits %d security-relevant key(s), so an operator "+
			"copying it deploys without them:\n  %s", len(missing), strings.Join(missing, "\n  "))
	}

	live := liveConfigKeys(t)
	var dead []string
	for _, m := range regexp.MustCompile(`(?m)^([A-Z0-9_]+)=`).FindAllStringSubmatch(prod, -1) {
		if k := m[1]; !live[k] && !strings.HasSuffix(k, "_FILE") {
			dead = append(dead, k)
		}
	}
	if len(dead) > 0 {
		sort.Strings(dead)
		t.Errorf(".env.production.example sets %d key(s) the backend does not read:\n  %s",
			len(dead), strings.Join(dead, "\n  "))
	}
}

// The manual quotes words from the dashboard: a button, a badge, a section. Who does not find
// one there looks for a screen that is gone, so each has to be in a component too. A page that
// quotes a new one adds it here.
func TestTheManualQuotesLabelsTheDashboardHas(t *testing.T) {
	root := repoRoot(t)
	read := func(dir, ext string) string {
		var all strings.Builder
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ext || strings.Contains(path, ".test.") {
				return err
			}
			b, err := os.ReadFile(path)
			all.Write(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(all.String()), " ") // a label can be split over two lines
	}
	manual, dashboard := read("docs/manual", ".md"), read("frontend/src", ".tsx")
	for _, label := range []string{
		"⊘ Suppress / triage", "Show suppressed", "Open fix PR", "Copy link", "Look for other routes",
		"Proven by", "Refuted by", "Refuted by tests", "inferred link", "ATT&CK techniques on these routes",
		"Calibration details", "Triage order",
	} {
		if !strings.Contains(manual, label) {
			t.Errorf("no page of the manual quotes %q any more: take it off this list, or correct the page that should", label)
		}
		if !strings.Contains(dashboard, label) {
			t.Errorf("the manual quotes %q, and no component of the dashboard shows it", label)
		}
	}
}

// docker-compose.yml and the security page say it of every service. The one that went without
// was the one that runs as root, over the volume that holds what people decided.
func TestEveryComposeServiceDropsNewPrivileges(t *testing.T) {
	type service struct {
		SecurityOpt []string `yaml:"security_opt"`
	}
	services := map[string]service{}
	for _, file := range []string{"docker-compose.yml", "docker-compose.vm.yml"} {
		var recipe struct {
			Services map[string]service `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(mustRead(t, repoRoot(t), file)), &recipe); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for name, s := range recipe.Services {
			s.SecurityOpt = append(s.SecurityOpt, services[name].SecurityOpt...) // a second file adds to the first
			services[name] = s
		}
	}
	if len(services) < 7 {
		t.Fatalf("read %d services from the compose files: %v", len(services), slices.Sorted(maps.Keys(services)))
	}
	for name, s := range services {
		if !slices.Contains(s.SecurityOpt, "no-new-privileges:true") {
			t.Errorf("the service %s does not set no-new-privileges:true", name)
		}
	}
}

// `make down` is also how people restart the stack, so it keeps the volumes. Only down-data
// deletes them, and only after the word it asks for.
func TestOnlyDownDataDeletesTheVolumes(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("no make on this host (CI's ubuntu-latest has it)")
	}
	bin := t.TempDir()
	calls := filepath.Join(bin, "calls")
	stub := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(stub), 0o755); err != nil { // #nosec G306 -- a stub the test runs
		t.Fatal(err)
	}
	for _, c := range []struct {
		target, answer string
		runs, deletes  bool
	}{
		{"down", "", true, false},
		{"down-data", "delete\n", true, true},
		{"down-data", "yes\n", false, false},
		{"down-data", "", false, false},
	} {
		_ = os.Remove(calls)
		cmd := exec.Command("make", "-C", repoRoot(t), c.target) // #nosec G204 -- the targets listed above
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		cmd.Stdin = strings.NewReader(c.answer)
		out, err := cmd.CombinedOutput()
		ran, _ := os.ReadFile(calls)
		if (err == nil) != c.runs || (len(ran) > 0) != c.runs {
			t.Errorf("make %s, answered %q: docker ran with %q, error %v\n%s", c.target, c.answer, ran, err, out)
		}
		if got := strings.Contains(string(ran), "--volumes") || strings.Contains(string(ran), " -v"); got != c.deletes {
			t.Errorf("make %s, answered %q: deletes the volumes = %t, want %t (docker %s)", c.target, c.answer, got, c.deletes, ran)
		}
	}
}
