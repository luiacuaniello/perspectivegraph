package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A backend with TLS_CERT_FILE and TLS_KEY_FILE set answers HTTPS alone, and the dashboard's
// nginx called it over HTTP whatever was set: every call came back as a 400, the sign-in's
// first one included. frontend/backend-tls.sh changes the addresses when the container
// starts. What nginx makes of the result is scripts/dashboard-tls-smoke.sh's to show.
func TestDashboardCallsAnHTTPSBackendOverHTTPS(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this host to run frontend/backend-tls.sh with")
	}
	root := repoRoot(t)
	shipped := mustRead(t, root, "frontend", "nginx.conf")
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("an authority"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "default.conf")
	// start does to a config what the start of a dashboard container does.
	start := func(env ...string) (after, said string, err error) {
		cmd := exec.Command("sh", filepath.Join(root, "frontend", "backend-tls.sh"), conf) // #nosec G204 -- a script of this repository
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
		out, err := cmd.CombinedOutput()
		return mustRead(t, conf), string(out), err
	}
	given := func(text string) {
		if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	overHTTPS := strings.ReplaceAll(shipped, "http://backend:8080/", "https://backend:8080/")
	if strings.Count(overHTTPS, "https://backend:8080/") < 10 || !strings.Contains(shipped, " proxy_ssl_verify              on;") {
		t.Fatal("frontend/nginx.conf proxies fewer routes than it did, or no longer checks the backend's certificate")
	}
	private := strings.NewReplacer("/etc/ssl/certs/ca-certificates.crt;", ca+";", "proxy_ssl_name                backend;",
		"proxy_ssl_name                pg.example.com;").Replace(overHTTPS)
	for _, c := range []struct {
		name, want string
		env        []string
	}{
		{"nothing set", shipped, nil},
		{"no TLS in compose", shipped, []string{"BACKEND_SCHEME=", "BACKEND_CA_FILE=", "BACKEND_TLS_NAME="}},
		{"a public authority", overHTTPS, []string{"BACKEND_SCHEME=https"}},
		{"one of your own", private, []string{"BACKEND_SCHEME=https", "BACKEND_CA_FILE=" + ca, "BACKEND_TLS_NAME=pg.example.com"}},
	} {
		given(shipped)
		for _, run := range []string{"first start", "restart"} { // which runs it on the file it changed
			after, said, err := start(c.env...)
			if err != nil || said != "" {
				t.Errorf("%s, %s: %v, said %q", c.name, run, err, said)
			}
			if after != c.want {
				t.Errorf("%s, %s: the config is not the one expected:\n%s", c.name, run, after)
			}
		}
	}

	// A config of somebody's own is not touched. This one is an older copy of the image's,
	// which would call the backend over HTTPS without checking who answers.
	own := regexp.MustCompile(`(?m)^ *proxy_ssl_.*\n`).ReplaceAllString(shipped, "")
	given(own)
	if after, said, err := start("BACKEND_SCHEME=https"); err != nil || after != own || !strings.Contains(said, conf) {
		t.Errorf("a mounted config: changed %t, %v, said %q", after != own, err, said)
	}
	given(shipped)
	for _, env := range []string{
		"BACKEND_SCHEME=HTTPS", "BACKEND_SCHEME=https:", "BACKEND_CA_FILE=" + ca + ".missing", "BACKEND_CA_FILE=" + ca + "; ssl_x on",
		"BACKEND_TLS_NAME=a b", "BACKEND_TLS_NAME=a;", "BACKEND_TLS_NAME=a\nb", "BACKEND_TLS_NAME=a|b", "BACKEND_TLS_NAME=&",
	} {
		key, value, _ := strings.Cut(env, "=")
		after, said, err := start("BACKEND_SCHEME=https", env) // the last one of a name counts
		if err == nil || after != shipped || !strings.Contains(said, key+"="+value) {
			t.Errorf("%q: changed %t, %v, said %q; want it refused by name", env, after != shipped, err, said)
		}
	}
}

// What the script reads is no use to an operator whose compose file does not pass it on.
func TestComposePassesTheDashboardItsSettings(t *testing.T) {
	root := repoRoot(t)
	compose := stripComments(mustRead(t, root, "docker-compose.yml"))
	_, dashboard, _ := strings.Cut(compose, "\n  frontend:\n")
	for _, script := range []string{"sign-in-csp.sh", "backend-tls.sh"} {
		read := regexp.MustCompile(`\$\{([A-Z_]+):-`).FindAllStringSubmatch(mustRead(t, root, "frontend", script), -1)
		if len(read) == 0 {
			t.Fatalf("frontend/%s reads no setting: the expression has drifted from the script", script)
		}
		for _, m := range read {
			if !regexp.MustCompile(`(?m)^      ` + m[1] + `: \$\{`).MatchString(dashboard) {
				t.Errorf("docker-compose.yml does not give the dashboard %s, which frontend/%s reads", m[1], script)
			}
		}
	}
}
