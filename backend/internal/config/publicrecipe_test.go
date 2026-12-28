package config

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/clientip"
)

// The published compose recipe is the one deployment with a proxy ALWAYS in front of the
// backend - the dashboard's nginx - so it trusts that proxy by default. Without it the
// per-IP controls key on nginx and become global, which is what
// api.TestAPublishedInstanceKeepsVisitorsApartBehindItsProxy pins. The single-VM recipe
// puts Caddy in front of that nginx and in front of the ingest server, so it needs the
// same default for the same reason.
//
// The default is only right if it covers the networks Docker really hands a compose project
// and stays narrow enough that a peer on the internet is never believed.
func TestPublishedRecipeTrustsTheDashboardProxy(t *testing.T) {
	for _, recipe := range []string{"docker-compose.public.yml", "docker-compose.vm.yml"} {
		t.Run(recipe, func(t *testing.T) { checkRecipeTrustsItsProxies(t, recipe) })
	}
}

func checkRecipeTrustsItsProxies(t *testing.T, recipe string) {
	src := mustRead(t, repoRoot(t), recipe)
	m := regexp.MustCompile(`(?m)^\s+TRUSTED_PROXY_CIDRS:\s*\$\{TRUSTED_PROXY_CIDRS:-([^}]+)\}`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("%s must set TRUSTED_PROXY_CIDRS with a default: every request reaches the backend through a proxy", recipe)
	}
	ips, err := clientip.New(strings.Split(m[1], ","))
	if err != nil {
		t.Fatalf("the recipe's default does not parse: %v", err)
	}

	// docker0 is 172.17.0.0/16; compose networks take the next /16s, up to 172.31.
	for _, network := range []string{"172.17", "172.18", "172.24", "172.31"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = network + ".0.5:40000"
		// A forged entry first, then the real client as the host's TLS proxy wrote it, then
		// the hop nginx appended.
		r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.9, "+network+".0.1")
		if got := ips.Of(r); got != "203.0.113.9" {
			t.Errorf("behind nginx on %s.0.0/16 the key is %q, want the real client 203.0.113.9", network, got)
		}
	}

	direct := httptest.NewRequest(http.MethodGet, "/", nil)
	direct.RemoteAddr = "203.0.113.50:40000"
	direct.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := ips.Of(direct); got != "203.0.113.50" {
		t.Errorf("a peer on the internet had its header believed (key %q): the default is too wide", got)
	}
}

// The stack always has its database, but not always at once: after a reboot Docker starts both
// containers together, and on a first start the image answers on its socket before it listens.
// A backend that went on without the database then would keep an empty graph in memory until
// somebody restarted it, and answer that it is healthy.
func TestTheComposeStackNeverGoesOnWithoutItsDatabase(t *testing.T) {
	root := repoRoot(t)
	compose := mustRead(t, root, "docker-compose.yml")
	if !regexp.MustCompile(`(?m)^\s+GRAPH_STRICT: \$\{GRAPH_STRICT:-true\}$`).MatchString(compose) {
		t.Error("docker-compose.yml does not turn GRAPH_STRICT on")
	}
	if !strings.Contains(compose, `"pg_isready -h 127.0.0.1 `) {
		t.Error("the database's health check does not ask over TCP, which is how the backend connects")
	}
	if !strings.Contains(mustRead(t, root, "deploy", "helm", "perspectivegraph", "templates", "postgres.yaml"), `["pg_isready", "-h", "127.0.0.1", `) {
		t.Error("the chart's readiness probe does not ask the database over TCP either")
	}
	if !regexp.MustCompile(`(?m)^GRAPH_STRICT=$`).MatchString(mustRead(t, root, ".env.example")) {
		t.Error(".env.example gives GRAPH_STRICT a value, so a copy of it overrides docker-compose.yml's")
	}
}

// Docker keeps all a container ever logged unless it is told otherwise, and on one machine the
// logs share the disk with the database and its dumps. A service that is added has to say so too.
func TestTheSingleVMRecipeLimitsEveryLog(t *testing.T) {
	root := repoRoot(t)
	// services maps each service of a compose file to its lines.
	services := func(file string) map[string]string {
		_, src, _ := strings.Cut(mustRead(t, root, file), "\nservices:\n")
		src = regexp.MustCompile(`(?ms)^[a-z].*`).ReplaceAllString(src, "") // the next top-level key
		blocks := map[string]string{}
		starts := regexp.MustCompile(`(?m)^  ([a-z-]+):$`).FindAllStringSubmatchIndex(src, -1)
		for i, s := range starts {
			end := len(src)
			if i+1 < len(starts) {
				end = starts[i+1][0]
			}
			blocks[src[s[2]:s[3]]] = src[s[1]:end]
		}
		return blocks
	}
	vm := services("docker-compose.vm.yml")
	for name := range services("docker-compose.yml") {
		if _, ok := vm[name]; !ok {
			vm[name] = ""
		}
	}
	delete(vm, "gov-init") // runs once, and writes nothing
	delete(vm, "keycloak") // the identity provider of the demo
	if len(vm) < 6 {
		t.Fatalf("found only %d services: this test no longer reads the compose files", len(vm))
	}
	for name, block := range vm {
		if !strings.Contains(block, "\n    logging: *logging\n") {
			t.Errorf("docker-compose.vm.yml sets no limit for what %s logs", name)
		}
	}
	if !strings.Contains(mustRead(t, root, "docker-compose.vm.yml"),
		"\nx-logging: &logging\n  driver: json-file\n  options:\n    max-size: 10m\n    max-file: \"5\"\n") {
		t.Error("docker-compose.vm.yml no longer keeps five files of 10 MB for each container: the manual says that it does")
	}
}

// Filled in and otherwise as it is written, the production template has to start: on the
// stack's own database, which has no TLS, and without a certificate, which only the operator
// can mount. And it must not offer a setting that docker-compose.yml fixes for its own
// containers: Compose drops the value without a word.
func TestTheProductionExampleStartsAsItIsWritten(t *testing.T) {
	root := repoRoot(t)
	prod := mustRead(t, root, ".env.production.example")
	set := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^([A-Z0-9_]+)=(.*)$`).FindAllStringSubmatch(prod, -1) {
		set[m[1]] = m[2]
	}
	if set["POSTGRES_DSN"] == "" && set["POSTGRES_SSLMODE"] != "disable" {
		t.Errorf("the template asks the bundled database for sslmode=%s, and it has no TLS: the backend stops at its start",
			set["POSTGRES_SSLMODE"])
	}
	if set["TLS_CERT_FILE"]+set["TLS_KEY_FILE"] != "" {
		t.Error("the template names a certificate that nothing mounts: the backend stops at its start")
	}

	_, backend, _ := strings.Cut(mustRead(t, root, "docker-compose.yml"), "\n  backend:\n")
	backend, _, _ = strings.Cut(backend, "\n  frontend:\n")
	fixed := regexp.MustCompile(`(?m)^      ([A-Z0-9_]+): "?[^$"\s]+"?$`).FindAllStringSubmatch(backend, -1)
	if len(fixed) == 0 {
		t.Fatal("docker-compose.yml fixes no setting of the backend: this test no longer reads it")
	}
	_, compose, _ := strings.Cut(mustRead(t, root, "docs", "manual", "configuration.md"), "| Docker Compose |")
	compose, _, _ = strings.Cut(compose, "\n")
	for _, m := range fixed {
		if regexp.MustCompile(`(?m)^#?\s*` + m[1] + `=`).MatchString(prod) {
			t.Errorf(".env.production.example offers %s, which docker-compose.yml fixes: the value never reaches the backend", m[1])
		}
		if !strings.Contains(compose, "`"+m[1]+"`") {
			t.Errorf("docs/manual/configuration.md does not say that docker-compose.yml sets %s itself", m[1])
		}
	}
}
