package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/action"
	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/leader"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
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

// notLeading says that another replica leads, and tells the test that it was asked.
type notLeading chan string

func (n notLeading) IsLeader(context.Context) bool {
	n <- "who leads"
	return false
}

// What waits for the forge can outlast the replica's hold on the tenant. So the sinks ask the
// analyzer before they post, and post nothing where another replica speaks for the tenant.
func TestTheForgeSinksAskWhetherTheTenantIsStillHeld(t *testing.T) {
	asked := make(notLeading, 8)
	forge := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		asked <- r.Method + " " + r.URL.Path
	}))
	defer forge.Close()
	cfg := config.Config{PRAttribution: "commit", GitHubToken: "t", GitHubAPIURL: forge.URL, RepoAllowlist: []string{"acme/*"}}
	sinks, _, _, err := newSinks(cfg)
	if err != nil {
		t.Fatal(err)
	}
	analyzerOf(t, cfg, nil, sinks, notify.Noop{}, asked)
	stamp := map[string]any{ontology.PropRepoSlug: "acme/web", ontology.PropCommitSHA: "deadbeef", ontology.PropPRNumber: 7}
	sinks.OnCriticalPaths(t.Context(), "default", []analyzer.AttackPath{{ID: "ap-1", Nodes: []ontology.Node{
		{ID: "lb", Properties: stamp}, {ID: "db", Properties: map[string]any{ontology.PropCrownJewel: true}},
	}}})
	for range 2 { // the comment and the status
		if got := <-asked; got != "who leads" {
			t.Errorf("%s, though the tenant is another replica's", got)
		}
	}
}

// away leads, but not between two times.
type away struct{ from, to time.Time }

func (a away) IsLeader(context.Context) bool {
	return time.Now().Before(a.from) || time.Now().After(a.to)
}

// handed counts the passes that the sinks get.
type handed chan struct{}

func (h handed) OnCriticalPaths(context.Context, string, []analyzer.AttackPath) { h <- struct{}{} }

// The forge does not answer, and when it is asked again this replica does not lead. What it had to
// say is dropped, so the sinks get it once more when it leads again, though nothing was written.
func TestWhatTheForgeSinksDropIsHandedOverAgain(t *testing.T) {
	forge := httptest.NewServer(nil)
	forge.Close()
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		cfg := config.Config{AnalyzerInterval: time.Minute, PRAttribution: "commit", GitHubToken: "t", GitHubAPIURL: forge.URL, RepoAllowlist: []string{"acme/*"}}
		sinks, _, _, err := newSinks(cfg)
		if err != nil {
			t.Fatal(err)
		}
		manager, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
		if err != nil {
			t.Fatal(err)
		}
		store, err := manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		way(t, store, "web", time.Now())
		if err := store.UpsertNode(ctx, ontology.Node{ID: "lb-web", Label: ontology.LabelLoadBalancer, Properties: map[string]any{
			ontology.PropRepoSlug: "acme/web", ontology.PropCommitSHA: "deadbeef", ontology.PropPRNumber: 7}}); err != nil {
			t.Fatal(err)
		}
		passes := make(handed, 32)
		svc, _, _ := analyzerOf(t, cfg, manager, append(sinks, passes), notify.Noop{},
			away{time.Now().Add(30 * time.Second), time.Now().Add(90 * time.Second)})
		done := make(chan struct{})
		go func() { defer close(done); _ = svc.Run(ctx) }()
		defer func() { stop(); <-done }()
		time.Sleep(10*time.Minute + time.Second)
		synctest.Wait()
		if n := len(passes); n != 2 {
			t.Errorf("the sinks got %d passes in ten minutes, want the first and the one that hands over what was dropped", n)
		}
	})
}

// told takes the alerts, and keeps the routes that each says are new.
type told chan string

func (told) Enabled() bool { return true }
func (t told) Notify(_ context.Context, ev notify.DriftEvent) error {
	for _, p := range ev.Appeared {
		t <- p.Route
	}
	return nil
}

// What people decide reaches the analysis. Of the ways between two assets the list has the likeliest.
// Where that one is suppressed, or a verdict refutes it, the list has the next one too; and the
// alert names no suppressed route.
func TestAnAlertDoesNotNameASuppressedRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		cfg := config.Config{AnalyzerInterval: time.Minute}
		manager, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
		if err != nil {
			t.Fatal(err)
		}
		store, err := manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		alerts := make(told, 8)
		svc, suppressions, verdicts := analyzerOf(t, cfg, manager, nil, alerts, leader.AlwaysLeader{})
		done := make(chan struct{})
		go func() { defer close(done); _ = svc.Run(ctx) }()
		defer func() { stop(); <-done }()

		time.Sleep(90 * time.Second) // a pass with no route yet
		for _, app := range []string{"blog", "shop", "wiki"} {
			way(t, store, app, time.Now())
			if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "cloudnet", ObservedAt: time.Now(),
				Nodes: []ontology.Node{{ID: "pod-" + app, Name: "pod-" + app, Label: ontology.LabelContainer}},
				Edges: []ontology.Edge{
					{Type: ontology.EdgeExposes, From: "lb-" + app, To: "pod-" + app, ExploitProbability: 0.5},
					{Type: ontology.EdgeConnectsTo, From: "pod-" + app, To: "db-" + app, ExploitProbability: 0.5}},
			}); err != nil {
				t.Fatal(err)
			}
		}
		snap, err := store.Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range analyzer.FindCriticalPaths(snap) {
			switch p.Source().Name {
			case "lb-blog":
				_, err = verdicts.Put(ctx, validation.Record{PathID: p.ID, Tenant: graph.DefaultTenant, Outcome: validation.Refuted, Source: "bas"})
			case "lb-shop":
				_, err = suppressions.Put(ctx, suppress.Record{PathID: p.ID, Tenant: graph.DefaultTenant, Reason: suppress.ReasonAcceptRisk, Owner: "ana"})
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		var listed, named []string
		for _, p := range svc.Latest(graph.DefaultTenant) {
			listed = append(listed, p.Route())
		}
		for len(alerts) > 0 {
			named = append(named, <-alerts)
		}
		slices.Sort(listed)
		want := []string{"lb-blog → db-blog", "lb-blog → pod-blog → db-blog", "lb-shop → db-shop", "lb-shop → pod-shop → db-shop", "lb-wiki → db-wiki"}
		if !slices.Equal(listed, want) {
			t.Errorf("listed %q\nwant   %q", listed, want)
		}
		if !slices.Contains(named, "lb-wiki → db-wiki") || slices.Contains(named, "lb-shop → db-shop") {
			t.Errorf("told of %q, want the route that nobody has decided on, and not the suppressed one", named)
		}
	})
}

// The address of a chat or of a tracker is a credential, and that of the search index can hold one.
func TestTheStartLogsNoCredentialOfAReceiver(t *testing.T) {
	logged := captureLog(t)
	if _, _, _, err := openGovernanceStores(config.Config{TicketWebhookURL: "https://hooks.example.com/t/s3cret"}, nil, nil); err != nil {
		t.Fatal(err)
	}
	newIndexer("https://writer:s3cret@search.example.com:9200")
	if s := logged.String(); strings.Contains(s, "s3cret") || !strings.Contains(s, "TICKET_WEBHOOK_URL") || !strings.Contains(s, "search.example.com:9200") {
		t.Errorf("the log:\n%s", s)
	}

	// Also of an address with a mistake in it, which is when somebody else gets to read the log.
	for address, want := range map[string]string{
		"writer:s3cret@search.example.com:9200":            "OPENSEARCH_URL cannot be read as an address",
		"https://writer:s3cret@search.example.com:92x0":    "OPENSEARCH_URL cannot be read as an address",
		"https://writer:12/s3cret@search.example.com:9200": "url=https://writer:12\n",
	} {
		logged.Reset()
		newIndexer(address)
		if s := logged.String(); !strings.Contains(s, want) || strings.Contains(s, "s3cret") {
			t.Errorf("%s: the start says\n%s", address, s)
		}
	}
}

// Nor does a command repeat an address that it cannot read: what it prints is kept in the log of a
// CI job. It says for which request the address was, as a gate is given two.
func TestNoCommandRepeatsAnAddressItCannotRead(t *testing.T) {
	t.Setenv("INGEST_HMAC_SECRET", "")
	t.Setenv("INGEST_HMAC_SECRET_FILE", "")
	for address, want := range map[string]string{
		"bot:s3cret@engine.example.com:8081":         "does not begin with http",
		"https://bot:s3cret@engine.example.com:80x1": "invalid port",
	} {
		o := serverOpts{api: address, ingest: address, source: "sarif", client: http.DefaultClient}
		_, impact := postImpact(o)
		_, sent := postGateReport(o)
		_, _, asked := apiRequest(http.DefaultClient, http.MethodGet, address+"/validations", "", nil)
		for request, err := range map[string]error{
			"POST /ingest/trivy: ": runIngest([]string{"-url", address, "trivy", report(t, "{}")}, nil, io.Discard),
			"POST /gate/impact: ":  impact,
			"POST /ingest/sarif: ": sent,
			"":                     asked,
		} {
			if err == nil || !strings.HasPrefix(err.Error(), request) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("given %s: %v, want it to begin with %q and to say %q, without the password", address, err, request, want)
			}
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

// AI_RATE_PER_MIN=10 is ten questions a minute, not two. A summary and two questions met the
// limit on the third.
func TestAMinutesAIAllowanceMayBeSpentAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for perMin, atOnce := range map[float64]int{10: 10, 0.5: 1} {
			_, _, limiter := newLimiters(config.Config{AIRatePerMin: perMin}, nil)
			h := limiter.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			served := 0
			for range atOnce + 1 {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ai/summary", nil))
				if rec.Code == http.StatusOK {
					served++
				}
			}
			if served != atOnce {
				t.Errorf("AI_RATE_PER_MIN=%v served %d calls in a row, want %d", perMin, served, atOnce)
			}
		}
	})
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
