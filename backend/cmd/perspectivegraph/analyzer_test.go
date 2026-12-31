package main

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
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
	"github.com/luiacuaniello/perspectivegraph/internal/history"
	"github.com/luiacuaniello/perspectivegraph/internal/notify"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type theLeader struct{}

func (theLeader) IsLeader(context.Context) bool { return true }

// analyzerOf builds the analyzer the engine starts with cfg, and gives the stores that hold what
// people decide.
func analyzerOf(t *testing.T, cfg config.Config, mgr *graph.Manager, sinks action.MultiSink, notifier notify.Notifier, elector analyzer.Leader) (*analyzer.Service, suppress.Suppressions, validation.Verdicts) {
	t.Helper()
	suppressions, _, verdicts, err := openGovernanceStores(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	past, err := history.New("")
	if err != nil {
		t.Fatal(err)
	}
	return newAnalyzer(t.Context(), cfg, mgr, sinks, notifier, elector, past, nil, suppressions, verdicts), suppressions, verdicts
}

// startAnalyzer runs the analyzer the engine starts with cfg, over a graph in memory. It is
// for a synctest bubble, where a pass is over after a tick and a Wait.
func startAnalyzer(t *testing.T, cfg config.Config) (*analyzer.Service, graph.Store) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	store, err := mgr.For(ctx, graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	cfg.AnalyzerInterval = 30 * time.Second
	svc, _, _ := analyzerOf(t, cfg, mgr, nil, notify.Noop{}, theLeader{})
	done := make(chan struct{})
	go func() { defer close(done); _ = svc.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })
	return svc, store
}

// way writes an entry that reaches a sensitive asset, as a source that observed them at seen
// reports it.
func way(t *testing.T, store graph.Store, name string, seen time.Time) {
	t.Helper()
	if err := graph.ApplyEvent(context.Background(), store, ontology.Event{Source: "cloudnet", ObservedAt: seen,
		Nodes: []ontology.Node{
			{ID: "lb-" + name, Label: ontology.LabelLoadBalancer, Name: "lb-" + name, Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "db-" + name, Label: ontology.LabelDatabase, Name: "db-" + name, Properties: map[string]any{ontology.PropCrownJewel: true}}},
		Edges: []ontology.Edge{{Type: ontology.EdgeExposes, From: "lb-" + name, To: "db-" + name, ExploitProbability: 0.9}},
	}); err != nil {
		t.Fatal(err)
	}
}

// A route is listed at the first pass after it reached the graph, whenever its source saw it. A
// large report reaches the graph in parts that all carry the time the report was made, and a
// pass can run between two of them: with ANALYZER_INCREMENTAL the next one read only what was
// observed after that pass, and the second part's routes were not listed for ten minutes. The
// setting is read as off, and the log says so.
func TestAPassReadsWhatArrivedLate(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, incremental := range []bool{false, true} {
		logged.Reset()
		synctest.Test(t, func(t *testing.T) {
			svc, store := startAnalyzer(t, config.Config{AnalyzerIncremental: incremental})
			made := time.Now()
			time.Sleep(10 * time.Second)
			way(t, store, "a", made)
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := len(svc.Latest(graph.DefaultTenant)); got != 1 {
				t.Fatalf("%d routes listed after the first part of the report, want 1", got)
			}
			way(t, store, "b", made)
			time.Sleep(time.Minute)
			synctest.Wait()
			if got := len(svc.Latest(graph.DefaultTenant)); got != 2 {
				t.Errorf("ANALYZER_INCREMENTAL=%v: %d routes listed a minute after the second part, want 2", incremental, got)
			}
		})
		if warned := strings.Contains(logged.String(), "ANALYZER_INCREMENTAL is ignored"); warned != incremental {
			t.Errorf("ANALYZER_INCREMENTAL=%v: warned %v that it is ignored", incremental, warned)
		}
	}
}

// The routes somebody has decided on are those under a suppression in force and those whose
// latest verdict refutes them. A suppression that ended, a verdict that a later one replaced
// and those of another tenant are no decisions.
func TestTheDecisionsTheAnalyzerIsGiven(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		suppressions, err := suppress.New("")
		if err != nil {
			t.Fatal(err)
		}
		verdicts, err := validation.New("")
		if err != nil {
			t.Fatal(err)
		}
		inAnHour := time.Now().Add(time.Hour)
		for _, r := range []suppress.Record{
			{PathID: "suppressed", Tenant: "acme"},
			{PathID: "suppressed-an-hour", Tenant: "acme", ExpiresAt: &inAnHour},
			{PathID: "suppressed-elsewhere", Tenant: "globex"},
		} {
			r.Reason, r.Owner = suppress.ReasonAcceptRisk, "ana"
			if _, err := suppressions.Put(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		for _, r := range []validation.Record{
			{PathID: "refuted", Outcome: validation.Refuted},
			{PathID: "refuted-then-walked", Outcome: validation.Refuted},
			{PathID: "refuted-then-walked", Outcome: validation.Confirmed},
			// The store keeps a verdict on the asset beside one on the route. Whether the asset
			// was reached, by whatever route, decides nothing about this one.
			{PathID: "refuted-then-reached", Outcome: validation.Refuted},
			{PathID: "refuted-then-reached", Outcome: validation.Confirmed, Scope: validation.ScopeTarget},
			{PathID: "asset-not-reached", Outcome: validation.Refuted, Scope: validation.ScopeTarget},
			{PathID: "partly-walked", Outcome: validation.Partial},
			{Outcome: validation.Missed, Route: "a route the engine did not list"},
		} {
			r.Tenant, r.Source = "acme", "bas"
			if _, err := verdicts.Put(ctx, r); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
		}
		read := decidedRoutes(suppressions, verdicts)
		check := func(when string, want ...string) {
			t.Helper()
			got, err := read(ctx, "acme")
			if ids := slices.Sorted(maps.Keys(got)); err != nil || !slices.Equal(ids, want) {
				t.Errorf("%s: decided %q (%v), want %q", when, ids, err, want)
			}
		}
		check("now", "refuted", "refuted-then-reached", "suppressed", "suppressed-an-hour")
		time.Sleep(time.Hour)
		check("an hour later", "refuted", "refuted-then-reached", "suppressed")
	})
}
