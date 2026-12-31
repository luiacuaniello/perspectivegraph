package api

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/remediation"
	"github.com/luiacuaniello/perspectivegraph/internal/suppress"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The plan names a change for each open route and says what the change leaves open. The
// likeliest route from an entry to a sensitive asset is the one that is listed, so a change
// that closes it can leave as many open as before: the next route is listed in its place.
func TestThePlanSaysWhatItsChangesLeaveOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		a, st := newAPI(t)
		store, err := a.manager.For(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		entry := map[string]any{ontology.PropInternetExposed: true}
		if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "cloudnet", ObservedAt: time.Now(),
			Nodes: []ontology.Node{
				{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: entry},
				{ID: "web", Label: ontology.LabelContainer, Name: "web"},
				{ID: "vpn", Label: ontology.LabelContainer, Name: "vpn"},
				{ID: "old", Label: ontology.LabelContainer, Name: "old"},
				{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}},
				{ID: "shop-lb", Label: ontology.LabelLoadBalancer, Name: "shop-edge", Properties: entry},
				{ID: "shop", Label: ontology.LabelContainer, Name: "shop", Properties: map[string]any{"app": "shop"}},
				{ID: "db", Label: ontology.LabelDatabase, Name: "orders", Properties: map[string]any{ontology.PropCrownJewel: true}}},
			Edges: []ontology.Edge{
				{Type: ontology.EdgeExposes, From: "lb", To: "web", ExploitProbability: 0.9},
				{Type: ontology.EdgeExposes, From: "lb", To: "vpn", ExploitProbability: 0.5},
				{Type: ontology.EdgeExposes, From: "lb", To: "old", ExploitProbability: 0.2},
				{Type: ontology.EdgeAssumes, From: "web", To: "role", ExploitProbability: 0.9},
				{Type: ontology.EdgeAssumes, From: "vpn", To: "role", ExploitProbability: 0.9},
				{Type: ontology.EdgeAssumes, From: "old", To: "role", ExploitProbability: 0.9},
				{Type: ontology.EdgeExposes, From: "shop-lb", To: "shop", ExploitProbability: 0.6},
				{Type: ontology.EdgeHasPermission, From: "shop", To: "db", ExploitProbability: 0.6}},
		}); err != nil {
			t.Fatal(err)
		}
		a.analyzer.WithDecisions(func(ctx context.Context, tenant string) (map[string]bool, error) {
			decided := map[string]bool{}
			active, err := st.ActiveSet(ctx, tenant)
			for id := range active {
				decided[id] = true
			}
			return decided, err
		})
		done := make(chan struct{})
		go func() { defer close(done); _ = a.analyzer.Run(ctx) }()
		defer func() { stop(); <-done }()

		plan := func(args string, as ...context.Context) string {
			t.Helper()
			time.Sleep(2 * time.Second) // a pass runs every second
			synctest.Wait()
			got := query(t, a, `{ posture { activePaths } remediationPlan`+args+` { title openAfter verification { verified pathsBefore pathsAfter } } }`, as...)
			s := fmt.Sprintf("open %v", got["posture"].(map[string]any)["activePaths"])
			for _, f := range got["remediationPlan"].([]any) {
				f := f.(map[string]any)
				s += fmt.Sprintf(", %v: %v left %v", f["title"], f["openAfter"], f["verification"])
			}
			return s
		}
		web := "Deny ingress to web"
		shop := "Deny ingress to shop"

		// Without web the way in through vpn is open, and is listed. Without shop nothing is.
		if got, want := plan(""), "open 2, "+web+": 2 left map[pathsAfter:2 pathsBefore:2 verified:false], "+
			shop+": 1 left map[pathsAfter:1 pathsBefore:2 verified:true]"; got != want {
			t.Errorf("the plan:\n got %s\nwant %s", got, want)
		}
		// The plan of one application counts every open route, the figure posture gives.
		if got, want := plan(`(app: "shop")`), "open 2, "+shop+": 1 left map[pathsAfter:1 pathsBefore:2 verified:true]"; got != want {
			t.Errorf("the plan of one application:\n got %s\nwant %s", got, want)
		}
		// They are kept for the pass: a page that asks again has them, with nothing to spend.
		spent := &computeScope{deadline: time.Now().Add(time.Minute), memo: map[string]any{}}
		if got, want := fmt.Sprint(query(t, a, `{ remediationPlan(app: "shop") { openAfter } }`, context.WithValue(viewerCtx(), computeCtxKey{}, spent))),
			"map[remediationPlan:[map[openAfter:1]]]"; got != want {
			t.Errorf("the same plan, asked for again: %s, want %s", got, want)
		}
		// A caller limited to it counts what it may see.
		if got, want := plan("", scopedAdmin("shop")), "open 1, "+shop+": 0 left map[pathsAfter:0 pathsBefore:1 verified:true]"; got != want {
			t.Errorf("the plan a limited caller gets:\n got %s\nwant %s", got, want)
		}

		// The team decides to live with web's route. The plan has no change for it, and has one
		// for the route that is listed in its place - behind which there is one more.
		var id string
		for _, p := range a.analyzer.Latest(graph.DefaultTenant) {
			if p.Nodes[1].ID == "web" {
				id = p.ID
			}
		}
		if _, err := st.Put(ctx, suppress.Record{PathID: id, Tenant: graph.DefaultTenant, Reason: suppress.ReasonAcceptRisk, Owner: "ana"}); err != nil {
			t.Fatal(err)
		}
		vpn := "Deny ingress to vpn"
		if got, want := plan(""), "open 2, "+vpn+": 2 left map[pathsAfter:3 pathsBefore:3 verified:false], "+
			shop+": 1 left map[pathsAfter:2 pathsBefore:3 verified:true]"; got != want {
			t.Errorf("with web's route suppressed:\n got %s\nwant %s", got, want)
		}
		// A what-if lists the same routes the board does, before the cut and after it.
		got := query(t, a, `{ whatIf(cuts: [{from: "shop-lb", to: "shop"}]) { before { id } after { id } } }`)["whatIf"].(map[string]any)
		if before, after := len(got["before"].([]any)), len(got["after"].([]any)); before != 3 || after != 2 {
			t.Errorf("a what-if that closes shop's route: %d paths before and %d after, want 3 and 2", before, after)
		}
	})
}

// onLog calls itself for each line that is logged.
type onLog func()

func (f onLog) Write(line []byte) (int, error) { f(); return len(line), nil }

// A search whose time ends in the middle gives a list that is short, and does not say so. Its
// count is not taken: it is kept for whoever asks next, and would tell them of a better plan.
func TestASearchThatEndsIsNotCounted(t *testing.T) {
	a, _ := newAPI(t)
	store, err := a.manager.For(context.Background(), graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	// Many ways to one role, each of them decided on: the search goes from one to the next, says
	// in the log that it stops at its bound, and then gives its list.
	ev := ontology.Event{ObservedAt: time.Now(), Nodes: []ontology.Node{
		{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge", Properties: map[string]any{ontology.PropInternetExposed: true}},
		{ID: "role", Label: ontology.LabelIAMRole, Name: "admin", Properties: map[string]any{ontology.PropCrownJewel: true}}}}
	for i := range 40 {
		id := fmt.Sprintf("web-%d", i)
		ev.Nodes = append(ev.Nodes, ontology.Node{ID: id, Label: ontology.LabelContainer, Name: id})
		ev.Edges = append(ev.Edges, ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: id, ExploitProbability: 0.9},
			ontology.Edge{Type: ontology.EdgeAssumes, From: id, To: "role", ExploitProbability: 0.8})
	}
	if err := graph.ApplyEvent(context.Background(), store, ev); err != nil {
		t.Fatal(err)
	}
	routes, err := analyzer.KShortestPaths(context.Background(), graph.Snapshot{Nodes: ev.Nodes, Edges: ev.Edges}, "lb", "role", 40)
	if err != nil || len(routes) != 40 {
		t.Fatalf("%d routes, %v", len(routes), err)
	}
	decided := map[string]bool{}
	for _, r := range routes {
		decided[r.ID] = true
	}
	a.analyzer.WithDecisions(func(context.Context, string) (map[string]bool, error) { return decided, nil })

	ctx, end := context.WithCancel(viewerCtx())
	defer end()
	was := slog.Default()
	defer slog.SetDefault(was)
	slog.SetDefault(slog.New(slog.NewTextHandler(onLog(end), nil)))
	plan := []remediation.Fix{{}} // one change, that closes nothing
	if left := a.view(ctx).openAfter(plan, nil); len(left) != 0 || ctx.Err() == nil {
		t.Errorf("the time ended in the search (%v), and %v routes are counted", ctx.Err(), left)
	}
	if left := a.view(viewerCtx()).openAfter(plan, nil); len(left) != 1 || left[0] == 0 {
		t.Errorf("with time enough: %v", left)
	}
}

// Each count is a search of the whole graph. So they are made for the first ten changes, once
// for a pass, and are null - not an error, which would take the page down with them - when
// there is nothing left to spend on them.
func TestWhatThePlanLeavesOpenIsBounded(t *testing.T) {
	a := wideAPI(t, 12)
	ask := func(budget int) string {
		t.Helper()
		scope := &computeScope{remaining: budget, deadline: time.Now().Add(time.Minute), memo: map[string]any{}}
		got := query(t, a, `{ remediationPlan { openAfter } again: remediationPlan { openAfter } }`, context.WithValue(viewerCtx(), computeCtxKey{}, scope))
		s := ""
		for _, f := range got["remediationPlan"].([]any) {
			s += fmt.Sprint(f.(map[string]any)["openAfter"], " ")
		}
		if again := fmt.Sprint(got["again"]); again != fmt.Sprint(got["remediationPlan"]) {
			t.Errorf("the same plan twice in a request: %s and %v", again, got["remediationPlan"])
		}
		return s + fmt.Sprint("for ", budget-scope.remaining)
	}
	none := "<nil> <nil> <nil> <nil> <nil> <nil> <nil> <nil> <nil> <nil> <nil> <nil> "
	if got, want := ask(0), none+"for 0"; got != want {
		t.Errorf("with nothing to spend:\n got %s\nwant %s", got, want)
	}
	ten := "11 10 9 8 7 6 5 4 3 2 <nil> <nil> "
	if got, want := ask(5), ten+"for 1"; got != want {
		t.Errorf("the first request:\n got %s\nwant %s", got, want)
	}
}
