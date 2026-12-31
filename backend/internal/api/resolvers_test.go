package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/graphql-go/graphql"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/mcp"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// seededAPI builds an API over a small but complete estate: an internet-exposed load
// balancer reaching an admin role through a container, plus a second app so the
// application-scoping resolvers have something to separate. The analyzer is run once,
// so attackPaths and the posture resolvers answer with real data rather than zeroes -
// an empty graph exercises the resolvers' early returns and nothing else.
func seededAPI(t *testing.T) *API {
	t.Helper()
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatalf("graph manager: %v", err)
	}
	store, err := mgr.For(ctx, "default")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.UpsertNode(ctx, ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge-alb",
		Properties: map[string]any{ontology.PropInternetExposed: true, "app": "payments-api"}}))
	must(store.UpsertNode(ctx, ontology.Node{ID: "svc", Label: ontology.LabelContainer, Name: "payments",
		Properties: map[string]any{"app": "payments-api"}}))
	must(store.UpsertNode(ctx, ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Name: "payments-admin",
		Properties: map[string]any{ontology.PropCrownJewel: true, "app": "payments-api"}}))
	// A second application, entirely disconnected, so app scoping has a negative case.
	must(store.UpsertNode(ctx, ontology.Node{ID: "billing", Label: ontology.LabelContainer, Name: "billing",
		Properties: map[string]any{"app": "billing-api"}}))

	must(store.UpsertEdge(ctx, ontology.Edge{Type: ontology.EdgeExposes, From: "lb", To: "svc", ExploitProbability: 0.9}))
	must(store.UpsertEdge(ctx, ontology.Edge{Type: ontology.EdgeExposes, From: "svc", To: "role", ExploitProbability: 0.8}))

	// Service.Run is the daemon loop, not a single pass, and the single-pass method is
	// unexported. So drive it the way production does - on a tick - and wait for the
	// first pass to land before querying, then stop it so the test leaves nothing running.
	runCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	svc := analyzer.NewService(mgr, 5*time.Millisecond, nil)
	go func() { _ = svc.Run(runCtx) }()

	deadline := time.Now().Add(10 * time.Second)
	for len(svc.Latest(graph.DefaultTenant)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("analyzer produced no attack path for the seeded estate within 10s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return New(mgr, svc, nil)
}

// query executes a GraphQL request and fails the test on any GraphQL error, so a
// resolver that panics or errors cannot be mistaken for one that returned nothing.
func query(t *testing.T, a *API, q string, ctxs ...context.Context) map[string]any {
	t.Helper()
	schema, err := a.Schema()
	if err != nil {
		t.Fatalf("schema: %v", err)
	}
	ctx := viewerCtx()
	if len(ctxs) > 0 {
		ctx = ctxs[0]
	}
	res := graphql.Do(graphql.Params{Schema: schema, RequestString: q, Context: ctx})
	if len(res.Errors) > 0 {
		t.Fatalf("query %q: %v", q, res.Errors)
	}
	m, _ := res.Data.(map[string]any)
	return m
}

func TestAttackPathsResolverReturnsTheRouteAndItsFields(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ attackPaths { id score priority priorityLabel runtimeConfirmed
	    nodes { id name label } steps { from to edgeType probability } } }`)

	paths, _ := data["attackPaths"].([]any)
	if len(paths) == 0 {
		t.Fatal("no attack paths: the seeded internet → crown-jewel route was not found")
	}
	p, _ := paths[0].(map[string]any)
	if p["id"] == "" || p["id"] == nil {
		t.Error("path has no id")
	}
	nodes, _ := p["nodes"].([]any)
	if len(nodes) < 2 {
		t.Fatalf("path has %d nodes, want the full route", len(nodes))
	}
	first, _ := nodes[0].(map[string]any)
	if first["name"] != "edge-alb" {
		t.Errorf("route does not start at the internet-exposed asset: %v", first["name"])
	}
	if steps, _ := p["steps"].([]any); len(steps) == 0 {
		t.Error("path exposes no steps, so the kill chain would render empty")
	}
}

// limit is what keeps a real estate's thousands of paths from being serialized into
// every dashboard poll, so it has to actually bound the result.
func TestAttackPathsRespectsLimit(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ attackPaths(limit: 1) { id } }`)
	if paths, _ := data["attackPaths"].([]any); len(paths) > 1 {
		t.Fatalf("limit: 1 returned %d paths", len(paths))
	}
}

func TestPostureResolverCountsTheEstate(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ posture { nodes edges activePaths criticalPaths suppressedPaths runtimeConfirmed } }`)
	p, _ := data["posture"].(map[string]any)
	if p == nil {
		t.Fatal("posture resolved to nothing")
	}
	if n, _ := p["nodes"].(int); n < 4 {
		t.Errorf("posture reports %v nodes, want the 4 seeded", p["nodes"])
	}
	if ap, _ := p["activePaths"].(int); ap < 1 {
		t.Errorf("posture reports %v active paths, want at least 1", p["activePaths"])
	}

	// The two ends a path needs: an answer of no paths means nothing without them.
	for _, c := range []struct {
		who    string
		ctx    context.Context
		counts int
	}{
		{"the tenant's admin", unscopedAdmin(), 1},
		{"an application with neither", scopedAdmin("billing-api"), 0},
	} {
		p, _ := query(t, a, `{ posture { entryPoints crownJewels } }`, c.ctx)["posture"].(map[string]any)
		if p["entryPoints"] != c.counts || p["crownJewels"] != c.counts {
			t.Errorf("%s: posture counts %v entry points and %v crown jewels, want %d of each", c.who, p["entryPoints"], p["crownJewels"], c.counts)
		}
	}
}

func TestGraphResolverReturnsNodesAndEdges(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ graph { nodes { id name label } edges { from to type } } }`)
	g, _ := data["graph"].(map[string]any)
	nodes, _ := g["nodes"].([]any)
	edges, _ := g["edges"].([]any)
	if len(nodes) != 4 || len(edges) != 2 {
		t.Fatalf("graph returned %d nodes / %d edges, want 4 / 2", len(nodes), len(edges))
	}
}

// The app argument is the dashboard's scope selector: it must narrow the graph to the
// chosen application rather than returning everything.
func TestGraphResolverFiltersByApplication(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ graph(app: "billing-api") { nodes { name } } }`)
	g, _ := data["graph"].(map[string]any)
	nodes, _ := g["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("scoping to billing-api returned %d nodes, want 1", len(nodes))
	}
	n, _ := nodes[0].(map[string]any)
	if n["name"] != "billing" {
		t.Errorf("scoped graph returned %v", n["name"])
	}
}

func TestGraphResolverPaginates(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ graph(limit: 2) { nodes { id } } }`)
	g, _ := data["graph"].(map[string]any)
	if nodes, _ := g["nodes"].([]any); len(nodes) != 2 {
		t.Fatalf("limit: 2 returned %d nodes", len(nodes))
	}
}

func TestApplicationsResolverListsBothApps(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ applications }`)
	apps, _ := data["applications"].([]any)
	if len(apps) != 2 {
		t.Fatalf("applications = %v, want the two seeded", apps)
	}
	if apps[0] != "billing-api" || apps[1] != "payments-api" {
		t.Errorf("applications = %v, want them sorted", apps)
	}
}

// Object-level RBAC through the resolver, not just the helper: a principal restricted
// to billing-api must not see the payments route, which is the whole point of Apps.
func TestAttackPathsAreScopedToThePrincipalsApps(t *testing.T) {
	a := seededAPI(t)
	restricted := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject: "billing-bot", Role: auth.RoleViewer, Tenant: "default", Apps: []string{"billing-api"},
	})
	data := query(t, a, `{ attackPaths { id nodes { name } } }`, restricted)
	if paths, _ := data["attackPaths"].([]any); len(paths) != 0 {
		t.Fatalf("a billing-scoped principal saw %d payments paths", len(paths))
	}

	// And the unrestricted principal still sees it, so the filter is scoping rather
	// than a blanket denial.
	if paths, _ := query(t, a, `{ attackPaths { id } }`)["attackPaths"].([]any); len(paths) == 0 {
		t.Fatal("the unrestricted principal now sees nothing either")
	}
}

func TestRiskSimulationResolverProducesABand(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ riskSimulation { iterations anyCompromiseProbability sensitivityLow sensitivityHigh
	    expectedCompromised crownJewels { name compromiseProbability } } }`)
	r, _ := data["riskSimulation"].(map[string]any)
	if r == nil {
		t.Fatal("riskSimulation resolved to nothing")
	}
	lo, _ := r["sensitivityLow"].(float64)
	hi, _ := r["sensitivityHigh"].(float64)
	if hi < lo {
		t.Errorf("sensitivity band is inverted: %v..%v", lo, hi)
	}
	if jewels, _ := r["crownJewels"].([]any); len(jewels) == 0 {
		t.Error("no crown jewels reported despite one being seeded")
	}
}

func TestRemediationPlanResolverProposesAFix(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ remediationPlan { title kind pathCount coveragePct } }`)
	plan, _ := data["remediationPlan"].([]any)
	if len(plan) == 0 {
		t.Fatal("a reachable crown-jewel route produced no remediation")
	}
	f, _ := plan[0].(map[string]any)
	if f["title"] == "" || f["title"] == nil {
		t.Error("fix has no title")
	}
}

// A fix says what its file misses, on a route and in the plan alike, and nothing when it can be
// applied as it is.
func TestAFixSaysWhatItMisses(t *testing.T) {
	a := seededAPI(t)
	said := func() string {
		data := query(t, a, `{ remediationPlan { complete toFill } attackPaths { remediations { complete toFill } } }`)
		return fmt.Sprint(data["remediationPlan"], data["attackPaths"])
	}
	const missing = "map[complete:false toFill:[the namespace of the pods the labels of the pods]]"
	if got, want := said(), "["+missing+"] [map[remediations:["+missing+"]]]"; got != want {
		t.Errorf("the pods of the route are not known:\n got %s\nwant %s", got, want)
	}

	store, err := a.manager.For(context.Background(), graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertNode(context.Background(), ontology.Node{ID: "svc", Label: ontology.LabelContainer, Name: "payments",
		Properties: map[string]any{"k8s_ns": "shop", "k8s_labels": "app=payments"}}); err != nil {
		t.Fatal(err)
	}
	want, got := "[map[complete:true toFill:[]]] [map[remediations:[map[complete:true toFill:[]]]]]", ""
	for deadline := time.Now().Add(10 * time.Second); got != want; time.Sleep(5 * time.Millisecond) {
		if got = said(); time.Now().After(deadline) {
			t.Fatalf("the cluster says which pods they are:\n got %s\nwant %s", got, want)
		}
	}
}

// A role of a cluster has the label of an account's role. What it is, and the technique of the
// hop out of it, are the cluster's all the same: on a route and in the graph.
func TestARoleOfAClusterIsNotCalledOneOfAnAccount(t *testing.T) {
	a, ctx := seededAPI(t), context.Background()
	store, err := a.manager.For(ctx, graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := graph.ApplyEvent(ctx, store, ontology.Event{Source: "test", ObservedAt: time.Now(),
		Nodes: []ontology.Node{
			{ID: "anyone", Label: ontology.LabelUser, Name: "system:unauthenticated", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "deployer", Label: ontology.LabelIAMRole, Name: "deployer", Properties: map[string]any{"k8s_kind": "ClusterRole"}},
			{ID: "cluster", Label: ontology.LabelIAMRole, Name: "cluster-admin", Properties: map[string]any{"k8s_kind": "ClusterRole", ontology.PropCrownJewel: true}},
			{ID: "ci", Label: ontology.LabelIAMRole, Name: "ci", Properties: map[string]any{ontology.PropInternetExposed: true}},
			{ID: "account", Label: ontology.LabelIAMRole, Name: "account-admin", Properties: map[string]any{ontology.PropCrownJewel: true}}},
		Edges: []ontology.Edge{
			{Type: ontology.EdgeAssumes, From: "anyone", To: "deployer", ExploitProbability: 0.9},
			{Type: ontology.EdgeCanEscalateTo, From: "deployer", To: "cluster", ExploitProbability: 0.6, Properties: map[string]any{ontology.PropK8sEscalation: "pods/exec"}},
			{Type: ontology.EdgeCanEscalateTo, From: "ci", To: "account", ExploitProbability: 0.9, Properties: map[string]any{ontology.PropPrimitives: "iam:PutRolePolicy", ontology.PropUnverified: "nobody read its boundary"}}},
	}); err != nil {
		t.Fatal(err)
	}
	var paths []any
	var data map[string]any
	for deadline := time.Now().Add(10 * time.Second); len(paths) != 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d paths, want 3", len(paths))
		}
		data = query(t, a, `{ attackPaths { nodes { name k8sKind } steps { from edgeType reason unverified attack { id } } } graph { edges { from type attack { id } } } }`)
		paths = data["attackPaths"].([]any)
	}
	kinds, onRoute, inGraph, why := map[string]any{}, map[any]any{}, map[any]any{}, map[any]string{}
	for _, p := range paths {
		for _, n := range p.(map[string]any)["nodes"].([]any) {
			n := n.(map[string]any)
			kinds[n["name"].(string)] = n["k8sKind"]
		}
		for _, s := range p.(map[string]any)["steps"].([]any) {
			s := s.(map[string]any)
			if s["reason"] != nil || s["unverified"] != nil {
				why[s["from"]] = fmt.Sprint(s["reason"], " | ", s["unverified"])
			}
			if s["edgeType"] == string(ontology.EdgeCanEscalateTo) {
				onRoute[s["from"]] = s["attack"].(map[string]any)["id"]
			}
		}
	}
	for _, e := range data["graph"].(map[string]any)["edges"].([]any) {
		if e := e.(map[string]any); e["type"] == string(ontology.EdgeCanEscalateTo) {
			inGraph[e["from"]] = e["attack"].(map[string]any)["id"]
		}
	}
	want := map[any]any{"deployer": "T1098.006", "ci": "T1098.003"}
	if !maps.Equal(onRoute, want) || !maps.Equal(inGraph, want) {
		t.Errorf("techniques on the routes %v, in the graph %v, want %v", onRoute, inGraph, want)
	}
	if want := map[any]string{"deployer": "its rules grant pods/exec, a way to take over other accounts of the cluster | <nil>",
		"ci": "its policies allow a way to become an administrator: iam:PutRolePolicy | nobody read its boundary"}; !maps.Equal(why, want) {
		t.Errorf("the hops say %v, want %v", why, want)
	}
	if kinds["deployer"] != "ClusterRole" || kinds["cluster-admin"] != "ClusterRole" || kinds["ci"] != nil || kinds["account-admin"] != nil {
		t.Errorf("kinds: %v", kinds)
	}
}

// Two clusters, two accounts or two instances can each have one of a name.
func TestAnAssetSaysWhereItIs(t *testing.T) {
	for want, props := range map[string]map[string]any{
		"namespace shop, cluster prod":                  {"k8s_ns": "shop", "k8s_cluster": "prod"},
		"cluster prod, account 123456789012, eu-west-1": {"ecs_cluster": "prod", ontology.PropARN: "arn:aws:ecs:eu-west-1:123456789012:service/prod/web"},
		"i-0a1b, account 123456789012":                  {"instance_id": "i-0a1b", ontology.PropAccount: "123456789012"},
		"account 123456789012":                          {ontology.PropARN: "arn:aws:iam::123456789012:role/web"},
	} {
		if got := placeOf(ontology.Node{Name: "web", Properties: props}); got != want {
			t.Errorf("%v reads %v, want %q", props, got, want)
		}
	}
	if got := placeOf(ontology.Node{Name: "i-0a1b", Properties: map[string]any{"instance_id": "i-0a1b"}}); got != nil {
		t.Errorf("an instance with no name of its own reads %v: its id is its name", got)
	}
}

// whatIf is the resolver behind "what if I cut this edge": it must re-run the analysis
// with the cut applied and report fewer paths, or the feature is decorative.
func TestWhatIfCuttingTheEntryEdgeRemovesThePath(t *testing.T) {
	a := seededAPI(t)
	before := query(t, a, `{ attackPaths { id } }`)
	n0 := len(before["attackPaths"].([]any))

	data := query(t, a, `{ whatIf(cuts: [{from: "edge-alb", to: "payments", type: "EXPOSES"}]) {
	    before { id } after { id } removedEdges riskReduction } }`)
	w, _ := data["whatIf"].(map[string]any)
	if w == nil {
		t.Fatal("whatIf resolved to nothing")
	}
	if re, _ := w["removedEdges"].(int); re < 1 {
		t.Errorf("removedEdges = %v: the named edge was not matched", w["removedEdges"])
	}
	after, _ := w["after"].([]any)
	if len(after) >= n0 {
		t.Fatalf("cutting the entry edge left %d paths (was %d): the cut was not applied", len(after), n0)
	}
}

// Two accounts, a role of one name in each, and a way in to one of them. By name the answer was
// about either one, another from read to read: "no route" for a role that the board shows as
// reached, and a cut that removed nothing. An id always gets the asset it names.
func TestANameThatTwoAssetsHaveIsNotGuessed(t *testing.T) {
	a := estateAPI(t, 1, func(node func(ontology.Node), exposes func(from, to string, p float64)) {
		node(ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "shop-lb", Properties: map[string]any{ontology.PropInternetExposed: true}})
		for _, id := range []string{"role-1", "role-2"} {
			node(ontology.Node{ID: id, Label: ontology.LabelIAMRole, Name: "platform-admin", Properties: map[string]any{ontology.PropCrownJewel: true}})
		}
		exposes("lb", "role-2", 0.9)
	})
	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(q string) string {
		t.Helper()
		res := graphql.Do(graphql.Params{Schema: schema, RequestString: q, Context: viewerCtx()})
		if len(res.Errors) != 1 {
			t.Fatalf("%s: errors %v, want one", q, res.Errors)
		}
		return res.Errors[0].Message
	}
	const which = `2 assets have the name "platform-admin": give the id of the one you mean: role-1, role-2`
	for q, want := range map[string]string{
		`{ kShortestPaths(target: "platform-admin") { id } }`:                                "target: " + which,
		`{ kShortestPaths(target: "role-2", from: "platform-admin") { id } }`:                "from: " + which,
		`{ kShortestPaths(target: "platfrom-admin") { id } }`:                                `target: ` + errNoAsset.Error() + `: "platfrom-admin"`,
		`{ kShortestPaths(target: "role-2", from: "shop-ld") { id } }`:                       `from: ` + errNoAsset.Error() + `: "shop-ld"`,
		`{ whatIf(cuts: [{from: "shop-lb", to: "platform-admin"}]) { removedEdges } }`:       which,
		`{ whatIf(cuts: [{from: "platform-admin", to: "no-such-asset"}]) { removedEdges } }`: which,
	} {
		if got := refused(q); got != want {
			t.Errorf("%s:\n got %s\nwant %s", q, got, want)
		}
	}

	routes := func(target string) int {
		paths, _ := query(t, a, `{ kShortestPaths(target: "`+target+`", from: "shop-lb") { id } }`)["kShortestPaths"].([]any)
		return len(paths)
	}
	if one, two := routes("role-1"), routes("role-2"); one != 0 || two != 1 {
		t.Errorf("by id: %d routes to role-1 and %d to role-2, want 0 and 1", one, two)
	}
	// What is not in the graph is cut out of nothing: a script that asks again once the change
	// is made is told that there is no such relationship, and not that it asked wrongly.
	for to, want := range map[string]int{"role-2": 1, "role-1": 0, "gone": 0} {
		got := query(t, a, `{ whatIf(cuts: [{from: "shop-lb", to: "`+to+`"}]) { removedEdges } }`)["whatIf"].(map[string]any)["removedEdges"]
		if got != want {
			t.Errorf("a cut of shop-lb to %s removed %v edges, want %d", to, got, want)
		}
	}

	// An agent learns the ids where it learns the names.
	tools := mcp.Tools(mcp.NewAPI(recordingEngine(t, a).url, ""))
	out, err := toolNamed(t, tools, "get_posture").Call(context.Background(), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	var posture struct {
		RiskSimulation struct {
			CrownJewels []struct{ ID, Name string }
		}
	}
	if err := json.Unmarshal([]byte(out), &posture); err != nil {
		t.Fatal(err)
	}
	reached := 0
	for _, cj := range posture.RiskSimulation.CrownJewels {
		out, err := toolNamed(t, tools, "routes_to_target").Call(context.Background(), map[string]any{"target": cj.ID})
		if err != nil {
			t.Fatalf("routes to %s (%q): %v", cj.Name, cj.ID, err)
		}
		reached += strings.Count(out, `"probability"`)
	}
	if len(posture.RiskSimulation.CrownJewels) != 2 || reached != 1 {
		t.Errorf("get_posture gives %+v, and %d of their ids have a route, want 2 and 1", posture.RiskSimulation.CrownJewels, reached)
	}
	if _, err := toolNamed(t, tools, "routes_to_target").Call(context.Background(), map[string]any{"target": "platform-admin"}); err == nil || !strings.Contains(err.Error(), "role-1, role-2") {
		t.Errorf("routes_to_target by a name that two assets have: %v, want an error with both ids", err)
	}
}

func TestCalibrationResolverIsWellFormedWithoutVerdicts(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{ calibration { hasData verdict samples brier ece bins { low high count } } }`)
	c, _ := data["calibration"].(map[string]any)
	if c == nil {
		t.Fatal("calibration resolved to nothing")
	}
	if c["hasData"] != false {
		t.Errorf("hasData = %v with no verdicts recorded", c["hasData"])
	}
	if c["verdict"] != "insufficient-data" {
		t.Errorf("verdict = %v, want insufficient-data - a score you cannot check must not claim one", c["verdict"])
	}
	if bins, _ := c["bins"].([]any); len(bins) == 0 {
		t.Error("no reliability bins returned, so the diagram would have nothing to draw")
	}
}

// A graph that violates an invariant reports it through the API: every asset that does, or the
// first of each invariant, for a page that would not show thousands, with how many there are.
func TestInvariantViolationsResolverAnswers(t *testing.T) {
	a := estateAPI(t, 1, func(node func(ontology.Node), exposes func(from, to string, p float64)) {
		node(ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Properties: map[string]any{ontology.PropInternetExposed: true}})
		node(ontology.Node{ID: "role", Label: ontology.LabelIAMRole, Properties: map[string]any{ontology.PropCrownJewel: true}})
		exposes("lb", "role", 0.9)
		for _, image := range []string{"a:1", "b:1", "c:1"} {
			node(ontology.Node{ID: image, Label: ontology.LabelImage, Properties: map[string]any{ontology.PropSigned: false}})
			exposes("lb", image, 0.9)
		}
	})
	const role, image = "no-internet-to-sensitive-asset CRITICAL 1: [lb role]", "no-internet-to-unsigned-image HIGH 3: [lb "
	for args, want := range map[string][]string{
		"":           {role, image + "a:1]", image + "b:1]", image + "c:1]"},
		"(limit: 2)": {role, image + "a:1]", image + "b:1]"},
	} {
		var got []string
		for _, r := range query(t, a, `{ invariantViolations`+args+` { invariantId severity total nodes { id } } }`)["invariantViolations"].([]any) {
			v := r.(map[string]any)
			var ids []any
			for _, n := range v["nodes"].([]any) {
				ids = append(ids, n.(map[string]any)["id"])
			}
			got = append(got, fmt.Sprintf("%v %v %v: %v", v["invariantId"], v["severity"], v["total"], ids))
		}
		if !slices.Equal(got, want) {
			t.Errorf("invariantViolations%s:\ngot  %q\nwant %q", args, got, want)
		}
	}
	if n := query(t, a, `{ posture { policyViolations } }`)["posture"].(map[string]any)["policyViolations"]; n != 4 {
		t.Errorf("the posture counts %v violations, want 4", n)
	}
}

// A malformed query must come back as a GraphQL error, not a panic that takes the
// process with it - the endpoint is reachable by anything that can reach the API.
func TestUnknownFieldIsAnErrorNotAPanic(t *testing.T) {
	a := seededAPI(t)
	schema, err := a.Schema()
	if err != nil {
		t.Fatal(err)
	}
	res := graphql.Do(graphql.Params{Schema: schema, RequestString: `{ noSuchField }`, Context: viewerCtx()})
	if len(res.Errors) == 0 {
		t.Fatal("an unknown field produced no error")
	}
	if !strings.Contains(res.Errors[0].Message, "noSuchField") {
		t.Errorf("error does not name the offending field: %v", res.Errors[0])
	}
}

// The whole response has to survive JSON encoding: the resolvers return internal types,
// and one that cannot marshal would break the endpoint only in production.
func TestTheFullDashboardQueryMarshalsToJSON(t *testing.T) {
	a := seededAPI(t)
	data := query(t, a, `{
	    posture { nodes edges activePaths }
	    attackPaths(limit: 5) { id score nodes { name } }
	    remediationPlan { title }
	    riskSimulation { anyCompromiseProbability }
	    calibration { verdict }
	    applications
	}`)
	if _, err := json.Marshal(data); err != nil {
		t.Fatalf("the dashboard's own query does not marshal: %v", err)
	}
}
