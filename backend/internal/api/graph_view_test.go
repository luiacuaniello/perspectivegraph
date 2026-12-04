package api

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func graphIDs(t *testing.T, g map[string]any) []string {
	t.Helper()
	nodes, _ := g["nodes"].([]any)
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.(map[string]any)["id"].(string))
	}
	return out
}

// total is how many nodes the scope holds, whatever page of them came back: a client that
// got fewer knows it got part of the graph.
func TestGraphSaysHowManyNodesThereAre(t *testing.T) {
	a := seededAPI(t)
	g := query(t, a, `{ graph(limit: 2) { nodes { id } total } }`)["graph"].(map[string]any)
	if ids := graphIDs(t, g); len(ids) != 2 || g["total"] != 4 {
		t.Fatalf("limit 2 of 4 nodes returned %v with total %v", ids, g["total"])
	}
	g = query(t, a, `{ graph(app: "billing-api") { nodes { id } total } }`)["graph"].(map[string]any)
	if g["total"] != 1 {
		t.Errorf("total counts the nodes in the application's scope, got %v", g["total"])
	}
}

// A graph query returns at most MaxGraphNodes nodes, asked for a limit or not: the whole
// of a real estate as one answer is a large allocation for a picture nobody can read.
func TestGraphIsCappedWithoutALimit(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	store, err := mgr.For(ctx, "default")
	if err != nil {
		t.Fatal(err)
	}
	nodes := make([]ontology.Node, MaxGraphNodes+5)
	for i := range nodes {
		nodes[i] = ontology.Node{ID: fmt.Sprintf("n%05d", i), Label: ontology.LabelContainer, Name: "c"}
	}
	if err := store.UpsertBatch(ctx, nodes, nil); err != nil {
		t.Fatal(err)
	}
	a := New(mgr, analyzer.NewService(mgr, 0, nil), nil)
	for _, q := range []string{`{ graph { nodes { id } total } }`, fmt.Sprintf(`{ graph(limit: %d) { nodes { id } total } }`, MaxGraphNodes*2)} {
		g := query(t, a, q)["graph"].(map[string]any)
		if n := len(graphIDs(t, g)); n != MaxGraphNodes || g["total"] != MaxGraphNodes+5 {
			t.Fatalf("%s returned %d nodes with total %v, want %d of %d", q, n, g["total"], MaxGraphNodes, MaxGraphNodes+5)
		}
	}
}

// around is a route in context, the dashboard's graph: the nodes named, always, then their
// neighbours by id up to the limit, and only the edges between the nodes returned.
func TestGraphAroundIsARouteInContext(t *testing.T) {
	a := seededAPI(t) // lb -> svc -> role, and billing on its own

	g := query(t, a, `{ graph(around: ["svc"]) { nodes { id } edges { from to } total } }`)["graph"].(map[string]any)
	if ids := graphIDs(t, g); !reflect.DeepEqual(ids, []string{"svc", "lb", "role"}) || g["total"] != 4 {
		t.Fatalf("around svc = %v (total %v), want svc then its neighbours lb, role", ids, g["total"])
	}
	if edges, _ := g["edges"].([]any); len(edges) != 2 {
		t.Errorf("around svc returned %d edges, want the 2 between the nodes returned", len(edges))
	}

	g = query(t, a, `{ graph(around: ["svc"], limit: 2) { nodes { id } edges { from to } } }`)["graph"].(map[string]any)
	if ids := graphIDs(t, g); !reflect.DeepEqual(ids, []string{"svc", "lb"}) {
		t.Fatalf("around svc, limit 2 = %v, want svc and its first neighbour by id", ids)
	}
	if edges, _ := g["edges"].([]any); len(edges) != 1 {
		t.Errorf("an edge to a node not returned came back: %v", edges)
	}

	// The route is never cut out of its own context, whatever the limit.
	g = query(t, a, `{ graph(around: ["role", "svc", "lb"], limit: 1) { nodes { id } } }`)["graph"].(map[string]any)
	if ids := graphIDs(t, g); !reflect.DeepEqual(ids, []string{"role", "svc", "lb"}) {
		t.Fatalf("around a 3-node route, limit 1 = %v, want the whole route in its order", ids)
	}

	// A name the graph does not hold adds nothing.
	g = query(t, a, `{ graph(around: ["billing", "nope"]) { nodes { id } } }`)["graph"].(map[string]any)
	if ids := graphIDs(t, g); !reflect.DeepEqual(ids, []string{"billing"}) {
		t.Fatalf("around billing and an unknown name = %v, want billing alone", ids)
	}
}

// For a caller limited to some applications, around names nodes only in them: naming
// another application's node returns nothing, not the node and its neighbours.
func TestGraphAroundStaysInTheCallersApplications(t *testing.T) {
	a := seededAPI(t)
	billing := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject: "billing-ci", Role: auth.RoleViewer, Tenant: auth.DefaultTenant, Apps: []string{"billing-api"}})
	g := query(t, a, `{ graph(around: ["svc"]) { nodes { id } edges { from } total } }`, billing)["graph"].(map[string]any)
	if ids := graphIDs(t, g); len(ids) != 0 || g["total"] != 1 {
		t.Fatalf("a billing-api caller asked around payments' svc and got %v (total %v)", ids, g["total"])
	}
}
