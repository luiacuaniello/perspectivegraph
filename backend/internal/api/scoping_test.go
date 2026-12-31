package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/analyzer"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/search"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// B1: an app-scoped principal only sees the graph (and, by the same funnel, the
// paths/exports/search) for its allowed applications.
func TestAppScopingFiltersSnapshot(t *testing.T) {
	a, _ := testAPI(t)
	ctx := context.Background()
	store, err := a.manager.For(ctx, auth.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	// Two independent apps: payments (lb-pay → pay-db) and web (lb-web → web-db).
	nodes := []ontology.Node{
		{ID: "lb-pay", Label: ontology.LabelLoadBalancer, Name: "alb-pay", Properties: map[string]any{ontology.PropRepoSlug: "payments"}},
		{ID: "pay-db", Label: ontology.LabelDatabase, Name: "payments-db", Properties: map[string]any{ontology.PropRepoSlug: "payments"}},
		{ID: "lb-web", Label: ontology.LabelLoadBalancer, Name: "alb-web", Properties: map[string]any{"app": "web"}},
		{ID: "web-db", Label: ontology.LabelDatabase, Name: "web-db", Properties: map[string]any{"app": "web"}},
	}
	for _, n := range nodes {
		if err := store.UpsertNode(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []ontology.Edge{
		{Type: ontology.EdgeExposes, From: "lb-pay", To: "pay-db", ExploitProbability: 0.9},
		{Type: ontology.EdgeExposes, From: "lb-web", To: "web-db", ExploitProbability: 0.9},
	} {
		if err := store.UpsertEdge(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	// Unscoped principal sees both apps' 4 nodes.
	full, err := a.snapshot(auth.WithPrincipal(ctx, auth.Principal{Tenant: auth.DefaultTenant}))
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Nodes) != 4 {
		t.Fatalf("unscoped snapshot = %d nodes, want 4", len(full.Nodes))
	}

	// Scoped to "payments" → only the 2 payments nodes; the web app is invisible.
	scoped, err := a.snapshot(auth.WithPrincipal(ctx, auth.Principal{Tenant: auth.DefaultTenant, Apps: []string{"payments"}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(scoped.Nodes) != 2 {
		t.Fatalf("payments-scoped snapshot = %d nodes, want 2", len(scoped.Nodes))
	}
	for _, n := range scoped.Nodes {
		if n.ID == "lb-web" || n.ID == "web-db" {
			t.Errorf("scoped snapshot leaked a web-app node: %s", n.ID)
		}
	}
}

// The index is only added to: a pod that was replaced stays in it, and it has the assets of
// every application. A search answers with what is in the caller's graph, and it looks behind
// the others for it: a reader whose own asset is the fifty-first match has a match.
func TestASearchFindsWhatIsInTheGraph(t *testing.T) {
	a := seededAPI(t)
	index := enabledSearch{}
	for i := range 50 {
		index.hits = append(index.hits, search.Hit{ID: fmt.Sprintf("payments-gone-%d", i)}, search.Hit{ID: "billing"})
	}
	index.hits = append(index.hits, search.Hit{ID: "svc"}, search.Hit{ID: "role"}, search.Hit{ID: "gone"})
	a.search = index

	for _, tc := range []struct {
		who  context.Context
		size int
		want string
	}{
		{scopedViewer("payments-api"), 25, "[svc role]"},
		{scopedViewer("payments-api"), 1, "[svc]"},
		{unscopedAdmin(), 3, "[billing billing billing]"},
		{unscopedAdmin(), 60, "[" + strings.Repeat("billing ", 50) + "svc role]"},
	} {
		hits, err := a.view(tc.who).find("payments", tc.size)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, h := range hits {
			ids = append(ids, h.ID)
		}
		if got := fmt.Sprint(ids); got != tc.want {
			t.Errorf("%d hits asked: %s, want %s", tc.size, got, tc.want)
		}
	}
}

func TestPathMatchesAnyApp(t *testing.T) {
	path := analyzer.AttackPath{Nodes: []ontology.Node{
		{ID: "x", Properties: map[string]any{ontology.PropRepoSlug: "payments"}},
		{ID: "y", Properties: map[string]any{"app": "shared"}},
	}}
	if !pathMatchesAnyApp(path, []string{"web", "payments"}) {
		t.Error("path touching payments should match the allowlist")
	}
	if pathMatchesAnyApp(path, []string{"billing"}) {
		t.Error("path not touching billing should not match")
	}
	// Empty allowlist is handled by callers (unrestricted), not here.
}
