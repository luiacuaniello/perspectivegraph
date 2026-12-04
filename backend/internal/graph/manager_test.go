package graph_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
)

// Open makes the tenants it names exist now - the analyzer analyses them and the API
// serves their graph - in the spelling every store keys a tenant by.
func TestManagerOpenMakesTheTenantsExist(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.Lookup("acme"); ok {
		t.Fatal("a tenant exists before anything opened it")
	}
	if err := mgr.Open(ctx, "Acme", "globex", "acme"); err != nil {
		t.Fatal(err)
	}
	if _, ok := mgr.Lookup("acme"); !ok {
		t.Fatal("an opened tenant is not there")
	}
	if got, want := mgr.Tenants(), []string{"acme", graph.DefaultTenant, "globex"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("tenants = %v, want %v", got, want)
	}
}

// A tenant that cannot be opened stops startup, named: serving it as an empty graph
// would read as "no attack paths".
func TestManagerOpenNamesTheTenantThatFailed(t *testing.T) {
	ctx := context.Background()
	broken := errors.New("no such database")
	mgr, err := graph.NewManager(ctx, func(_ context.Context, tenant string) (graph.Store, error) {
		if tenant == "globex" {
			return nil, broken
		}
		return memory.New(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.Open(ctx, "acme", "Globex")
	if !errors.Is(err, broken) || err.Error() != `tenant "globex": no such database` {
		t.Fatalf("want the failing tenant named, got %v", err)
	}
}
