package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/kevholdout"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/internal/validation"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// countingIntel gives every CVE asked about the same EPSS, and counts the holdout's passes.
type countingIntel struct{ passes int }

func (c *countingIntel) Enabled() bool { return true }
func (c *countingIntel) Scores(_ context.Context, cves []string) map[string]threatintel.Intel {
	c.passes++
	out := make(map[string]threatintel.Intel, len(cves))
	for _, cve := range cves {
		out[cve] = threatintel.Intel{EPSS: 0.2, EPSSRead: true, KEVRead: true}
	}
	return out
}

type noVerdicts struct{}

func (noVerdicts) Put(_ context.Context, r validation.Record) (validation.Record, error) {
	return r, nil
}

// A tenant's KEV holdout runs on the replica that holds the tenant, once a period: a replica
// leaves alone a tenant it does not hold, runs one it comes to hold at its next look rather
// than a day later, and does not run one again within the period.
func TestTheKEVHoldoutRunsWhereItsTenantIsHeld(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"acme", "globex"} {
		store, err := mgr.For(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.UpsertNode(ctx, ontology.Node{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2024-0001"}); err != nil {
			t.Fatal(err)
		}
	}
	intel := &countingIntel{}
	holdout, err := kevholdout.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	runner := kevholdout.NewRunner(intel, holdout, noVerdicts{}, kevholdout.DefaultWindow, nil)
	held := map[string]bool{"acme": true}
	holds := func(_ context.Context, tenant string) bool { return held[tenant] }
	last := map[string]time.Time{}
	sealedFor := func() []string {
		var tenants []string
		for _, s := range holdout.Pending() {
			tenants = append(tenants, s.Tenant)
		}
		slices.Sort(tenants)
		return tenants
	}

	kevHoldoutRound(ctx, runner, mgr, holds, last, time.Hour)
	if got := sealedFor(); !slices.Equal(got, []string{"acme"}) || intel.passes != 1 {
		t.Fatalf("holding acme alone: forecasts sealed for %v in %d passes, want acme's in 1", got, intel.passes)
	}

	held["globex"] = true
	kevHoldoutRound(ctx, runner, mgr, holds, last, time.Hour)
	if got := sealedFor(); !slices.Equal(got, []string{"acme", "globex"}) || intel.passes != 2 {
		t.Fatalf("after taking globex: forecasts for %v in %d passes, want globex's added in one more pass", got, intel.passes)
	}

	last["acme"] = last["acme"].Add(-time.Hour) // a period on, for acme alone
	kevHoldoutRound(ctx, runner, mgr, holds, last, time.Hour)
	if intel.passes != 3 {
		t.Fatalf("%d passes, want one more: acme's, a period after its last", intel.passes)
	}
}
