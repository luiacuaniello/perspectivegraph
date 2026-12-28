package main

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/normalization"
	"github.com/luiacuaniello/perspectivegraph/internal/threatintel"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// kevToday lists every CVE it is asked about, unless it is down.
type kevToday struct {
	down  bool
	asked int
}

func (*kevToday) Enabled() bool { return true }
func (k *kevToday) Scores(_ context.Context, cves []string) map[string]threatintel.Intel {
	k.asked++
	out := map[string]threatintel.Intel{}
	for _, c := range cves {
		out[c] = threatintel.Intel{KEV: !k.down, KEVRead: !k.down, EPSSRead: true}
	}
	return out
}

// The CVEs of a graph are looked up again on the replica that holds its tenant, once a
// period - and within the hour when a feed could not be read.
func TestTheGraphsCVEsAreLookedUpAgain(t *testing.T) {
	ctx := context.Background()
	mgr, err := graph.NewManager(ctx, func(context.Context, string) (graph.Store, error) { return memory.New(), nil })
	if err != nil {
		t.Fatal(err)
	}
	stores := map[string]*graph.VersionedStore{}
	for _, tenant := range []string{"acme", "globex"} {
		if stores[tenant], err = mgr.For(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		if err := stores[tenant].UpsertNode(ctx, ontology.Node{ID: "cve", Label: ontology.LabelCVE, Name: "CVE-2024-0001"}); err != nil {
			t.Fatal(err)
		}
	}
	exploited := func(tenant string) bool {
		t.Helper()
		snap, err := stores[tenant].Snapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return snap.NodeByID()["cve"].Bool(ontology.PropKEV)
	}
	feed := &kevToday{down: true}
	n := normalization.New(mgr).WithThreatIntel(feed)
	next := map[string]time.Time{}
	round := func(what string, asked int, acme bool, wait time.Duration) {
		t.Helper()
		began := time.Now()
		intelRound(ctx, n, mgr, func(_ context.Context, tenant string) bool { return tenant == "acme" }, next)
		if feed.asked != asked || exploited("acme") != acme {
			t.Fatalf("%s: feeds asked %d times, CVE exploited %v; want %d and %v", what, feed.asked, exploited("acme"), asked, acme)
		}
		if due := next["acme"]; due.Before(began.Add(wait)) || due.After(time.Now().Add(wait)) {
			t.Errorf("%s: due again in %s, want %s", what, time.Until(due), wait)
		}
	}

	round("a feed down", 1, false, intelRetry)
	next["acme"] = time.Now()
	feed.down = false
	round("the feed back", 2, true, threatintel.TTL)
	due := next["acme"]
	intelRound(ctx, n, mgr, func(_ context.Context, tenant string) bool { return tenant == "acme" }, next)
	if feed.asked != 2 || next["acme"] != due {
		t.Errorf("asked again within the period: %d times", feed.asked)
	}
	if exploited("globex") || !next["globex"].IsZero() {
		t.Error("a tenant another replica holds was refreshed here")
	}
}
