package graph_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The graph's version lives in the database, so every replica reads the same one. It moves
// with a write that changes what an analysis reads, and with a prune or a sweep that
// removes something - not with a write that puts back what is already there, nor with one
// that only moves last_seen. A last_seen younger than the stamp refresh is not rewritten at
// all; an older one is, without moving the version.
func assertAGEWritesKeepTheVersion(t *testing.T, store *age.Store) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	version := func() int64 {
		t.Helper()
		v, err := store.GraphVersion(ctx)
		must(err)
		return v
	}
	stamp := func(id string) int64 {
		t.Helper()
		snap, err := store.Snapshot(ctx)
		must(err)
		n, ok := snap.NodeByID()[id]
		if !ok {
			t.Fatalf("node %s is not in the graph", id)
		}
		f, _ := n.Properties[ontology.PropLastSeen].(float64)
		return int64(f)
	}
	store.SetStampRefresh(time.Hour)
	defer store.SetStampRefresh(0)

	now := time.Now().Unix()
	host := func(id string, seen int64, region string) ontology.Node {
		return ontology.Node{ID: id, Label: ontology.LabelVirtualMachine, Name: id,
			Properties: map[string]any{"region": region, ontology.PropLastSeen: seen}}
	}
	edge := func(p float64, seen int64) ontology.Edge {
		return ontology.Edge{Type: ontology.EdgeConnectsTo, From: "ver-a", To: "ver-b", ExploitProbability: p,
			Properties: map[string]any{ontology.PropLastSeen: seen}}
	}
	moved := func(what string, before int64, want bool) int64 {
		t.Helper()
		after := version()
		if (after != before) != want {
			t.Errorf("%s: version %d -> %d, want it moved=%v", what, before, after, want)
		}
		return after
	}

	v := version()
	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-a", now, "eu"), host("ver-b", now, "eu")}, []ontology.Edge{edge(0.5, now)}))
	v = moved("two new nodes and an edge", v, true)
	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-a", now, "eu"), host("ver-b", now, "eu")}, []ontology.Edge{edge(0.5, now)}))
	v = moved("the same write again", v, false)

	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-a", now+60, "eu")}, nil))
	v = moved("a stamp a minute newer", v, false)
	if got := stamp("ver-a"); got != now {
		t.Errorf("a stamp younger than the refresh was rewritten: last_seen %d, want %d", got, now)
	}
	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-a", now+7200, "eu")}, nil))
	v = moved("a stamp two hours newer", v, false)
	if got := stamp("ver-a"); got != now+7200 {
		t.Errorf("a stamp older than the refresh was not rewritten: last_seen %d, want %d", got, now+7200)
	}

	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-a", now+7200, "us")}, nil))
	v = moved("a property changed", v, true)
	must(store.UpsertBatch(ctx, nil, []ontology.Edge{edge(0.5, now+60)}))
	v = moved("an edge restamped within the refresh", v, false)
	must(store.UpsertBatch(ctx, nil, []ontology.Edge{edge(0.6, now)}))
	v = moved("an edge's probability changed", v, true)
	must(store.UpsertBatch(ctx, []ontology.Node{{ID: "ver-a", Label: ontology.LabelVirtualMachine,
		Properties: map[string]any{"region": nil}}}, nil))
	v = moved("a property removed", v, true)

	// A prune that removes nothing leaves it; one that removes something moves it.
	stats, err := store.Prune(ctx, time.Unix(1000, 0))
	must(err)
	if stats.Nodes+stats.Edges != 0 {
		t.Fatalf("a prune of what predates 1970 removed %+v", stats)
	}
	v = moved("a prune that removed nothing", v, false)
	must(store.UpsertBatch(ctx, []ontology.Node{host("ver-old", 500, "eu")}, nil))
	v = moved("a stale node written", v, true)
	stats, err = store.Prune(ctx, time.Unix(1000, 0))
	must(err)
	if stats.Nodes != 1 {
		t.Fatalf("the prune removed %+v, want the one stale node", stats)
	}
	moved("a prune that removed a node", v, true)
}

// An edge parked by a version that never created its type's table lands when its ends
// come, with no edge of that type in the write: the write creates the table itself.
func assertAParkedEdgeLandsWithoutItsTable(t *testing.T, store *age.Store, conn *sql.Conn, graphName string) {
	t.Helper()
	ctx := context.Background()
	var exists bool
	if err := conn.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`,
		fmt.Sprintf(`%q.%q`, graphName, string(ontology.EdgeMitigates))).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatalf("%s already has a table: the test needs an edge type the graph has never seen", ontology.EdgeMitigates)
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf(`INSERT INTO %q._pg_pending_edges (edge_type, from_id, to_id, p, props)
		VALUES ($1, 'pk-control', 'pk-vuln', 0.7, '{"why": "patched"}')`, graphName), string(ontology.EdgeMitigates)); err != nil {
		t.Fatalf("park an edge by hand: %v", err)
	}
	if err := store.UpsertBatch(ctx, []ontology.Node{
		{ID: "pk-control", Label: ontology.LabelVirtualMachine}, {ID: "pk-vuln", Label: ontology.LabelCVE}}, nil); err != nil {
		t.Fatalf("the write that brings the parked edge's ends failed: %v", err)
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range snap.Edges {
		if e.Type == ontology.EdgeMitigates && e.From == "pk-control" && e.To == "pk-vuln" {
			if e.ExploitProbability != 0.7 || e.Properties["why"] != "patched" {
				t.Errorf("the parked edge landed as %+v", e)
			}
			return
		}
	}
	t.Error("the parked edge did not land")
}
