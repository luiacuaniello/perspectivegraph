package graph_test

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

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
