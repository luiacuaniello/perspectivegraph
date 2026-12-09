package relational

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// PostgreSQL cuts a longer name short without an error, so two tenants whose names differ
// only past the cut would share one graph: such a name is refused.
func TestNewRefusesANamePostgreSQLWouldCutShort(t *testing.T) {
	if _, err := New(nil, strings.Repeat("a", MaxSchemaLen)); err != nil {
		t.Errorf("a %d-character name: %v", MaxSchemaLen, err)
	}
	if _, err := New(nil, strings.Repeat("a", MaxSchemaLen+1)); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("a %d-character name: %v, want it refused", MaxSchemaLen+1, err)
	}
}

// schemaExists reports whether the schema is there at all.
func schemaExists(t *testing.T, db *sql.DB, schema string) bool {
	t.Helper()
	var name sql.NullString
	if err := db.QueryRow(`SELECT to_regnamespace($1)::text`, schema).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name.Valid
}

// A graph holds something to lose once it has a node: a schema that is not there, or one
// whose tables are empty, holds nothing.
func TestHolds(t *testing.T) {
	s, db := graphIn(t, "relational_test_holds")
	ctx := context.Background()
	for _, tc := range []struct {
		schema string
		want   bool
	}{{"relational_test_holds_nothing_here", false}, {s.Name(), false}} {
		if got, err := Holds(ctx, db, tc.schema); err != nil || got != tc.want {
			t.Errorf("Holds(%s) = %v, %v, want %v", tc.schema, got, err, tc.want)
		}
	}
	if err := s.UpsertBatch(ctx, []ontology.Node{{ID: "n1", Label: ontology.LabelContainer}}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := Holds(ctx, db, s.Name()); err != nil || !got {
		t.Errorf("Holds after a write = %v, %v, want true", got, err)
	}
	if _, err := Holds(ctx, db, "not a schema"); err == nil {
		t.Error("Holds took a name it cannot write into a statement")
	}
}

func loadSample(nodes int) graph.Dump {
	// An hour ago, not a fixed date: an edge parked longer than graph.PendingEdgeTTL is swept
	// before its endpoint can land it, so a date in the past turned this test red a week
	// after it was written.
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Add(time.Microsecond)
	d := graph.Dump{
		Provenance: true, Version: 41, RemovalEpoch: 6,
		Edges: []ontology.Edge{
			{From: "n0", To: "n1", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.5, Properties: map[string]any{ontology.PropLastSeen: int64(10), "port": float64(443)}},
			{From: "n1", To: "n2", Type: ontology.EdgeHosts, ExploitProbability: 0.25},
		},
		Parked: []graph.ParkedEdge{{
			Edge:     ontology.Edge{From: "n0", To: "ghost", Type: ontology.EdgeHosts, ExploitProbability: 0.2, Properties: map[string]any{ontology.PropLastSeen: float64(9)}},
			ParkedAt: at,
		}},
		Origins: []graph.OriginRecord{
			{Kind: "n", A: "n0", Source: "aws", Scope: "acct", Seen: at},
			{Kind: "e", A: string(ontology.EdgeHosts), B: "n0", C: "ghost", Source: "aws", Scope: "acct", Seen: at},
		},
	}
	for i := range nodes {
		d.Nodes = append(d.Nodes, ontology.Node{ID: fmt.Sprintf("n%d", i), Label: ontology.LabelVirtualMachine, Name: fmt.Sprintf("vm %d", i),
			Properties: map[string]any{ontology.PropLastSeen: int64(i), "tags": []any{"a"}}})
	}
	return d
}

// A Load writes every row as it was dumped - more than one statement holds - and hands
// what it wrote, read back, to check before it commits; its counters move past the dump's.
func TestLoadWritesTheWholeGraph(t *testing.T) {
	s, db := graphIn(t, "relational_test_load")
	ctx := context.Background()
	d := loadSample(loadChunk + 1)
	var back graph.Dump
	if err := s.Load(ctx, d, func(got graph.Dump) error { back = got; return nil }, true); err != nil {
		t.Fatal(err)
	}
	if len(back.Nodes) != loadChunk+1 || len(back.Edges) != 2 || len(back.Parked) != 1 || len(back.Origins) != 2 {
		t.Fatalf("read back %d nodes, %d edges, %d parked, %d origins, want %d, 2, 1, 2",
			len(back.Nodes), len(back.Edges), len(back.Parked), len(back.Origins), loadChunk+1)
	}
	if back.Version != 42 || back.RemovalEpoch != 7 {
		t.Errorf("version %d, removal epoch %d, want one past the dump's: 42, 7", back.Version, back.RemovalEpoch)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := snap.NodeByID()["n7"]
	if len(snap.Nodes) != loadChunk+1 || n.Name != "vm 7" || n.Properties[ontology.PropLastSeen] != int64(7) {
		t.Errorf("snapshot has %d nodes, n7 = %+v", len(snap.Nodes), n)
	}
	if v, err := s.GraphVersion(ctx); err != nil || v != 42 {
		t.Errorf("GraphVersion = %d, %v, want 42", v, err)
	}
	if held, err := Holds(ctx, db, s.Name()); err != nil || !held {
		t.Errorf("Holds after a load = %v, %v", held, err)
	}

	// The parked edge waits as it was parked: the node it waits for lands it.
	if err := s.UpsertBatch(ctx, []ontology.Node{{ID: "ghost", Label: ontology.LabelContainer}}, nil); err != nil {
		t.Fatal(err)
	}
	if snap, err = s.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	landed := false
	for _, e := range snap.Edges {
		landed = landed || (e.From == "n0" && e.To == "ghost" && e.ExploitProbability == 0.2)
	}
	if !landed {
		t.Error("the loaded parked edge did not land when its endpoint did")
	}
}

// A graph that holds anything is never loaded into: a copy goes into an empty one only.
func TestLoadRefusesAGraphThatHoldsOne(t *testing.T) {
	s, _ := graphIn(t, "relational_test_load_full")
	ctx := context.Background()
	if err := s.UpsertBatch(ctx, []ontology.Node{{ID: "mine", Label: ontology.LabelBucket}}, nil); err != nil {
		t.Fatal(err)
	}
	err := s.Load(ctx, loadSample(2), func(graph.Dump) error { return nil }, true)
	if err == nil || !strings.Contains(err.Error(), "already holds a graph") {
		t.Fatalf("Load = %v, want it refused", err)
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].ID != "mine" {
		t.Errorf("the graph was changed: %+v", snap.Nodes)
	}
}

// A Load not asked to commit, or whose check fails, leaves nothing behind - not even the
// schema it created.
func TestALoadThatDoesNotCommitLeavesNothing(t *testing.T) {
	_, db := graphIn(t, "relational_test_load_dry") // for the pool; the schema below is another
	const schema = "relational_test_load_none"
	drop := func() { _, _ = db.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`) }
	drop()
	t.Cleanup(drop)
	s, err := New(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	checked := false
	if err := s.Load(ctx, loadSample(3), func(got graph.Dump) error { checked = len(got.Nodes) == 3; return nil }, false); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !checked {
		t.Error("the dry run never handed what it wrote to check")
	}
	if schemaExists(t, db, schema) {
		t.Error("a dry run left the schema behind")
	}

	refused := errors.New("refused")
	if err := s.Load(ctx, loadSample(3), func(graph.Dump) error { return refused }, true); !errors.Is(err, refused) {
		t.Fatalf("Load = %v, want the check's error", err)
	}
	if schemaExists(t, db, schema) {
		t.Error("a load whose check failed left the schema behind")
	}
}
