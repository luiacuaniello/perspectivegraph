package graphcopy_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/graphcopy"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// stores opens an empty AGE graph and the schema its copy goes into, both dropped when the
// test ends. It skips when there is no PostgreSQL with AGE.
func stores(t *testing.T, name string) (*age.Store, *relational.Store, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	// AGE's catalog functions are session-scoped: one connection for the setup.
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Skipf("postgres connection: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(ctx, `LOAD 'age'`); err != nil {
		t.Logf("LOAD 'age' denied (%v) - continuing, as a managed server would", err)
	}
	for _, q := range []string{
		`CREATE EXTENSION IF NOT EXISTS age`,
		`SET search_path = ag_catalog, "$user", public`,
		fmt.Sprintf(`SELECT drop_graph('%[1]s', true) WHERE EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = '%[1]s')`, name),
		fmt.Sprintf(`SELECT create_graph('%s')`, name),
	} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Skipf("AGE not available (%s): %v", q, err)
		}
	}
	t.Cleanup(func() {
		_, _ = conn.ExecContext(context.Background(), fmt.Sprintf(`SELECT drop_graph('%s', true)`, name))
	})
	from, err := age.Open(ctx, dsn, name)
	if err != nil {
		t.Fatalf("open the AGE graph: %v", err)
	}
	t.Cleanup(func() { _ = from.Close() })

	schema := "tables_" + name
	drop := func() { _, _ = db.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) }
	drop()
	t.Cleanup(drop)
	to, err := relational.New(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	return from, to, db
}

func schemaExists(t *testing.T, db *sql.DB, schema string) bool {
	t.Helper()
	var name sql.NullString
	if err := db.QueryRow(`SELECT to_regnamespace($1)::text`, schema).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name.Valid
}

// state is what a reader of the AGE graph sees: its snapshot, version and removal epoch.
func state(t *testing.T, s *age.Store) (graph.Snapshot, int64, int64) {
	t.Helper()
	ctx := context.Background()
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.GraphVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.RemovalEpoch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap, v, e
}

func vm(id, name string, label ontology.Label, seen int64, kv ...any) ontology.Node {
	p := map[string]any{ontology.PropLastSeen: seen}
	for i := 0; i+1 < len(kv); i += 2 {
		p[kv[i].(string)] = kv[i+1]
	}
	return ontology.Node{ID: id, Label: label, Name: name, Properties: p}
}

// A graph written through the AGE store - a node under two labels, an edge between their
// copies, a parked edge, two sources' provenance - comes across whole: one node per id, one
// edge per step, the parked edge still waiting, and who asserted what. The AGE graph is not
// touched, a dry run leaves nothing, and a graph that holds one is not copied into.
func TestCopyCarriesAnAGEGraphIntoTables(t *testing.T) {
	from, to, db := stores(t, "graphcopy_test")
	ctx := context.Background()
	t0 := time.Now().Add(-time.Hour)
	if err := from.UpsertBatchFrom(ctx, graph.Origin{Source: "aws", Scope: "acct-1", Seen: t0},
		[]ontology.Node{
			vm("vm-1", "web", ontology.LabelVirtualMachine, 100, "zone", "a"),
			vm("role-1", "app", ontology.LabelIAMRole, 100),
			vm("db-1", "orders", ontology.LabelDatabase, 100),
		},
		[]ontology.Edge{
			{From: "vm-1", To: "role-1", Type: ontology.EdgeAssumes, ExploitProbability: 0.9, Properties: map[string]any{ontology.PropLastSeen: int64(100)}},
			{From: "role-1", To: "db-1", Type: ontology.EdgeHasPermission, ExploitProbability: 0.8, Properties: map[string]any{ontology.PropLastSeen: int64(100)}},
			{From: "vm-1", To: "bucket-9", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.3, Properties: map[string]any{ontology.PropLastSeen: int64(100)}},
		}); err != nil {
		t.Fatal(err)
	}
	// Another source writes vm-1 under another label: AGE keeps a second vertex, and an
	// edge from vm-1 now leaves both.
	if err := from.UpsertBatchFrom(ctx, graph.Origin{Source: "k8s", Seen: t0},
		[]ontology.Node{vm("vm-1", "", ontology.LabelContainer, 200, "image", "nginx")},
		[]ontology.Edge{{From: "vm-1", To: "db-1", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.5, Properties: map[string]any{ontology.PropLastSeen: int64(200)}}},
	); err != nil {
		t.Fatal(err)
	}
	beforeSnap, beforeVersion, beforeEpoch := state(t, from)

	res, err := graphcopy.Copy(ctx, from, to, false)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if res.Committed || res.Nodes != 3 || res.MergedNodes != 1 || res.Edges != 3 || res.MergedEdges != 1 || res.Parked != 1 || res.Legacy {
		t.Errorf("dry run = %+v, want 3 nodes (1 merged), 3 edges (1 merged), 1 parked, nothing kept", res)
	}
	if schemaExists(t, db, to.Name()) {
		t.Fatal("a dry run left the schema behind")
	}

	res, err = graphcopy.Copy(ctx, from, to, true)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if !res.Committed || res.Version <= beforeVersion || res.Origins != 8 {
		t.Errorf("copy = %+v, want it kept, past version %d, with the 8 origins the two writes recorded", res, beforeVersion)
	}

	// The AGE graph is as it was.
	afterSnap, afterVersion, afterEpoch := state(t, from)
	if len(afterSnap.Nodes) != len(beforeSnap.Nodes) || len(afterSnap.Edges) != len(beforeSnap.Edges) ||
		afterVersion != beforeVersion || afterEpoch != beforeEpoch {
		t.Errorf("the AGE graph changed: %d nodes, %d edges, version %d, epoch %d; was %d, %d, %d, %d",
			len(afterSnap.Nodes), len(afterSnap.Edges), afterVersion, afterEpoch,
			len(beforeSnap.Nodes), len(beforeSnap.Edges), beforeVersion, beforeEpoch)
	}

	snap, err := to.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := snap.NodeByID()["vm-1"]
	if len(snap.Nodes) != 3 || n.Label != ontology.LabelContainer || n.Name != "web" ||
		n.Properties["zone"] != "a" || n.Properties["image"] != "nginx" || n.Properties[ontology.PropLastSeen] != int64(200) {
		t.Errorf("%d nodes, vm-1 = %+v: want one vm-1, merged, newest label", len(snap.Nodes), n)
	}
	edges := map[string]float64{}
	for _, e := range snap.Edges {
		edges[e.From+"-"+string(e.Type)+"->"+e.To] = e.ExploitProbability
	}
	want := map[string]float64{"vm-1-ASSUMES->role-1": 0.9, "role-1-HAS_PERMISSION->db-1": 0.8, "vm-1-CONNECTS_TO->db-1": 0.5}
	if fmt.Sprint(edges) != fmt.Sprint(want) {
		t.Errorf("edges = %v, want %v", edges, want)
	}
	if v, err := to.GraphVersion(ctx); err != nil || v != res.Version {
		t.Errorf("GraphVersion = %d, %v, want %d", v, err, res.Version)
	}

	if _, err := graphcopy.Copy(ctx, from, to, true); err == nil || !strings.Contains(err.Error(), "already holds a graph") {
		t.Errorf("a second copy = %v, want it refused", err)
	}

	// The parked edge came across waiting, as it was parked, and lands with its endpoint.
	if err := to.UpsertBatch(ctx, []ontology.Node{vm("bucket-9", "logs", ontology.LabelBucket, 300)}, nil); err != nil {
		t.Fatal(err)
	}
	if snap, err = to.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	landed := false
	for _, e := range snap.Edges {
		landed = landed || (e.From == "vm-1" && e.To == "bucket-9" && e.ExploitProbability == 0.3)
	}
	if !landed {
		t.Errorf("the parked edge did not land with its endpoint: %+v", snap.Edges)
	}

	// Who asserted what came across: a complete aws snapshot that no longer reports
	// anything takes what only aws asserted, and leaves vm-1, which k8s reports too.
	if _, err := to.Sweep(ctx, "aws", "acct-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if snap, err = to.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	ids := snap.NodeByID()
	_, kept := ids["vm-1"]
	_, role := ids["role-1"]
	_, db1 := ids["db-1"]
	if !kept || role || db1 {
		t.Errorf("after the aws sweep the copy holds %v, want vm-1 and neither role-1 nor db-1", ids)
	}
}

// A graph AGE created and never wrote to has none of the tables a first write makes. It
// copies as an empty graph, every element - none - given the legacy origin, and the dump
// creates none of those tables.
func TestCopyOfAGraphNeverWrittenTo(t *testing.T) {
	from, to, db := stores(t, "graphcopy_test_empty")
	ctx := context.Background()
	res, err := graphcopy.Copy(ctx, from, to, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Committed || res.Nodes != 0 || res.Origins != 0 || !res.Legacy || res.Version != 1 {
		t.Errorf("copy = %+v, want an empty graph at version 1, from a graph without provenance", res)
	}
	var tables int
	if err := db.QueryRow(`SELECT count(*) FROM pg_tables WHERE schemaname = 'graphcopy_test_empty' AND tablename LIKE '\_pg\_%'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Errorf("the dump created %d of the AGE store's own tables", tables)
	}
	if held, err := relational.Holds(ctx, db, to.Name()); err != nil || held {
		t.Errorf("Holds = %v, %v, want an empty copy to hold nothing", held, err)
	}
}

// The AGE graph is read under its write lock: a writer waits until the copy is done with
// what it read, so nothing lands between the read and the copy, and lands after it.
func TestTheDumpHoldsOffWriters(t *testing.T) {
	from, _, _ := stores(t, "graphcopy_test_lock")
	ctx := context.Background()
	if err := from.UpsertNode(ctx, vm("vm-1", "web", ontology.LabelVirtualMachine, 100)); err != nil {
		t.Fatal(err)
	}
	err := from.Dump(ctx, func(graph.Dump) error {
		wctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		if err := from.UpsertNode(wctx, vm("vm-2", "late", ontology.LabelVirtualMachine, 100)); err == nil {
			return fmt.Errorf("a write landed while the graph was being dumped")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := from.UpsertNode(ctx, vm("vm-2", "late", ontology.LabelVirtualMachine, 100)); err != nil {
		t.Errorf("a write after the dump: %v", err)
	}
}
