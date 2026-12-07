package relational

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// graphIn opens an empty graph in a schema of its own, dropped when the test ends. The
// contract the store shares with the others is in internal/graph; these are what it does
// differently, and what only a store on shared tables could get wrong.
func graphIn(t *testing.T, schema string) (*Store, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	drop := func() { _, _ = db.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) }
	drop()
	t.Cleanup(drop)
	s, err := Open(ctx, db, schema)
	if err != nil {
		t.Fatal(err)
	}
	return s, db
}

// A schema name goes into every statement, so one that is not a plain identifier is refused
// before any is written.
func TestOpenRefusesASchemaItCannotNameSafely(t *testing.T) {
	for _, name := range []string{"", "a-b", `x"; DROP SCHEMA public CASCADE; --`, "1abc", "a b"} {
		if _, err := Open(context.Background(), nil, name); err == nil || !strings.Contains(err.Error(), "invalid schema name") {
			t.Errorf("Open(%q) = %v, want it refused", name, err)
		}
	}
}

// Two graphs in one database - two tenants - share no row and no version: what one writes,
// prunes or sweeps the other never sees.
func TestTwoGraphsInOneDatabaseAreApart(t *testing.T) {
	acme, db := graphIn(t, "relational_test_acme")
	globex, err := Open(context.Background(), db, "relational_test_globex")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DROP SCHEMA IF EXISTS relational_test_globex CASCADE`) })
	ctx := context.Background()
	if err := acme.UpsertBatch(ctx, []ontology.Node{{ID: "n1", Label: ontology.LabelContainer, Name: "acme's"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := globex.UpsertBatch(ctx, []ontology.Node{
		{ID: "n1", Label: ontology.LabelVirtualMachine, Name: "globex's", Properties: map[string]any{ontology.PropLastSeen: int64(10)}}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := globex.Prune(ctx, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	snap, err := acme.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := snap.NodeByID()["n1"]; len(snap.Nodes) != 1 || n.Name != "acme's" || n.Label != ontology.LabelContainer {
		t.Errorf("acme's graph reads %+v after globex wrote and pruned its own n1", snap.Nodes)
	}
	va, _ := acme.GraphVersion(ctx)
	vg, _ := globex.GraphVersion(ctx)
	if va != 1 || vg != 2 {
		t.Errorf("versions acme %d, globex %d: want 1 (a write) and 2 (a write and a prune)", va, vg)
	}
}

// A node is its id: written again under another label it changes label, as on the memory
// store. AGE keeps a table per label and so a vertex per label, and gives back two.
func TestANodeWrittenUnderAnotherLabelChangesLabel(t *testing.T) {
	s, _ := graphIn(t, "relational_test_relabel")
	ctx := context.Background()
	for _, l := range []ontology.Label{ontology.LabelContainer, ontology.LabelVirtualMachine} {
		if err := s.UpsertNode(ctx, ontology.Node{ID: "host-1", Label: l, Name: "host-1"}); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Nodes) != 1 || snap.Nodes[0].Label != ontology.LabelVirtualMachine {
		t.Errorf("read back %+v, want one VirtualMachine", snap.Nodes)
	}
}

// A list or a map property comes back as a list or a map, where AGE gives back the JSON
// text it stored it as; a number comes back as a float64, as from AGE; and a property set
// to null is removed, as Cypher's SET removed it.
func TestPropertiesComeBackAsWritten(t *testing.T) {
	s, _ := graphIn(t, "relational_test_props")
	ctx := context.Background()
	write := func(props map[string]any) {
		t.Helper()
		if err := s.UpsertNode(ctx, ontology.Node{ID: "svc", Label: ontology.LabelAPI, Properties: props}); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]any{"ports": []any{80, 443}, "tags": map[string]any{"team": "payments"}, "replicas": 3, "gone": "soon"})
	write(map[string]any{"gone": nil})
	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := snap.Nodes[0].Properties
	ports, _ := p["ports"].([]any)
	tags, _ := p["tags"].(map[string]any)
	if len(ports) != 2 || ports[1] != float64(443) || tags["team"] != "payments" || p["replicas"] != float64(3) {
		t.Errorf("properties read back as %#v", p)
	}
	if _, ok := p["gone"]; ok {
		t.Error("a property set to null was kept")
	}
}

// A write that refreshes nothing but last_seen does not move the removal epoch, and a
// removal moves it once: the analyzer's incremental reads rebuild on it, and only on it.
func TestOnlyARemovalMovesTheRemovalEpoch(t *testing.T) {
	s, _ := graphIn(t, "relational_test_epoch")
	ctx := context.Background()
	epoch := func() int64 {
		t.Helper()
		e, err := s.RemovalEpoch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	stale := ontology.Node{ID: "old", Label: ontology.LabelContainer, Properties: map[string]any{ontology.PropLastSeen: int64(10)}}
	if err := graph.ApplyEvent(ctx, s, ontology.Event{Source: "k8s", ObservedAt: time.Now(),
		Nodes: []ontology.Node{{ID: "new", Label: ontology.LabelContainer}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if e := epoch(); e != 0 {
		t.Fatalf("writes moved the removal epoch to %d", e)
	}
	if stats, err := s.Prune(ctx, time.Unix(100, 0)); err != nil || stats.Nodes != 1 {
		t.Fatalf("prune: %+v, %v", stats, err)
	}
	if e := epoch(); e != 1 {
		t.Errorf("a prune that removed a node left the removal epoch at %d, want 1", e)
	}
}
