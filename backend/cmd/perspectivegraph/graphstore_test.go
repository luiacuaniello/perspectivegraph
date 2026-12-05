package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

func TestCheckGraphStoreConfig(t *testing.T) {
	for _, store := range []string{graphStoreAuto, graphStoreAGE, graphStoreTables} {
		if err := checkGraphStoreConfig(config.Config{GraphStore: store}); err != nil {
			t.Errorf("GRAPH_STORE=%s: %v", store, err)
		}
	}
	for _, store := range []string{"", "postgres", "memory"} {
		if err := checkGraphStoreConfig(config.Config{GraphStore: store}); err == nil {
			t.Errorf("GRAPH_STORE=%q was accepted", store)
		}
	}
}

func TestGraphNames(t *testing.T) {
	cfg := config.Config{AGEGraph: "perspective"}
	if got := graphName(cfg, graph.DefaultTenant); got != "perspective" {
		t.Errorf("the default tenant's graph is %q, want AGE_GRAPH_NAME itself", got)
	}
	if got := graphName(cfg, "acme"); got != "perspective_acme" {
		t.Errorf("acme's graph is %q", got)
	}
	if got := tablesSchema(graphName(cfg, "acme")); got != "tables_perspective_acme" {
		t.Errorf("acme's tables are in %q", got)
	}
	// A graph name too long for a schema once prefixed - an AGE graph the tables could
	// never keep - is one they hold nothing under, not a reason to refuse the AGE graph.
	if held, err := tablesHold(context.Background(), nil, strings.Repeat("a", relational.MaxSchemaLen-3)); held || err != nil {
		t.Errorf("tablesHold of an over-long name = %v, %v, want false, nil", held, err)
	}
}

// graphDB is the PostgreSQL with Apache AGE the graph stores' own tests use, or a skip.
func graphDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("postgres not available: %v", err)
	}
	return db, dsn
}

// ageGraph makes an empty AGE graph, dropped when the test ends, or a skip where there is no
// AGE. Any graph left by an earlier run is dropped first.
func ageGraph(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx) // AGE's catalog functions are session-scoped
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, _ = conn.ExecContext(ctx, `LOAD 'age'`) // denied on a managed server, where it is preloaded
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
}

// dropGraphAfter drops an AGE graph the code under test creates, when the test ends.
func dropGraphAfter(t *testing.T, db *sql.DB, name string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := db.Conn(ctx)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.ExecContext(ctx, `LOAD 'age'`)
		_, _ = conn.ExecContext(ctx, `SET search_path = ag_catalog, "$user", public`)
		_, _ = conn.ExecContext(ctx, fmt.Sprintf(`SELECT drop_graph('%[1]s', true) WHERE EXISTS (SELECT 1 FROM ag_catalog.ag_graph WHERE name = '%[1]s')`, name))
	})
}

// dropSchemaAfter drops a schema now - whatever an earlier run left - and when the test ends.
func dropSchemaAfter(t *testing.T, db *sql.DB, schema string) {
	t.Helper()
	drop := func() { _, _ = db.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`) }
	drop()
	t.Cleanup(drop)
}

func aNode(id string) []ontology.Node {
	return []ontology.Node{{ID: id, Label: ontology.LabelVirtualMachine, Name: id}}
}

// Which store holds a tenant's graph decides whether the other may open it: never on an
// empty graph while the other holds the tenant's, and under auto never when both do.
func TestCheckGraphStore(t *testing.T) {
	db, dsn := graphDB(t)
	ctx := context.Background()
	const base = "graphstore_test"
	for _, tc := range []struct {
		tenant          string
		inAGE, inTables bool
	}{{"none", false, false}, {"empty", false, false}, {"inage", true, false}, {"intables", false, true}, {"both", true, true}} {
		name := base + "_" + tc.tenant
		if tc.tenant != "none" {
			ageGraph(t, db, name)
		}
		if tc.inAGE {
			s, err := age.Open(ctx, dsn, name)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UpsertBatch(ctx, aNode("in-age"), nil); err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
		}
		dropSchemaAfter(t, db, tablesSchema(name))
		if tc.tenant != "none" {
			s, err := relational.Open(ctx, db, tablesSchema(name))
			if err != nil {
				t.Fatal(err)
			}
			if tc.inTables {
				if err := s.UpsertBatch(ctx, aNode("in-tables"), nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	for _, tc := range []struct {
		store, setting, tenant string
		refused                string // "" when it opens
	}{
		{graphStoreTables, graphStoreTables, "inage", "copy it first"},
		{graphStoreTables, graphStoreAuto, "inage", "copy it first"},
		{graphStoreTables, graphStoreTables, "intables", ""},
		{graphStoreTables, graphStoreTables, "both", ""},
		{graphStoreTables, graphStoreTables, "none", ""},
		{graphStoreTables, graphStoreTables, "empty", ""},
		{graphStoreAGE, graphStoreAuto, "intables", "set GRAPH_STORE=tables"},
		{graphStoreAGE, graphStoreAGE, "intables", "set GRAPH_STORE=tables"},
		{graphStoreAGE, graphStoreAuto, "both", "GRAPH_STORE=tables to run on the copy, or GRAPH_STORE=age"},
		{graphStoreAGE, graphStoreAGE, "both", ""},
		{graphStoreAGE, graphStoreAuto, "inage", ""},
		{graphStoreAGE, graphStoreAuto, "none", ""},
		{graphStoreAGE, graphStoreAuto, "empty", ""},
	} {
		t.Run(fmt.Sprintf("%s(%s)/%s", tc.store, tc.setting, tc.tenant), func(t *testing.T) {
			err := checkGraphStore(ctx, db, config.Config{AGEGraph: base, GraphStore: tc.setting}, tc.store, tc.tenant)
			switch {
			case tc.refused == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)):
				t.Errorf("checkGraphStore = %v, want it refused with %q", err, tc.refused)
			}
		})
	}
}

// auto keeps the graph in AGE where the extension is installed; a store named is the one
// used, without asking the database.
func TestResolveGraphStore(t *testing.T) {
	for _, store := range []string{graphStoreAGE, graphStoreTables} {
		if got, err := resolveGraphStore(context.Background(), nil, store); got != store || err != nil {
			t.Errorf("GRAPH_STORE=%s resolved to %q, %v", store, got, err)
		}
	}
	db, _ := graphDB(t)
	ageGraph(t, db, "graphstore_test_resolve") // the extension, installed
	if got, err := resolveGraphStore(context.Background(), db, graphStoreAuto); got != graphStoreAGE || err != nil {
		t.Errorf("auto with AGE installed = %q, %v, want age", got, err)
	}
}

func TestStoreFactoryOpensTheStoreAsked(t *testing.T) {
	db, dsn := graphDB(t)
	ctx := context.Background()

	t.Run("tables", func(t *testing.T) {
		const name = "graphstore_test_factory"
		dropSchemaAfter(t, db, tablesSchema(name))
		var cl closers
		defer cl.close()
		factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreTables, AGEGraph: name}, &cl)
		if err != nil || backend != backendTables {
			t.Fatalf("storeFactory = %q, %v, want %q", backend, err, backendTables)
		}
		s, err := factory(ctx, graph.DefaultTenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertNode(ctx, aNode("vm-1")[0]); err != nil {
			t.Fatal(err)
		}
		if held, err := relational.Holds(ctx, db, tablesSchema(name)); err != nil || !held {
			t.Errorf("the default tenant's graph is not in %s: %v, %v", tablesSchema(name), held, err)
		}
	})

	t.Run("tables, while AGE holds the graph", func(t *testing.T) {
		const name = "graphstore_test_factory_left"
		ageGraph(t, db, name)
		dropSchemaAfter(t, db, tablesSchema(name))
		s, err := age.Open(ctx, dsn, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertNode(ctx, aNode("in-age")[0]); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
		var cl closers
		defer cl.close()
		factory, _, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreTables, AGEGraph: name}, &cl)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := factory(ctx, graph.DefaultTenant); err == nil || !strings.Contains(err.Error(), "copy it first") {
			t.Errorf("the default tenant opened on empty tables while AGE holds its graph: %v", err)
		}
	})

	t.Run("tables with ANALYZER_DB_PATHS", func(t *testing.T) {
		var cl closers
		defer cl.close()
		_, _, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreTables, AGEGraph: "graphstore_test_factory", AnalyzerDBPaths: true}, &cl)
		if err == nil || !strings.Contains(err.Error(), "ANALYZER_DB_PATHS") {
			t.Errorf("storeFactory = %v, want ANALYZER_DB_PATHS refused: the tables find no paths in the database", err)
		}
	})

	t.Run("auto, with AGE installed", func(t *testing.T) {
		const name = "graphstore_test_factory_age"
		ageGraph(t, db, name)
		dropSchemaAfter(t, db, tablesSchema(name))
		var cl closers
		defer cl.close()
		factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreAuto, AGEGraph: name}, &cl)
		if err != nil || backend != backendAGE {
			t.Fatalf("storeFactory = %q, %v, want %q", backend, err, backendAGE)
		}
		dropGraphAfter(t, db, name+"_acme")
		s, err := factory(ctx, "acme")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := s.UpsertNode(ctx, aNode("vm-1")[0]); err != nil {
			t.Fatal(err)
		}
		if held, err := age.Holds(ctx, db, name+"_acme"); err != nil || !held {
			t.Errorf("acme's graph is not in AGE: %v, %v", held, err)
		}
	})
}

// A database that cannot be reached falls back to memory where the deployment allows it,
// and refuses to start where it does not.
func TestStoreFactoryWithoutADatabase(t *testing.T) {
	ctx := context.Background()
	gone := "host=127.0.0.1 port=1 user=x password=x dbname=x sslmode=disable connect_timeout=2"
	var cl closers
	defer cl.close()
	factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: gone, GraphStore: graphStoreTables}, &cl)
	if err != nil || backend != backendMemoryDegraded {
		t.Fatalf("storeFactory = %q, %v, want the in-memory fallback", backend, err)
	}
	if s, err := factory(ctx, graph.DefaultTenant); err != nil || s == nil {
		t.Errorf("the fallback opened %v, %v", s, err)
	}
	for _, cfg := range []config.Config{
		{PostgresDSN: gone, GraphStore: graphStoreAuto, GraphStrict: true},
		{PostgresDSN: gone, GraphStore: graphStoreAuto, Env: "production"},
	} {
		if _, _, err := storeFactory(ctx, cfg, &cl); err == nil || !strings.Contains(err.Error(), "graph store is unavailable") {
			t.Errorf("strict %v, env %q: %v, want a refusal to start", cfg.GraphStrict, cfg.Env, err)
		}
	}
}

// On a PostgreSQL without Apache AGE - most managed ones - auto keeps the graph in plain
// tables, and AGE asked for by name is a store that cannot be opened. It skips where AGE is
// installed: CI runs it on the image the AGE one is built from.
func TestStoreFactoryOnPlainPostgreSQL(t *testing.T) {
	db, dsn := graphDB(t)
	ctx := context.Background()
	var installed bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'age')`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if installed {
		t.Skip("Apache AGE is installed in this database")
	}
	const name = "graphstore_test_plain"
	dropSchemaAfter(t, db, tablesSchema(name))
	var cl closers
	defer cl.close()
	cfg := config.Config{PostgresDSN: dsn, GraphStore: graphStoreAuto, AGEGraph: name}
	factory, backend, err := storeFactory(ctx, cfg, &cl)
	if err != nil || backend != backendTables {
		t.Fatalf("auto without AGE = %q, %v, want %q", backend, err, backendTables)
	}
	s, err := factory(ctx, graph.DefaultTenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(ctx, aNode("vm-1")[0]); err != nil {
		t.Fatal(err)
	}
	if held, err := relational.Holds(ctx, db, tablesSchema(name)); err != nil || !held {
		t.Errorf("the graph is not in %s: %v, %v", tablesSchema(name), held, err)
	}

	cfg.GraphStore, cfg.GraphStrict = graphStoreAGE, true
	if _, _, err := storeFactory(ctx, cfg, &cl); err == nil || !strings.Contains(err.Error(), "graph store is unavailable") {
		t.Errorf("GRAPH_STORE=age without AGE = %v, want the store refused as unavailable", err)
	}
}
