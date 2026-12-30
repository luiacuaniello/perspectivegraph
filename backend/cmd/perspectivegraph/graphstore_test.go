package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/pgmigrate"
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

	const both = "set GRAPH_STORE=tables to run on the plain tables, or GRAPH_STORE=age"
	for _, tc := range []struct {
		store, setting, tenant string
		refused                string // "" when it opens
	}{
		{graphStoreTables, graphStoreTables, "inage", "copy it first"},
		{graphStoreTables, graphStoreAuto, "inage", "copy it first"},
		{graphStoreTables, graphStoreTables, "intables", ""},
		{graphStoreTables, graphStoreAuto, "intables", ""},
		{graphStoreTables, graphStoreTables, "both", ""},
		{graphStoreTables, graphStoreAuto, "both", both},
		{graphStoreTables, graphStoreTables, "none", ""},
		{graphStoreTables, graphStoreAuto, "none", ""},
		{graphStoreTables, graphStoreTables, "empty", ""},
		{graphStoreAGE, graphStoreAuto, "intables", "set GRAPH_STORE=tables"},
		{graphStoreAGE, graphStoreAGE, "intables", "set GRAPH_STORE=tables"},
		{graphStoreAGE, graphStoreAuto, "both", both},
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

// ageHolding makes an AGE graph that holds a node, dropped when the test ends, or a skip
// where there is no AGE.
func ageHolding(t *testing.T, db *sql.DB, dsn, name string) {
	t.Helper()
	ageGraph(t, db, name)
	s, err := age.Open(context.Background(), dsn, name)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.UpsertNode(context.Background(), aNode("in-age")[0]); err != nil {
		t.Fatal(err)
	}
}

// tablesHolding makes a graph in plain tables that holds a node, dropped when the test ends.
func tablesHolding(t *testing.T, db *sql.DB, schema string) {
	t.Helper()
	dropSchemaAfter(t, db, schema)
	s, err := relational.Open(context.Background(), db, schema)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(context.Background(), aNode("in-tables")[0]); err != nil {
		t.Fatal(err)
	}
}

// A store named is the one used, without asking the database. auto keeps an install where
// its graphs are: in AGE while AGE holds any of them and the plain tables none, and in plain
// tables otherwise - a new install even where AGE is installed, and one whose AGE graphs hold
// nothing. It decides for the whole install, any tenant's graph counting, and refuses one
// whose graphs both stores hold. Each case has a base no other test's graph starts with.
func TestResolveGraphStore(t *testing.T) {
	for _, store := range []string{graphStoreAGE, graphStoreTables} {
		if got, _, err := resolveGraphStore(context.Background(), nil, config.Config{GraphStore: store}); got != store || err != nil {
			t.Errorf("GRAPH_STORE=%s resolved to %q, %v", store, got, err)
		}
	}
	db, dsn := graphDB(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		setUp     func(t *testing.T, base string)
		want, why string // want "" when it refuses, why then the refusal
	}{
		{"new", func(*testing.T, string) {}, graphStoreTables, "no store holds a graph"},
		{"emptyage", func(t *testing.T, base string) {
			ageGraph(t, db, base) // as the bundled database's init script leaves it
			ageGraph(t, db, base+"_acme")
		}, graphStoreTables, "no store holds a graph"},
		{"inage", func(t *testing.T, base string) {
			ageGraph(t, db, base)
			ageHolding(t, db, dsn, base+"_acme") // a tenant's graph is enough
		}, graphStoreAGE, "Apache AGE holds this install's graphs"},
		{"intables", func(t *testing.T, base string) {
			ageGraph(t, db, base)
			tablesHolding(t, db, tablesSchema(base))
		}, graphStoreTables, "the plain tables hold this install's graphs"},
		{"emptytables", func(t *testing.T, base string) {
			// An empty schema beside an AGE graph that holds the install's nodes, as a
			// rolling upgrade leaves it when a new replica started on the AGE graphs still
			// empty and only the older ones wrote: the data are in AGE.
			ageHolding(t, db, dsn, base)
			dropSchemaAfter(t, db, tablesSchema(base+"_acme"))
			if _, err := relational.Open(context.Background(), db, tablesSchema(base+"_acme")); err != nil {
				t.Fatal(err)
			}
		}, graphStoreAGE, "Apache AGE holds this install's graphs"},
		{"both", func(t *testing.T, base string) {
			ageHolding(t, db, dsn, base)
			tablesHolding(t, db, tablesSchema(base+"_acme"))
		}, "", "Apache AGE holds graphs of this install (storechoice_both), and so do the plain tables (tables_storechoice_both_acme)"},
		{"others", func(t *testing.T, base string) {
			// Graphs of other names in the same database are not the install's.
			ageHolding(t, db, dsn, base+"x")
			ageHolding(t, db, dsn, base+"_default")
			ageHolding(t, db, dsn, base+"_Acme")
			tablesHolding(t, db, tablesSchema(base+"x"))
		}, graphStoreTables, "no store holds a graph"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := "storechoice_" + tc.name
			dropSchemaAfter(t, db, tablesSchema(base))
			tc.setUp(t, base)
			store, why, err := resolveGraphStore(ctx, db, config.Config{GraphStore: graphStoreAuto, AGEGraph: base})
			switch {
			case tc.want == "":
				var c contradicted
				if !errors.As(err, &c) || !strings.Contains(err.Error(), tc.why) {
					t.Errorf("auto = %q, %v, want it refused, naming both stores' graphs (%q)", store, err, tc.why)
				}
			case err != nil || store != tc.want || !strings.Contains(why, tc.why):
				t.Errorf("auto = %q (%q), %v, want %q (%q)", store, why, err, tc.want, tc.why)
			}
		})
	}
}

// A list of graphs in a refusal names a few and counts the rest.
func TestSomeOf(t *testing.T) {
	if got := someOf([]string{"a", "b"}); got != "a, b" {
		t.Errorf("someOf(a, b) = %q", got)
	}
	if got := someOf([]string{"a", "b", "c", "d", "e", "f", "g"}); got != "a, b, c, d, e and 2 more" {
		t.Errorf("someOf of seven = %q", got)
	}
}

// The store is on /metrics, one series of it, and Apache AGE is called deprecated at every
// start, with the way off it.
func TestReportGraphStore(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	scrape := func() string {
		rec := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return rec.Body.String()
	}

	reportGraphStore(config.Config{GraphStore: graphStoreAuto, AnalyzerDBPaths: true}, backendAGE)
	if got := scrape(); !strings.Contains(got, `perspectivegraph_graph_store_info{backend="apache-age"} 1`) {
		t.Errorf("/metrics does not name Apache AGE as the store:\n%s", got)
	}
	for _, want := range []string{"Apache AGE is deprecated, and 2.0.0 removes it", "copy-graph -all", "GRAPH_STORE=tables", "ANALYZER_DB_PATHS"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the warning on Apache AGE does not say %q; logged:\n%s", want, logged.String())
		}
	}

	logged.Reset()
	reportGraphStore(config.Config{GraphStore: graphStoreAuto, AnalyzerDBPaths: true}, backendTables)
	got := scrape()
	if !strings.Contains(got, `perspectivegraph_graph_store_info{backend="postgres-tables"} 1`) || strings.Contains(got, `backend="apache-age"`) {
		t.Errorf("/metrics does not name plain tables, and them alone, as the store:\n%s", got)
	}
	if logged.Len() > 0 {
		t.Errorf("plain tables were warned about:\n%s", logged.String())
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

	// A new install keeps its graph in plain tables even where AGE is installed, and the
	// AGE graph the bundled database's init script made stays empty.
	t.Run("auto, on a new install with AGE installed", func(t *testing.T) {
		const name = "storechoice_factory_new"
		ageGraph(t, db, name)
		dropSchemaAfter(t, db, tablesSchema(name))
		var cl closers
		defer cl.close()
		factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreAuto, AGEGraph: name}, &cl)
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
		if held, err := age.Holds(ctx, db, name); err != nil || held {
			t.Errorf("Apache AGE holds the new install's graph: %v, %v", held, err)
		}
	})

	// An install whose graph is in AGE stays there, and a tenant new to it gets its graph
	// in AGE too: auto decides for the install, not tenant by tenant.
	t.Run("auto, with the graph in AGE", func(t *testing.T) {
		const name = "graphstore_test_factory_age"
		ageHolding(t, db, dsn, name)
		dropSchemaAfter(t, db, tablesSchema(name))
		var cl closers
		defer cl.close()
		factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreAuto, AGEGraph: name}, &cl)
		if err != nil || backend != backendAGE {
			t.Fatalf("storeFactory = %q, %v, want %q", backend, err, backendAGE)
		}
		dropGraphAfter(t, db, name+"_acme")
		dropSchemaAfter(t, db, tablesSchema(name+"_acme"))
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

	// Both stores holding graphs of the install is the operator's to settle: a refusal to
	// start, never a fall back to memory, in a demo too.
	t.Run("auto, with graphs in both stores", func(t *testing.T) {
		const name = "storechoice_factory_both"
		ageHolding(t, db, dsn, name)
		tablesHolding(t, db, tablesSchema(name))
		var cl closers
		defer cl.close()
		factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreAuto, AGEGraph: name}, &cl)
		if err == nil || factory != nil || backend != "" || !strings.Contains(err.Error(), "which store to run on is yours to say") {
			t.Errorf("storeFactory = %q, %v, want a refusal to start", backend, err)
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
	logged := captureLog(t)
	factory, backend, err := storeFactory(ctx, config.Config{PostgresDSN: gone, GraphStore: graphStoreTables}, &cl)
	if err != nil || backend != backendMemoryDegraded {
		t.Fatalf("storeFactory = %q, %v, want the in-memory fallback", backend, err)
	}
	// The line a bug report is asked for, as for the two stores in PostgreSQL.
	if !strings.Contains(logged.String(), `msg="graph core: in-memory`) {
		t.Errorf("no \"graph core:\" line says that the graph is in memory; logged:\n%s", logged.String())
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

// The driver repeats a POSTGRES_DSN that it cannot read. Whoever opens the database says what is
// wrong with it instead, and starts without one where that is allowed.
func TestADSNThatCannotBeReadIsNotRepeated(t *testing.T) {
	ctx := context.Background()
	for dsn, want := range map[string]string{
		"postgres://writer:s3cret@127.0.0.1:54x2/pg":               `cannot be read as an address: invalid port \"...\"`,
		"postgres://writer:s3/cret@127.0.0.1:5432/pg":              "a password in an address has to be percent-encoded",
		"writer:s3cret@127.0.0.1:5432/pg":                          "neither postgres://",
		"writer:s3cret@127.0.0.1:5432/pg?sslmode=disable":          "neither postgres://",
		" postgres://writer:s3cret@127.0.0.1:5432/pg":              "neither postgres://",
		"host=127.0.0.1 user=writer password=two s3cret dbname=pg": "neither postgres://",
	} {
		var cl closers
		logged := captureLog(t)
		_, backend, err := storeFactory(ctx, config.Config{PostgresDSN: dsn, GraphStore: graphStoreTables}, &cl)
		if s := logged.String(); err != nil || backend != backendMemoryDegraded || !strings.Contains(s, want) || strings.Contains(s, "cret") {
			t.Errorf("%s: %q, %v, want the in-memory fallback and %s in the log, which says\n%s", dsn, backend, err, want, s)
		}
		want = strings.ReplaceAll(want, `\"`, `"`)
		_, shared := openGovernancePool(ctx, config.Config{GovernanceBackend: "postgres", PostgresDSN: dsn}, &cl)
		t.Setenv("POSTGRES_DSN", dsn)
		_, checked := openGovernanceDB("verify-audit")
		for what, err := range map[string]error{"the governance stores": shared, "verify-audit": checked} {
			if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "cret") {
				t.Errorf("%s, %s: %v, want %s", dsn, what, err, want)
			}
		}
		cl.close()
	}

	// What a setting does not take is said as before: it holds no password.
	if _, err := openPostgres("host=127.0.0.1 password=s3cret sslmode=maybe"); err == nil || !strings.Contains(err.Error(), "maybe") {
		t.Errorf("a wrong sslmode: %v, want it named", err)
	}
	// So is what the driver says where a DSN names no user and the system has none, as in a container
	// that runs under a number of its own. An error of its parser is not, whatever it says.
	nobody := errors.New("user: Current requires cgo or $USER, $HOME set in environment")
	for _, tc := range []struct {
		dsn  string
		err  error
		want string
	}{
		{"host=db password=s3cret dbname=pg", nobody, "names no user"},
		{"postgres://db/pg", nobody, "names no user"},
		{" postgres://writer:s3cret@db/pg?sslmode=disable", nobody, "neither postgres://"},
		{"host=db password=two s3cret", errors.New(`missing "=" after "s3cret" in connection info string`), "neither postgres://"},
	} {
		if err := dsnProblem(tc.dsn, tc.err); err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "cret") {
			t.Errorf("%s, of which the driver says %q: %v, want %s", tc.dsn, tc.err, err, tc.want)
		}
	}
	for _, dsn := range []string{"", "host=db", " user = u", "postgresql://u:p%2Fw@db/pg", "postgres://db"} {
		db, err := openPostgres(dsn)
		if err != nil {
			t.Errorf("%q: %v", dsn, err)
			continue
		}
		_ = db.Close()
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

// codeBlock is the one block of a documentation page, in the language lang, that contains the
// text.
func codeBlock(t *testing.T, page, lang, text string) string {
	t.Helper()
	b, err := os.ReadFile(page) // #nosec G304 -- a page of this repository
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, part := range strings.Split(string(b), "```"+lang+"\n")[1:] {
		if block, _, _ := strings.Cut(part, "```"); strings.Contains(block, text) {
			found = append(found, block)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s has %d %s blocks with %q, want 1", page, len(found), lang, text)
	}
	return found[0]
}

// The operations guide says how to empty an AGE graph and how to remove one. Both are run here
// as printed, on a database laid out as every default install is: the triage, the tickets and
// the audit log are in the graph's own schema, which AGE's drop_graph deletes with all it holds.
func TestTheGraphRemovalRecipesKeepTheDecisions(t *testing.T) {
	const page, name = "../../../docs/OPERATIONS.md", "graphstore_test_recipe"
	printed := func(text string) string {
		return strings.ReplaceAll(codeBlock(t, page, "sql", text), "perspective", name)
	}
	empty, remove := printed("DETACH DELETE"), printed("drop_graph")

	db, dsn := graphDB(t)
	ctx := context.Background()
	// The recipe leaves a schema of the graph's name behind, with the decisions in it.
	t.Cleanup(func() { _, _ = db.Exec(`DROP SCHEMA IF EXISTS ` + name + ` CASCADE`) })
	dropGraphAfter(t, db, name)
	dropSchemaAfter(t, db, name+"_kept")
	ageGraph(t, db, name)
	store, err := age.Open(ctx, dsn, name)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertBatch(ctx, aNode("in-age"), nil); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	// The backend's own connection: "$user", public, where the user has the graph's name.
	scoped := withSearchPath(t, dsn, name+",public")
	gov, err := sql.Open("postgres", scoped)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gov.Close() })
	if _, err := pgmigrate.Apply(ctx, gov); err != nil {
		t.Fatal(err)
	}
	recordPG(t, gov, 3)
	var tables int
	inSchema := `SELECT count(*) FROM pg_tables WHERE schemaname = $1 AND tablename IN ('audit_chain', 'suppressions', 'tickets')`
	if err := db.QueryRow(inSchema, name).Scan(&tables); err != nil || tables != 3 {
		t.Fatalf("%d of the 3 tables are in the graph's schema (%v): this test would prove nothing", tables, err)
	}

	kept := func(after string) {
		t.Helper()
		t.Setenv("POSTGRES_DSN", scoped)
		t.Setenv("STORE_ENCRYPTION_KEY", "")
		var out bytes.Buffer
		if err := runVerifyAudit([]string{"-postgres"}, &out); err != nil || !strings.Contains(out.String(), "audit chain OK: 3 records verified") {
			t.Fatalf("after %s the audit log is not what it was: %v\n%s", after, err, out.String())
		}
		if n, err := pgmigrate.Apply(ctx, gov); err != nil || n != 0 {
			t.Fatalf("after %s the next start makes %d tables again (%v): they were gone", after, n, err)
		}
	}

	if _, err := db.ExecContext(ctx, empty); err != nil {
		t.Fatalf("emptying the graph: %v", err)
	}
	if held, err := age.Holds(ctx, db, name); err != nil || held {
		t.Errorf("the emptied graph still holds something (%v, %v)", held, err)
	}
	kept("emptying the graph")

	if _, err := db.ExecContext(ctx, remove); err != nil {
		t.Fatalf("removing the graph: %v", err)
	}
	var graphs int
	if err := db.QueryRow(`SELECT count(*) FROM ag_catalog.ag_graph WHERE name = $1`, name).Scan(&graphs); err != nil || graphs != 0 {
		t.Errorf("the graph is still in AGE's catalogue (%d, %v)", graphs, err)
	}
	kept("removing the graph")
}

// Up to 1.44.1 the upgrade notes gave drop_graph alone as the way to remove an AGE graph, and the
// decisions went with it. They say now how to see that, and how to bring the decisions back from
// a dump. Both are run here as printed, on a database that lost them that way, except for how a
// client tool is reached: PERSPECTIVE_TEST_POSTGRES_TOOLS is the command that runs one beside the
// server, "docker exec -i postgres" in CI.
func TestTheDecisionsComeBackFromABackup(t *testing.T) {
	const (
		page, name = "../../../docs/UPGRADING.md", "graphstore_test_lost"
		tablesMade = `SELECT min(applied_at) FROM schema_migrations`
	)
	codeBlock(t, page, "bash", tablesMade)
	recipe := codeBlock(t, page, "bash", "before_removal")
	tools := os.Getenv("PERSPECTIVE_TEST_POSTGRES_TOOLS")
	if tools == "" {
		t.Skip("PERSPECTIVE_TEST_POSTGRES_TOOLS is not set")
	}
	run := func(script string) {
		t.Helper()
		cmd := exec.Command("bash", "-euo", "pipefail", "-c", script) // #nosec G204 -- the page's own commands
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		t.Logf("%s\n%s", script, out)
		if err != nil {
			t.Fatal(err)
		}
	}

	server, dsn := graphDB(t)
	ctx := context.Background()
	for _, database := range []string{name, "before_removal"} {
		drop := func() { _, _ = server.Exec(`DROP DATABASE IF EXISTS ` + database + ` WITH (FORCE)`) }
		drop()
		t.Cleanup(drop)
	}
	if _, err := server.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	dsn += " dbname=" + name // named twice, the last one counts
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// A default install: the graph has the name of the database's user, so the tables are made in
	// its schema, beside AGE's own.
	ageGraph(t, db, "perspective")
	store, err := age.Open(ctx, dsn, "perspective")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertBatch(ctx, aNode("in-age"), nil); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()
	start := func() (tables int) {
		t.Helper()
		made, err := pgmigrate.Apply(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	start()
	recordPG(t, db, 3)
	dump := filepath.Join(t.TempDir(), "pg-graph.dump")
	run(tools + " pg_dump -U perspective --format=custom --no-owner " + name + " > " + dump) // as deploy/backup does

	var removed, made time.Time
	if err := db.QueryRowContext(ctx, `SELECT now()`).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `SELECT ag_catalog.drop_graph('perspective', true)`); err != nil {
		t.Fatal(err)
	}
	if start() == 0 {
		t.Fatal("the tables outlived the graph: this test would prove nothing")
	}
	recordPG(t, db, 1)
	if err := db.QueryRowContext(ctx, tablesMade).Scan(&made); err != nil || !made.After(removed) {
		t.Errorf("the question in the notes does not show the loss: tables of %s, removal at %s (%v)", made, removed, err)
	}

	run(strings.NewReplacer("docker compose exec -T postgres", tools, // the stack around the database is not here
		"docker compose stop", "true", "docker compose start", "true", "docker compose restart", "true",
		"backups/pg-graph-20261219T030000Z.dump", dump, "perspectivegraph", name).Replace(recipe))

	if tables := start(); tables != 0 {
		t.Fatalf("the next start makes %d tables again: the decisions are not where the backend looks", tables)
	}
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("STORE_ENCRYPTION_KEY", "")
	var out bytes.Buffer
	if err := runVerifyAudit([]string{"-postgres"}, &out); err != nil || !strings.Contains(out.String(), "audit chain OK: 3 records verified") {
		t.Errorf("the audit log is not what it was: %v\n%s", err, out.String())
	}
	var since int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM public.audit_chain`).Scan(&since); err != nil || since != 1 {
		t.Errorf("%d records from after the removal are in public, want 1 (%v)", since, err)
	}
}
