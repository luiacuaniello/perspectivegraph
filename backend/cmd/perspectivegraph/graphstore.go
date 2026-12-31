package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// The stores GRAPH_STORE names (docs/adr/0001-graph-storage.md).
const (
	graphStoreAuto   = "auto" // where the install's graphs are: plain tables, unless Apache AGE holds them
	graphStoreAGE    = "age"  // deprecated since 1.44.0: 2.0.0 removes it
	graphStoreTables = "tables"
)

// tablesPrefix starts the name of every schema the plain tables keep a graph in.
const tablesPrefix = "tables_"

// The graph backend a running engine reports, and what the leader election and the shared
// analysis go by.
const (
	backendAGE    = "apache-age"
	backendTables = "postgres-tables"

	// backendMemoryDegraded names the graph backend when the database was unreachable and
	// the engine fell back to memory. It is a constant rather than a literal in two places
	// because the health signal depends on the two agreeing: if the producer's spelling
	// drifted from the consumer's, degradedReason would return "" forever and /healthz
	// would go back to reporting a broken engine as healthy - silently, and with every test
	// still passing.
	backendMemoryDegraded = "memory-degraded"
)

// checkGraphStoreConfig refuses a GRAPH_STORE that names no store.
func checkGraphStoreConfig(cfg config.Config) error {
	switch cfg.GraphStore {
	case graphStoreAuto, graphStoreAGE, graphStoreTables:
		return nil
	}
	return fmt.Errorf("GRAPH_STORE=%q: want auto, age or tables", cfg.GraphStore)
}

// graphName is the name of a tenant's graph: AGE_GRAPH_NAME for the default tenant, so
// existing data is preserved, and AGE_GRAPH_NAME_<tenant> for any other. In AGE it names
// the graph; the plain tables keep it in the schema tablesSchema names.
func graphName(cfg config.Config, tenant string) string {
	if tenant == graph.DefaultTenant {
		return cfg.AGEGraph
	}
	return cfg.AGEGraph + "_" + tenant
}

// tablesSchema is the schema the plain tables keep a graph in. It cannot be the graph's own
// name: in a database AGE runs on, that schema is the AGE graph's.
func tablesSchema(name string) string { return tablesPrefix + name }

// tablesHold reports whether the plain tables hold the graph named name. A name too long
// for a schema once prefixed is one they never kept anything under: relational.New refuses
// it.
func tablesHold(ctx context.Context, db *sql.DB, name string) (bool, error) {
	schema := tablesSchema(name)
	if len(schema) > relational.MaxSchemaLen {
		return false, nil
	}
	return relational.Holds(ctx, db, schema)
}

// engineGraph reports whether name is one of the graphs this install keeps under base,
// AGE_GRAPH_NAME: base itself, the default tenant's, or base_<tenant> for a tenant spelled as
// the engine spells one. Any other graph in the database is not the install's.
func engineGraph(base, name string) bool {
	if name == base {
		return true
	}
	t, ok := strings.CutPrefix(name, base+"_")
	return ok && t != "" && t != graph.DefaultTenant && graph.NormalizeTenant(t) == t
}

// heldGraphs lists the install's graphs that hold a node at least, in Apache AGE and in the
// plain tables, by name. It finds them in PostgreSQL's own catalog, so it needs neither the
// extension nor a grant on AGE's: an AGE graph is a schema of the graph's name with AGE's
// vertex table in it, a graph in plain tables the schema tablesSchema names, with a nodes
// table. Whether one holds anything is read as checkGraphStore reads it.
func heldGraphs(ctx context.Context, db *sql.DB, base string) (inAGE, inTables []string, err error) {
	var ageGraphs, tableGraphs []string
	err = func() error {
		rows, err := db.QueryContext(ctx, `SELECT n.nspname::text, c.relname::text
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname IN ('_ag_label_vertex', 'nodes')`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var schema, table string
			if err := rows.Scan(&schema, &table); err != nil {
				return err
			}
			if table == "nodes" {
				if name, ok := strings.CutPrefix(schema, tablesPrefix); ok && engineGraph(base, name) {
					tableGraphs = append(tableGraphs, name)
				}
			} else if engineGraph(base, schema) {
				ageGraphs = append(ageGraphs, schema)
			}
		}
		return rows.Err()
	}()
	if err != nil {
		return nil, nil, fmt.Errorf("listing the graphs in the database: %w", err)
	}
	for _, name := range ageGraphs {
		held, err := age.Holds(ctx, db, name)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the Apache AGE graph %s: %w", name, err)
		}
		if held {
			inAGE = append(inAGE, name)
		}
	}
	for _, name := range tableGraphs {
		held, err := tablesHold(ctx, db, name)
		if err != nil {
			return nil, nil, fmt.Errorf("reading the plain tables in %s: %w", tablesSchema(name), err)
		}
		if held {
			inTables = append(inTables, name)
		}
	}
	slices.Sort(inAGE)
	slices.Sort(inTables)
	return inAGE, inTables, nil
}

// contradicted is a configuration the database contradicts. The engine refuses to start on
// one, where a database it cannot use is a reason to fall back to memory in a demo.
type contradicted struct{ error }

// resolveGraphStore is the store this install runs on, and why. A store GRAPH_STORE names is
// the one used. auto keeps an install where its graphs are: in Apache AGE while AGE holds any
// of them and the plain tables none - every install from before 1.43.0, and one since on a
// PostgreSQL with the extension - and in plain tables otherwise: a new install, even on a
// PostgreSQL with AGE, an install already on plain tables, and one whose AGE graphs hold no
// node yet. It decides for the install, not tenant by tenant: a tenant new to an install on
// AGE gets its graph in AGE too. Where both stores hold graphs of the install - an AGE graph
// and its copy, say - which one is meant is the operator's to say, and it refuses.
func resolveGraphStore(ctx context.Context, db *sql.DB, cfg config.Config) (store, why string, err error) {
	if cfg.GraphStore != graphStoreAuto {
		return cfg.GraphStore, "GRAPH_STORE names it", nil
	}
	inAGE, inTables, err := heldGraphs(ctx, db, cfg.AGEGraph)
	if err != nil {
		return "", "", err
	}
	switch {
	case len(inAGE) > 0 && len(inTables) > 0:
		schemas := make([]string, len(inTables))
		for i, name := range inTables {
			schemas[i] = tablesSchema(name)
		}
		return "", "", contradicted{fmt.Errorf("GRAPH_STORE=auto: Apache AGE holds graphs of this install (%s), and so do "+
			"the plain tables (%s): which store to run on is yours to say. Set GRAPH_STORE=tables to run on the plain "+
			"tables - a copy, if `perspectivegraph copy-graph` made them - or GRAPH_STORE=age to run on Apache AGE",
			someOf(inAGE), someOf(schemas))}
	case len(inAGE) > 0:
		return graphStoreAGE, "Apache AGE holds this install's graphs, and the plain tables none", nil
	case len(inTables) > 0:
		return graphStoreTables, "the plain tables hold this install's graphs", nil
	}
	return graphStoreTables, "no store holds a graph of this install yet", nil
}

// someOf names the first few of names, and counts the rest.
func someOf(names []string) string {
	const shown = 5
	if len(names) <= shown {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

// checkGraphStore refuses to open a tenant's graph in one store while the other holds it.
// Switching GRAPH_STORE without copying the graph first would start the tenant on an empty
// graph, and an empty graph reads as an estate with no attack paths. Under auto it refuses
// a graph both stores hold, too - an AGE graph and its copy: which of the two is meant is
// the operator's to say, and a GRAPH_STORE reset to its default must not quietly take the
// engine to either one. resolveGraphStore refuses that for the whole install at startup;
// this holds it for a tenant written to both since, by replicas on different stores.
func checkGraphStore(ctx context.Context, db *sql.DB, cfg config.Config, store, tenant string) error {
	name := graphName(cfg, tenant)
	inAGE, err := age.Holds(ctx, db, name)
	if err != nil {
		return fmt.Errorf("tenant %s: reading the Apache AGE graph %s: %w", tenant, name, err)
	}
	inTables, err := tablesHold(ctx, db, name)
	if err != nil {
		return fmt.Errorf("tenant %s: reading the plain tables in %s: %w", tenant, tablesSchema(name), err)
	}
	switch {
	case inAGE && inTables && cfg.GraphStore == graphStoreAuto:
		return fmt.Errorf("tenant %s: Apache AGE holds its graph (graph %s), and so do the plain tables (schema %s), "+
			"as after a copy: set GRAPH_STORE=tables to run on the plain tables, or GRAPH_STORE=age to run on the AGE graph",
			tenant, name, tablesSchema(name))
	case store == graphStoreTables && inAGE && !inTables:
		return fmt.Errorf("tenant %s: its graph is in Apache AGE (graph %s), and the plain tables hold none of it: "+
			"copy it first, with the engine stopped - `perspectivegraph copy-graph -tenant %s` - or set GRAPH_STORE=age",
			tenant, name, tenant)
	case store == graphStoreAGE && inTables && !inAGE:
		return fmt.Errorf("tenant %s: its graph is in plain tables (schema %s), and Apache AGE holds none of it: "+
			"set GRAPH_STORE=tables", tenant, tablesSchema(name))
	case store == graphStoreAGE && inTables:
		slog.Warn("the plain tables hold this tenant's graph too: GRAPH_STORE=age runs on the Apache AGE graph, as it was when it was copied",
			"tenant", tenant, "graph", name, "schema", tablesSchema(name))
	}
	return nil
}

// dsnForm is how a POSTGRES_DSN begins: as an address, or with the first of its key=value pairs.
var dsnForm = regexp.MustCompile(`^(postgres(ql)?://|\s*([\w.]+\s*=|$))`)

// openPostgres opens a pool on POSTGRES_DSN. The driver reads it when it first connects, and
// repeats one that it cannot read, with the password in it: so it is read here first.
func openPostgres(dsn string) (*sql.DB, error) {
	_, err := pq.NewConfig(dsn)
	if err = dsnProblem(dsn, err); err != nil {
		return nil, err
	}
	return sql.Open("postgres", dsn)
}

// dsnProblem says what is wrong with a POSTGRES_DSN, where err is what the driver says of it.
func dsnProblem(dsn string, err error) error {
	if u := (*url.Error)(nil); errors.As(err, &u) {
		return fmt.Errorf("POSTGRES_DSN cannot be read as an address: %s", httpx.Reason(err))
	}
	if dsnForm.MatchString(dsn) {
		switch {
		case err == nil || strings.HasPrefix(err.Error(), "pq: "):
			return err // nil, or a value that a setting does not take
		case strings.HasPrefix(err.Error(), "user: "): // it looked for one of the system to use instead
			return fmt.Errorf("POSTGRES_DSN names no user, and the system has no name for the account that runs this: %w", err)
		}
	}
	return errors.New("POSTGRES_DSN is neither postgres://user:password@host:port/database nor key=value pairs (a value with a space in it takes single quotes)")
}

// openGraphPool opens the pool the plain-table graphs share, and that checkGraphStore reads
// through. It is sized as the AGE store's.
func openGraphPool(dsn string) (*sql.DB, error) {
	db, err := openPostgres(dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	db.SetConnMaxLifetime(30 * time.Minute)
	return db, nil
}

// storeFactory picks the graph store and returns a factory of per-tenant stores, and the
// backend it picked. Every tenant has a graph of its own (graphName), in the store this
// install runs on (resolveGraphStore), and is refused one the other store holds
// (checkGraphStore).
//
// A database that cannot be reached, or an AGE that cannot open the graph, falls back to
// in-memory stores for zero-dependency local dev - UNLESS GRAPH_STRICT is set or the
// deployment declares production, in which case the process refuses to start rather than
// silently dropping persistence: data that "works" in the demo but is lost on restart is
// its own kind of incident. A configuration the database contradicts never falls back.
func storeFactory(ctx context.Context, cfg config.Config, cl *closers) (graph.StoreFactory, string, error) {
	db, err := openGraphPool(cfg.PostgresDSN)
	if err != nil {
		return memoryFallback(cfg, err)
	}
	store, why, err := func() (string, string, error) {
		probeCtx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
		defer cancelProbe()
		if err := db.PingContext(probeCtx); err != nil {
			return "", "", fmt.Errorf("ping postgres: %w", err)
		}
		// Every graph of the install is looked at, not one: a bound of its own.
		readCtx, cancelRead := context.WithTimeout(ctx, 30*time.Second)
		defer cancelRead()
		store, why, err := resolveGraphStore(readCtx, db, cfg)
		if err != nil || store != graphStoreAGE {
			return store, why, err
		}
		s, err := age.OpenOrCreate(readCtx, cfg.PostgresDSN, cfg.AGEGraph)
		if err != nil {
			return "", "", err
		}
		_ = s.Close()
		return store, why, nil
	}()
	if err != nil {
		_ = db.Close()
		if errors.As(err, new(contradicted)) {
			return nil, "", err
		}
		return memoryFallback(cfg, err)
	}
	cl.add(func() { _ = db.Close() })

	// A write that changes nothing but last_seen rewrites it only once it is this stale: a
	// connector resyncing an unchanged estate writes almost nothing.
	refresh := age.StampRefresh(cfg.GraphTTL)
	if store == graphStoreTables {
		if cfg.AnalyzerDBPaths {
			return nil, "", fmt.Errorf("ANALYZER_DB_PATHS finds paths with Apache AGE's Cypher, and the graph is in plain tables "+
				"(GRAPH_STORE=%s: %s), which find none in the database: unset it - the in-process path finder is the default",
				cfg.GraphStore, why)
		}
		slog.Info("graph core: plain PostgreSQL tables (a schema per tenant)", "graph_store", cfg.GraphStore, "because", why,
			"default_schema", tablesSchema(cfg.AGEGraph))
		return func(ctx context.Context, tenant string) (graph.Store, error) {
			if err := checkGraphStore(ctx, db, cfg, store, tenant); err != nil {
				return nil, err
			}
			s, err := relational.Open(ctx, db, tablesSchema(graphName(cfg, tenant)))
			if err != nil {
				return nil, err
			}
			s.SetStampRefresh(refresh)
			return s, nil
		}, backendTables, nil
	}
	slog.Info("graph core: Apache AGE (per-tenant graphs)", "graph_store", cfg.GraphStore, "because", why,
		"default_graph", cfg.AGEGraph)
	return func(ctx context.Context, tenant string) (graph.Store, error) {
		if err := checkGraphStore(ctx, db, cfg, store, tenant); err != nil {
			return nil, err
		}
		s, err := age.OpenOrCreate(ctx, cfg.PostgresDSN, graphName(cfg, tenant))
		if err != nil {
			return nil, err
		}
		s.SetStampRefresh(refresh)
		return s, nil
	}, backendAGE, nil
}

// memoryFallback is storeFactory's answer when there is no graph store to open: in-memory
// stores, or a refusal to start where that would hide the loss.
func memoryFallback(cfg config.Config, err error) (graph.StoreFactory, string, error) {
	if cfg.GraphStrict {
		return nil, "", fmt.Errorf("GRAPH_STRICT is set but the graph store is unavailable: %w", err)
	}
	// Fail-closed in a declared production deployment, for the same reason every other
	// gate here does: the degraded mode does not look degraded. Falling back leaves the
	// engine computing over an empty, volatile graph, and an empty graph yields "no
	// attack paths" - which reads as good news. That is the precise failure this product
	// exists to make visible, arriving one layer below where ingestCoverage can see it,
	// with only a warning scrolling past to say so.
	if isProduction(cfg.Env) {
		return nil, "", fmt.Errorf("PG_ENV=production but the graph store is unavailable, and falling back to "+
			"in-memory stores would silently discard the graph while still reporting healthy - so an empty "+
			"board would read as \"no attack paths\" rather than \"no database\". Fix POSTGRES_DSN / the "+
			"database, or set PG_ENV=demo to accept the in-memory fallback: %w", err)
	}
	slog.Warn("graph store UNAVAILABLE - falling back to IN-MEMORY stores (data is NOT persisted; set GRAPH_STRICT=true to fail instead)", "err", err)
	// Every store has its "graph core:" line: it is the one a bug report is asked for.
	slog.Info("graph core: in-memory (lost at the next restart)", "graph_store", cfg.GraphStore)
	return func(context.Context, string) (graph.Store, error) {
		return memory.New(), nil
	}, backendMemoryDegraded, nil
}

// reportGraphStore says which store the graph is kept in: on /metrics, where
// perspectivegraph_graph_store_info names it, and for Apache AGE - deprecated since 1.44.0 -
// in a warning at every start, which says how to move off it before 2.0.0 removes it.
func reportGraphStore(cfg config.Config, backend string) {
	metrics.GraphStoreInfo.Reset() // one series: the store this process runs on
	metrics.GraphStoreInfo.WithLabelValues(backend).Set(1)
	if backend != backendAGE {
		return
	}
	slog.Warn("Apache AGE is deprecated, and 2.0.0 removes it: before that upgrade, copy the graph into plain tables "+
		"with every replica stopped - `perspectivegraph copy-graph -all` - and set GRAPH_STORE=tables "+
		"(docs/UPGRADING.md, 1.44.0)", "graph_store", cfg.GraphStore)
	if cfg.AnalyzerDBPaths {
		slog.Warn("ANALYZER_DB_PATHS finds paths with Apache AGE's Cypher, and goes with it: unset it before the graph " +
			"moves to plain tables, where the backend refuses to start with it set - the in-process path finder is the default")
	}
}
