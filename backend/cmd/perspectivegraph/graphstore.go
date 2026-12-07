package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
)

// The stores GRAPH_STORE names (docs/adr/0001-graph-storage.md).
const (
	graphStoreAuto   = "auto" // Apache AGE where the extension is installed, plain tables where it is not
	graphStoreAGE    = "age"
	graphStoreTables = "tables"
)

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
func tablesSchema(name string) string { return "tables_" + name }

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

// resolveGraphStore is the store GRAPH_STORE picks for this database: auto keeps the graph
// in Apache AGE where the extension is installed - every database the engine ran on before
// there was a choice - and in plain tables where it is not.
func resolveGraphStore(ctx context.Context, db *sql.DB, store string) (string, error) {
	if store != graphStoreAuto {
		return store, nil
	}
	var installed bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'age')`).Scan(&installed); err != nil {
		return "", fmt.Errorf("is Apache AGE installed: %w", err)
	}
	if installed {
		return graphStoreAGE, nil
	}
	return graphStoreTables, nil
}

// checkGraphStore refuses to open a tenant's graph in one store while the other holds it.
// Switching GRAPH_STORE without copying the graph first would start the tenant on an empty
// graph, and an empty graph reads as an estate with no attack paths. Under auto it refuses
// a graph both stores hold, too - an AGE graph and its copy: which of the two is meant is
// the operator's to say, and a GRAPH_STORE reset to its default must not quietly take the
// engine back to a graph as old as the copy.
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
	case store == graphStoreTables && inAGE && !inTables:
		return fmt.Errorf("tenant %s: its graph is in Apache AGE (graph %s), and the plain tables hold none of it: "+
			"copy it first, with the engine stopped - `perspectivegraph copy-graph -tenant %s` - or set GRAPH_STORE=age",
			tenant, name, tenant)
	case store == graphStoreAGE && inTables && !inAGE:
		return fmt.Errorf("tenant %s: its graph is in plain tables (schema %s), and Apache AGE holds none of it: "+
			"set GRAPH_STORE=tables", tenant, tablesSchema(name))
	case store == graphStoreAGE && inTables && cfg.GraphStore == graphStoreAuto:
		return fmt.Errorf("tenant %s: Apache AGE holds its graph (graph %s), and so do the plain tables it was copied into "+
			"(schema %s): set GRAPH_STORE=tables to run on the copy, or GRAPH_STORE=age to run on the AGE graph as it was "+
			"when it was copied", tenant, name, tablesSchema(name))
	case store == graphStoreAGE && inTables:
		slog.Warn("the plain tables hold this tenant's graph too: GRAPH_STORE=age runs on the Apache AGE graph, as it was when it was copied",
			"tenant", tenant, "graph", name, "schema", tablesSchema(name))
	}
	return nil
}

// openGraphPool opens the pool the plain-table graphs share, and that checkGraphStore reads
// through. It is sized as the AGE store's.
func openGraphPool(dsn string) (*sql.DB, error) {
	db, err := sql.Open("postgres", dsn)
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
// backend it picked. Every tenant has a graph of its own (graphName), in the store
// GRAPH_STORE picks (resolveGraphStore), and is refused one the other store holds
// (checkGraphStore).
//
// A database that cannot be reached, or an AGE that cannot open the graph, falls back to
// in-memory stores for zero-dependency local dev - UNLESS GRAPH_STRICT is set or the
// deployment declares production, in which case the process refuses to start rather than
// silently dropping persistence: data that "works" in the demo but is lost on restart is
// its own kind of incident. A configuration the database contradicts never falls back.
func storeFactory(ctx context.Context, cfg config.Config, cl *closers) (graph.StoreFactory, string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	db, err := openGraphPool(cfg.PostgresDSN)
	if err != nil {
		return memoryFallback(cfg, err)
	}
	store, err := func() (string, error) {
		if err := db.PingContext(probeCtx); err != nil {
			return "", fmt.Errorf("ping postgres: %w", err)
		}
		store, err := resolveGraphStore(probeCtx, db, cfg.GraphStore)
		if err != nil || store != graphStoreAGE {
			return store, err
		}
		s, err := age.OpenOrCreate(probeCtx, cfg.PostgresDSN, cfg.AGEGraph)
		if err != nil {
			return "", err
		}
		_ = s.Close()
		return store, nil
	}()
	if err != nil {
		_ = db.Close()
		return memoryFallback(cfg, err)
	}
	cl.add(func() { _ = db.Close() })

	// A write that changes nothing but last_seen rewrites it only once it is this stale: a
	// connector resyncing an unchanged estate writes almost nothing.
	refresh := age.StampRefresh(cfg.GraphTTL)
	if store == graphStoreTables {
		if cfg.AnalyzerDBPaths {
			return nil, "", errors.New("ANALYZER_DB_PATHS finds paths with Apache AGE's Cypher, and the graph is in plain tables " +
				"(GRAPH_STORE=" + cfg.GraphStore + "), which find none in the database: unset it - the in-process path finder is the default")
		}
		slog.Info("graph core: plain PostgreSQL tables (a schema per tenant)", "graph_store", cfg.GraphStore, "default_schema", tablesSchema(cfg.AGEGraph))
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
	slog.Info("graph core: Apache AGE (per-tenant graphs)", "graph_store", cfg.GraphStore, "default_graph", cfg.AGEGraph)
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
	return func(context.Context, string) (graph.Store, error) {
		return memory.New(), nil
	}, backendMemoryDegraded, nil
}
