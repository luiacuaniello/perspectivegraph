package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/graphcopy"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/internal/tenant"
)

// runCopyGraph copies tenants' graphs from Apache AGE into plain tables
// (docs/adr/0001-graph-storage.md): what moving a deployment to GRAPH_STORE=tables takes.
//
// It runs with the engine stopped: a replica still writing to AGE after the copy writes
// where the engine will no longer read. Each AGE graph is read whole under its write lock
// and never written. Its copy goes into the schema the engine opens for the tenant with
// GRAPH_STORE=tables, in one transaction, and is read back and compared with what was read
// before that transaction commits. A tenant whose tables hold a graph already is refused,
// not merged into. With -dry-run every graph is copied and checked, and none kept.
func runCopyGraph(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("copy-graph", flag.ContinueOnError)
	fs.SetOutput(out)
	one := fs.String("tenant", "", "copy this tenant's graph (the default tenant is \"default\")")
	all := fs.Bool("all", false, "copy every tenant's graph Apache AGE holds")
	dryRun := fs.Bool("dry-run", false, "copy and check each graph, and keep none")
	fs.Usage = func() {
		fmt.Fprintln(out, "usage: perspectivegraph copy-graph (-tenant NAME | -all) [-dry-run]")
		fmt.Fprintln(out, "Copies graphs from Apache AGE into the plain tables GRAPH_STORE=tables runs on; run it with the engine stopped.")
		fmt.Fprintln(out, "The database and AGE_GRAPH_NAME come from the environment, as the server reads them.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("copy-graph: unexpected argument %q", fs.Arg(0))
	}
	if (*one != "") == *all {
		return errors.New("copy-graph: name the graphs to copy, with -tenant NAME or -all")
	}

	cfg := config.Load()
	db, err := openGraphPool(cfg.PostgresDSN)
	if err != nil {
		return fmt.Errorf("copy-graph: %w", err)
	}
	defer func() { _ = db.Close() }()
	// A whole graph, read and written over a network: generous but bounded.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	tenants := []string{tenant.Normalize(*one)}
	if *all {
		if tenants, err = ageTenants(ctx, db, cfg.AGEGraph); err != nil {
			return fmt.Errorf("copy-graph: %w", err)
		}
	}
	failed := 0
	for _, t := range tenants {
		name := graphName(cfg, t)
		res, err := copyTenant(ctx, cfg, db, name, !*dryRun)
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s (graph %s): not copied: %v\n", t, name, err)
			continue
		}
		fmt.Fprintf(out, "%s (graph %s -> schema %s): %s\n", t, name, tablesSchema(name), describeCopy(res))
	}
	if failed > 0 {
		return fmt.Errorf("copy-graph: %d of %d graphs not copied", failed, len(tenants))
	}
	if !*dryRun {
		fmt.Fprintln(out, "Every graph is copied: start the engine with GRAPH_STORE=tables (Helm: graph.store).")
	}
	return nil
}

// ageTenants lists the tenants whose graphs Apache AGE holds: the graph AGE_GRAPH_NAME names
// is the default tenant's, and AGE_GRAPH_NAME_<tenant> that tenant's.
func ageTenants(ctx context.Context, db *sql.DB, base string) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT name::text FROM ag_catalog.ag_graph ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list the Apache AGE graphs - is AGE installed here? %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if name == base {
			out = append(out, graph.DefaultTenant)
		} else if t, ok := strings.CutPrefix(name, base+"_"); ok {
			out = append(out, t)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no Apache AGE graph is named %s or %s_<tenant>: is AGE_GRAPH_NAME the engine's?", base, base)
	}
	return out, nil
}

// copyTenant copies the AGE graph name into the schema the engine opens for it on plain
// tables, and keeps the copy if commit is set.
func copyTenant(ctx context.Context, cfg config.Config, db *sql.DB, name string, commit bool) (graphcopy.Result, error) {
	from, err := age.Open(ctx, cfg.PostgresDSN, name)
	if err != nil {
		return graphcopy.Result{}, err
	}
	defer func() { _ = from.Close() }()
	to, err := relational.New(db, tablesSchema(name))
	if err != nil {
		return graphcopy.Result{}, err
	}
	return graphcopy.Copy(ctx, from, to, commit)
}

// describeCopy is one line on what a copy carried, or would have.
func describeCopy(res graphcopy.Result) string {
	var b strings.Builder
	if res.Committed {
		b.WriteString("copied ")
	} else {
		b.WriteString("checked, and kept nothing (-dry-run): it would copy ")
	}
	fmt.Fprintf(&b, "%d nodes, %d edges, %d parked edges and %d origins, at graph version %d",
		res.Nodes, res.Edges, res.Parked, res.Origins, res.Version)
	if res.MergedNodes > 0 {
		fmt.Fprintf(&b, "; %d vertices AGE kept for a node under another label merged into it", res.MergedNodes)
	}
	if res.MergedEdges > 0 {
		fmt.Fprintf(&b, "; %d copies of an edge AGE held more than once merged", res.MergedEdges)
	}
	if res.Dropped > 0 {
		fmt.Fprintf(&b, "; %d elements outside the ontology left out", res.Dropped)
	}
	if res.Legacy {
		b.WriteString("; AGE kept no provenance, so every element has the origin nobody recorded")
	}
	return b.String()
}
