package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/config"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/age"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/relational"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Which graphs to copy is always named: a copy of nothing, or of a guess, is not one.
func TestCopyGraphWantsItsGraphsNamed(t *testing.T) {
	for _, args := range [][]string{{}, {"-dry-run"}, {"-tenant", "acme", "-all"}, {"-all", "extra"}} {
		var out bytes.Buffer
		if err := runCopyGraph(args, &out); err == nil {
			t.Errorf("copy-graph %v ran", args)
		}
	}
}

// copy-graph -all copies every tenant's graph AGE holds into the tables GRAPH_STORE=tables
// opens for it - after a dry run that kept nothing - and a second run copies over nothing.
func TestCopyGraphCopiesEveryTenant(t *testing.T) {
	db, dsn := graphDB(t)
	ctx := context.Background()
	const base = "copygraph_test"
	for _, name := range []string{base, base + "_acme"} {
		ageGraph(t, db, name)
		dropSchemaAfter(t, db, tablesSchema(name))
		s, err := age.Open(ctx, dsn, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertBatch(ctx, []ontology.Node{
			{ID: "vm-1", Label: ontology.LabelVirtualMachine},
			{ID: "db-1", Label: ontology.LabelDatabase},
		}, []ontology.Edge{{From: "vm-1", To: "db-1", Type: ontology.EdgeConnectsTo, ExploitProbability: 0.5}}); err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("AGE_GRAPH_NAME", base)

	var out bytes.Buffer
	if err := runCopyGraph([]string{"-all", "-dry-run"}, &out); err != nil {
		t.Fatalf("dry run: %v\n%s", err, &out)
	}
	if n := strings.Count(out.String(), "kept nothing"); n != 2 || strings.Contains(out.String(), "start the engine") {
		t.Errorf("the dry run reported %d graphs checked:\n%s", n, &out)
	}
	for _, name := range []string{base, base + "_acme"} {
		if held, err := relational.Holds(ctx, db, tablesSchema(name)); err != nil || held {
			t.Errorf("the dry run kept %s: %v, %v", tablesSchema(name), held, err)
		}
	}

	out.Reset()
	if err := runCopyGraph([]string{"-all"}, &out); err != nil {
		t.Fatalf("copy: %v\n%s", err, &out)
	}
	for _, want := range []string{
		"default (graph copygraph_test -> schema tables_copygraph_test): copied 2 nodes, 1 edges",
		"acme (graph copygraph_test_acme -> schema tables_copygraph_test_acme): copied 2 nodes, 1 edges",
		"GRAPH_STORE=tables",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, &out)
		}
	}
	// The engine on plain tables now opens both.
	cfg := config.Config{AGEGraph: base, GraphStore: graphStoreTables}
	for _, tenant := range []string{"default", "acme"} {
		if err := checkGraphStore(ctx, db, cfg, graphStoreTables, tenant); err != nil {
			t.Errorf("after the copy, %s: %v", tenant, err)
		}
	}

	out.Reset()
	err := runCopyGraph([]string{"-tenant", "Acme"}, &out)
	if err == nil || !strings.Contains(err.Error(), "1 of 1 graphs not copied") || !strings.Contains(out.String(), "already holds a graph") {
		t.Errorf("a second copy = %v:\n%s", err, &out)
	}
}

// -all on a database whose AGE holds no graph of this name finds nothing to copy, and says
// so rather than reporting success.
func TestCopyGraphAllWithNothingToCopy(t *testing.T) {
	db, dsn := graphDB(t)
	ageGraph(t, db, "copygraph_other_test") // AGE installed, holding another name's graph
	t.Setenv("POSTGRES_DSN", dsn)
	t.Setenv("AGE_GRAPH_NAME", "copygraph_test_nothing")
	var out bytes.Buffer
	if err := runCopyGraph([]string{"-all"}, &out); err == nil || !strings.Contains(err.Error(), "no Apache AGE graph is named copygraph_test_nothing") {
		t.Errorf("copy-graph -all = %v:\n%s", err, &out)
	}
}
