package age

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// BenchmarkAGEWrite measures Apache AGE as the graph grows. It writes the layered graph the
// analyzer benchmarks use into a graph of its own - nodes in batches of 1,500, edges in
// batches of 3,000, as the chunks of a large event arrive - then reads it back whole, as a
// pass without ANALYZER_INCREMENTAL does, as a delta with nothing in it, as an incremental
// pass over an unchanged graph does, and writes it all again unchanged, as a connector's
// next run does (resync-s).
//
// first-ms/edge and last-ms/edge are the cost of an edge over the first and over the last
// fifth of the edges, and the pair to watch: they must stay level. Written with Cypher's
// SET, an edge cost more the more edges the graph already held - AGE finds the row a SET
// changes by scanning its label's table - and on the 25k-node graph the last fifth cost
// almost five times the first. docs/SCALE.md has both tables.
//
// It needs PostgreSQL with AGE: PERSPECTIVE_TEST_POSTGRES_DSN, by default the compose
// database. It skips without one, and drops the graph it wrote. The three graphs take
// under half a minute on a laptop. Run: make bench-age
func BenchmarkAGEWrite(b *testing.B) {
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		width  int
		labels []ontology.Label
	}{
		{"10k_nodes", 1000, []ontology.Label{ontology.LabelContainer}},
		{"25k_nodes", 2500, []ontology.Label{ontology.LabelContainer}},
		// An estate spreads its vertices over every label, and an edge's ends are looked up
		// in every label's table: the same graph, its nodes dealt over all twenty.
		{"25k_nodes_20_labels", 2500, everyLabel},
	} {
		nodes, edges := layeredGraph(64, 32, 10, c.width, 5, 42, c.labels)
		b.Run(c.name, func(b *testing.B) {
			var cost writeCost
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				s := emptyGraph(ctx, b, dsn, "bench_age_"+c.name)
				b.StartTimer()
				cost = writeAndRead(ctx, b, s, nodes, edges)
				b.StopTimer()
				dropGraph(ctx, b, s)
				b.StartTimer()
			}
			b.ReportMetric(float64(len(nodes))/cost.nodes.Seconds(), "nodes/s")
			b.ReportMetric(float64(len(edges))/cost.edges.Seconds(), "edges/s")
			b.ReportMetric(cost.firstMsPerEdge, "first-ms/edge")
			b.ReportMetric(cost.lastMsPerEdge, "last-ms/edge")
			b.ReportMetric(cost.snapshot.Seconds(), "snapshot-s")
			b.ReportMetric(cost.delta.Seconds()*1000, "delta-ms")
			b.ReportMetric(cost.resync.Seconds(), "resync-s")
		})
	}
}

// writeCost is what one run of BenchmarkAGEWrite measured.
type writeCost struct {
	nodes, edges                  time.Duration
	firstMsPerEdge, lastMsPerEdge float64
	snapshot, delta, resync       time.Duration
}

// writeAndRead writes nodes and then edges into s, timing the edges a fifth at a time, and
// reads the graph back. It fails when the graph read back is not the graph written: a
// benchmark that wrote nothing would report the best rates of all.
func writeAndRead(ctx context.Context, b *testing.B, s *Store, nodes []ontology.Node, edges []ontology.Edge) writeCost {
	b.Helper()
	var c writeCost
	start := time.Now()
	for i := 0; i < len(nodes); i += 1500 {
		if err := s.UpsertBatch(ctx, nodes[i:min(i+1500, len(nodes))], nil); err != nil {
			b.Fatal(err)
		}
	}
	c.nodes = time.Since(start)

	fifth := (len(edges) + 4) / 5
	start = time.Now()
	for i := 0; i < len(edges); i += fifth {
		end := min(i+fifth, len(edges))
		t := time.Now()
		for j := i; j < end; j += 3000 {
			if err := s.UpsertBatch(ctx, nil, edges[j:min(j+3000, end)]); err != nil {
				b.Fatal(err)
			}
		}
		perEdge := time.Since(t).Seconds() * 1000 / float64(end-i)
		if i == 0 {
			c.firstMsPerEdge = perEdge
		}
		c.lastMsPerEdge = perEdge
	}
	c.edges = time.Since(start)

	start = time.Now()
	snap, err := s.Snapshot(ctx)
	if err != nil {
		b.Fatal(err)
	}
	c.snapshot = time.Since(start)
	if len(snap.Nodes) != len(nodes) || len(snap.Edges) != len(edges) {
		b.Fatalf("read back %d nodes and %d edges, wrote %d and %d", len(snap.Nodes), len(snap.Edges), len(nodes), len(edges))
	}

	start = time.Now()
	if _, err := s.SnapshotSince(ctx, time.Now().Add(time.Hour).Unix()); err != nil {
		b.Fatal(err)
	}
	c.delta = time.Since(start)

	// A resync of an estate that did not change - a connector's next run: every row is
	// found and none is written, and the graph's version stays where it was.
	before, err := s.GraphVersion(ctx)
	if err != nil {
		b.Fatal(err)
	}
	start = time.Now()
	for i := 0; i < len(nodes); i += 1500 {
		if err := s.UpsertBatch(ctx, nodes[i:min(i+1500, len(nodes))], nil); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < len(edges); i += 3000 {
		if err := s.UpsertBatch(ctx, nil, edges[i:min(i+3000, len(edges))]); err != nil {
			b.Fatal(err)
		}
	}
	c.resync = time.Since(start)
	if after, err := s.GraphVersion(ctx); err != nil || after != before {
		b.Fatalf("a resync of an unchanged graph moved its version %d -> %d (%v)", before, after, err)
	}
	return c
}

// emptyGraph opens a store on an empty graph of this name. Whatever an interrupted earlier
// run left is dropped first, so no rate is measured on top of another run's rows; and the
// store is opened again after the drop, because a store remembers the label indexes it has
// created and the drop took them away.
func emptyGraph(ctx context.Context, b *testing.B, dsn, name string) *Store {
	b.Helper()
	setup, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// A graph can only be created where AGE is an extension of the database. The compose
	// database has it; a bare Postgres+AGE image does not, and a managed server may refuse
	// the statement while already having it - OpenOrCreate settles which.
	if db, err := sql.Open("postgres", dsn); err == nil {
		_, _ = db.ExecContext(setup, `CREATE EXTENSION IF NOT EXISTS age`)
		_ = db.Close()
	}
	old, err := OpenOrCreate(setup, dsn, name)
	if err != nil {
		b.Skipf("no PostgreSQL with AGE at PERSPECTIVE_TEST_POSTGRES_DSN: %v", err)
	}
	dropGraph(ctx, b, old)
	s, err := OpenOrCreate(setup, dsn, name)
	if err != nil {
		b.Fatal(err)
	}
	return s
}

// dropGraph drops the store's graph and closes the store.
func dropGraph(ctx context.Context, b *testing.B, s *Store) {
	b.Helper()
	err := s.withAGE(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `SELECT drop_graph($1, true)`, s.graph)
		return err
	})
	_ = s.Close()
	if err != nil {
		b.Fatalf("dropping graph %s: %v", s.graph, err)
	}
}

// layeredGraph is the analyzer benchmarks' layered graph (genLayeredGraph there), with
// duplicate edges dropped: a store merges them, and the benchmark checks that every edge
// it wrote is there to read back.
func layeredGraph(seeds, jewels, layers, width, fanout int, seed int64, labels []ontology.Label) ([]ontology.Node, []ontology.Edge) {
	rng := rand.New(rand.NewSource(seed))
	id := func(layer, i int) string { return fmt.Sprintf("n-%d-%d", layer, i) }
	var nodes []ontology.Node
	for l := 0; l < layers; l++ {
		for i := 0; i < width; i++ {
			n := ontology.Node{ID: id(l, i), Label: labels[(l*width+i)%len(labels)], Name: id(l, i), Properties: map[string]any{}}
			if l == 0 && i < seeds {
				n.Properties[ontology.PropInternetExposed] = true
			}
			if l == layers-1 && i >= width-jewels {
				n.Properties[ontology.PropCrownJewel] = true
			}
			nodes = append(nodes, n)
		}
	}
	var edges []ontology.Edge
	seen := map[[2]string]bool{}
	for l := 0; l < layers-1; l++ {
		for i := 0; i < width; i++ {
			for f := 0; f < fanout; f++ {
				to := rng.Intn(width)
				p := 0.2 + rng.Float64()*0.8
				k := [2]string{id(l, i), id(l+1, to)}
				if seen[k] {
					continue
				}
				seen[k] = true
				edges = append(edges, ontology.Edge{Type: ontology.EdgeConnectsTo, From: k[0], To: k[1], ExploitProbability: p, Properties: map[string]any{}})
			}
		}
	}
	return nodes, edges
}

// everyLabel is the ontology's vertex labels.
var everyLabel = []ontology.Label{
	ontology.LabelVirtualMachine, ontology.LabelFunction, ontology.LabelContainer, ontology.LabelVPC,
	ontology.LabelLoadBalancer, ontology.LabelDatabase, ontology.LabelBucket, ontology.LabelAPI,
	ontology.LabelRepository, ontology.LabelImage, ontology.LabelPackage, ontology.LabelLibrary,
	ontology.LabelUser, ontology.LabelIAMRole, ontology.LabelServiceAccount, ontology.LabelIdentityProvider,
	ontology.LabelCVE, ontology.LabelWeakness, ontology.LabelMisconfiguration, ontology.LabelSecret,
}
