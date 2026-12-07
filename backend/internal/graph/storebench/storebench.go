// Package storebench is the benchmark the graph stores share, so that Apache AGE and the
// relational store are measured by the same code on the same graph: the numbers in
// docs/adr/0001-graph-storage.md come from it (make bench-storage).
//
// It writes the analyzer benchmarks' layered graph into an empty graph - nodes in batches
// of 1,500, edges in batches of 3,000, as the chunks of a large event arrive - then reads it
// back whole, as a pass without ANALYZER_INCREMENTAL does, and as a delta with nothing in
// it, as an incremental pass over an unchanged graph does; writes it all again unchanged,
// as a connector's next run does; and finally writes small events that each change a few
// dozen elements, as a CI gate's ingest does.
package storebench

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// Store is what the benchmark needs of a store.
type Store interface {
	graph.Store
	graph.BatchWriter
	graph.DeltaStore
	graph.SharedVersioner
}

// Case is one graph the benchmark writes.
type Case struct {
	Name   string
	Width  int // nodes per layer, ten layers
	Labels []ontology.Label
}

// Cases are the graphs the stores are measured on: 10k nodes and 45k edges, 25k and 112k,
// the 25k graph again with its nodes dealt over all twenty labels - an estate spreads its
// vertices over every label, and on AGE an edge's ends are looked up in every label's
// table - and 100k nodes and 450k edges.
var Cases = []Case{
	{"10k_nodes", 1000, []ontology.Label{ontology.LabelContainer}},
	{"25k_nodes", 2500, []ontology.Label{ontology.LabelContainer}},
	{"25k_nodes_20_labels", 2500, EveryLabel},
	{"100k_nodes", 10000, []ontology.Label{ontology.LabelContainer}},
}

// Graph is the case's graph.
func (c Case) Graph() ([]ontology.Node, []ontology.Edge) {
	return LayeredGraph(64, 32, 10, c.Width, 5, 42, c.Labels)
}

// Cost is what one run measured.
type Cost struct {
	Nodes, Edges                  time.Duration
	FirstMsPerEdge, LastMsPerEdge float64
	Snapshot, Delta, Resync       time.Duration
	Event                         time.Duration // the mean of the small events
	Bytes                         int64         // on disk, indexes included; 0 if not measured
}

// events is how many small events Measure writes, and what each changes.
const (
	events        = 50
	nodesPerEvent = 20
	edgesPerEvent = 40
	nodeBatchSize = 1500
	edgeBatchSize = 3000
)

// Measure writes nodes and edges into s, an empty graph, and reads them back. It fails
// when the graph read back is not the graph written - a benchmark that wrote nothing would
// report the best rates of all - and when an unchanged resync moves the graph's version.
func Measure(ctx context.Context, b testing.TB, s Store, nodes []ontology.Node, edges []ontology.Edge) Cost {
	b.Helper()
	var c Cost
	start := time.Now()
	for i := 0; i < len(nodes); i += nodeBatchSize {
		if err := s.UpsertBatch(ctx, nodes[i:min(i+nodeBatchSize, len(nodes))], nil); err != nil {
			b.Fatal(err)
		}
	}
	c.Nodes = time.Since(start)

	fifth := (len(edges) + 4) / 5
	start = time.Now()
	for i := 0; i < len(edges); i += fifth {
		end := min(i+fifth, len(edges))
		t := time.Now()
		for j := i; j < end; j += edgeBatchSize {
			if err := s.UpsertBatch(ctx, nil, edges[j:min(j+edgeBatchSize, end)]); err != nil {
				b.Fatal(err)
			}
		}
		perEdge := time.Since(t).Seconds() * 1000 / float64(end-i)
		if i == 0 {
			c.FirstMsPerEdge = perEdge
		}
		c.LastMsPerEdge = perEdge
	}
	c.Edges = time.Since(start)

	start = time.Now()
	snap, err := s.Snapshot(ctx)
	if err != nil {
		b.Fatal(err)
	}
	c.Snapshot = time.Since(start)
	if len(snap.Nodes) != len(nodes) || len(snap.Edges) != len(edges) {
		b.Fatalf("read back %d nodes and %d edges, wrote %d and %d", len(snap.Nodes), len(snap.Edges), len(nodes), len(edges))
	}

	start = time.Now()
	if _, err := s.SnapshotSince(ctx, time.Now().Add(time.Hour).Unix()); err != nil {
		b.Fatal(err)
	}
	c.Delta = time.Since(start)

	// A resync of an estate that did not change - a connector's next run: every row is
	// found and none is written, and the graph's version stays where it was.
	before, err := s.GraphVersion(ctx)
	if err != nil {
		b.Fatal(err)
	}
	start = time.Now()
	for i := 0; i < len(nodes); i += nodeBatchSize {
		if err := s.UpsertBatch(ctx, nodes[i:min(i+nodeBatchSize, len(nodes))], nil); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < len(edges); i += edgeBatchSize {
		if err := s.UpsertBatch(ctx, nil, edges[i:min(i+edgeBatchSize, len(edges))]); err != nil {
			b.Fatal(err)
		}
	}
	c.Resync = time.Since(start)
	after, err := s.GraphVersion(ctx)
	if err != nil || after != before {
		b.Fatalf("a resync of an unchanged graph moved its version %d -> %d (%v)", before, after, err)
	}

	// Small events on the full graph, each changing a property of twenty nodes and the
	// probability of forty edges: what a CI gate's ingest costs once the estate is loaded.
	start = time.Now()
	for i := 0; i < events; i++ {
		ns := make([]ontology.Node, nodesPerEvent)
		for j := range ns {
			n := nodes[(i*nodesPerEvent+j)%len(nodes)]
			n.Properties = map[string]any{"rev": i + 1}
			ns[j] = n
		}
		es := make([]ontology.Edge, edgesPerEvent)
		for j := range es {
			e := edges[(i*edgesPerEvent+j)%len(edges)]
			e.ExploitProbability = 0.2 + float64((i+j)%8)/10
			es[j] = e
		}
		if err := s.UpsertBatch(ctx, ns, es); err != nil {
			b.Fatal(err)
		}
	}
	c.Event = time.Since(start) / events
	if v, err := s.GraphVersion(ctx); err != nil || v == after {
		b.Fatalf("%d changing events left the graph's version at %d (%v)", events, v, err)
	}
	return c
}

// SchemaBytes is how much disk a schema's tables take, their indexes and TOAST included:
// a graph's size, on either store.
func SchemaBytes(ctx context.Context, db *sql.DB, schema string) (int64, error) {
	var n sql.NullInt64
	err := db.QueryRowContext(ctx, `SELECT sum(pg_total_relation_size(c.oid))
		FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
		WHERE s.nspname = $1 AND c.relkind = 'r'`, schema).Scan(&n)
	return n.Int64, err
}

// Report reports the cost as the benchmark's metrics.
func (c Cost) Report(b *testing.B, nodes, edges int) {
	b.ReportMetric(float64(nodes)/c.Nodes.Seconds(), "nodes/s")
	b.ReportMetric(float64(edges)/c.Edges.Seconds(), "edges/s")
	b.ReportMetric(c.FirstMsPerEdge, "first-ms/edge")
	b.ReportMetric(c.LastMsPerEdge, "last-ms/edge")
	b.ReportMetric(c.Snapshot.Seconds(), "snapshot-s")
	b.ReportMetric(c.Delta.Seconds()*1000, "delta-ms")
	b.ReportMetric(c.Resync.Seconds(), "resync-s")
	b.ReportMetric(c.Event.Seconds()*1000, "event-ms")
	if c.Bytes > 0 {
		b.ReportMetric(float64(c.Bytes)/(1<<20), "MB")
	}
}

// LayeredGraph is the analyzer benchmarks' layered graph (genLayeredGraph there), with
// duplicate edges dropped: a store merges them, and Measure checks that every edge it
// wrote is there to read back.
func LayeredGraph(seeds, jewels, layers, width, fanout int, seed int64, labels []ontology.Label) ([]ontology.Node, []ontology.Edge) {
	rng := rand.New(rand.NewSource(seed)) // #nosec G404 -- deterministic PRNG so every run writes the same graph, not security-sensitive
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

// EveryLabel is the ontology's vertex labels.
var EveryLabel = []ontology.Label{
	ontology.LabelVirtualMachine, ontology.LabelFunction, ontology.LabelContainer, ontology.LabelVPC,
	ontology.LabelLoadBalancer, ontology.LabelDatabase, ontology.LabelBucket, ontology.LabelAPI,
	ontology.LabelRepository, ontology.LabelImage, ontology.LabelPackage, ontology.LabelLibrary,
	ontology.LabelUser, ontology.LabelIAMRole, ontology.LabelServiceAccount, ontology.LabelIdentityProvider,
	ontology.LabelCVE, ontology.LabelWeakness, ontology.LabelMisconfiguration, ontology.LabelSecret,
}
