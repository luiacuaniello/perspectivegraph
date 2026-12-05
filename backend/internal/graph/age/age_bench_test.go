package age

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/storebench"
)

// BenchmarkAGEWrite measures Apache AGE as the graph grows, with the benchmark the relational
// store runs too (storebench): the layered graph the analyzer benchmarks use, written into a
// graph of its own as the chunks of a large event arrive, read back whole and as an empty
// delta, written again unchanged as a connector's next run does (resync-s), and changed by
// small events as a CI gate's ingest does (event-ms).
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
	for _, c := range storebench.Cases {
		nodes, edges := c.Graph()
		b.Run(c.Name, func(b *testing.B) {
			var cost storebench.Cost
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				s := emptyGraph(ctx, b, dsn, "bench_age_"+c.Name)
				b.StartTimer()
				cost = storebench.Measure(ctx, b, s, nodes, edges)
				b.StopTimer()
				var err error
				if cost.Bytes, err = storebench.SchemaBytes(ctx, s.db, s.graph); err != nil {
					b.Fatal(err)
				}
				dropGraph(ctx, b, s)
				b.StartTimer()
			}
			cost.Report(b, len(nodes), len(edges))
		})
	}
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
