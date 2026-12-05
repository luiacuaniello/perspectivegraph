package relational

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/luiacuaniello/perspectivegraph/internal/graph/storebench"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// BenchmarkRelationalWrite is BenchmarkAGEWrite on plain tables: the same graphs, written,
// read and written again by the same code (storebench), so the two can be read side by
// side - docs/adr/0001-graph-storage.md does.
//
// It needs a PostgreSQL, any: PERSPECTIVE_TEST_POSTGRES_DSN, by default the compose
// database. It skips without one, and drops the schema it wrote. Run: make bench-storage
func BenchmarkRelationalWrite(b *testing.B) {
	dsn := os.Getenv("PERSPECTIVE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=localhost port=5432 user=perspective password=perspective dbname=perspectivegraph sslmode=disable"
	}
	ctx := context.Background()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		b.Skipf("no PostgreSQL at PERSPECTIVE_TEST_POSTGRES_DSN: %v", err)
	}
	defer db.Close()
	ping, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(ping); err != nil {
		b.Skipf("no PostgreSQL at PERSPECTIVE_TEST_POSTGRES_DSN: %v", err)
	}
	for _, c := range storebench.Cases {
		nodes, edges := c.Graph()
		schema := "bench_relational_" + c.Name
		b.Run(c.Name, func(b *testing.B) {
			var cost storebench.Cost
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				dropSchema(ctx, b, db, schema) // whatever an interrupted earlier run left
				s, err := Open(ctx, db, schema)
				if err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				cost = storebench.Measure(ctx, b, s, nodes, edges)
				b.StopTimer()
				if cost.Bytes, err = storebench.SchemaBytes(ctx, db, schema); err != nil {
					b.Fatal(err)
				}
				dropSchema(ctx, b, db, schema)
				b.StartTimer()
			}
			cost.Report(b, len(nodes), len(edges))
		})
	}
}

// The benchmark checks what it measures - every element read back, an unchanged resync
// leaving the version where it was, changing events moving it - so it runs here once on a
// small graph, where it takes a moment, and make bench-storage cannot rot between the times
// anyone runs it.
func TestTheStorageBenchmarkRuns(t *testing.T) {
	s, _ := graphIn(t, "relational_test_bench")
	nodes, edges := storebench.LayeredGraph(4, 4, 3, 20, 2, 1, []ontology.Label{ontology.LabelContainer})
	storebench.Measure(context.Background(), t, s, nodes, edges)
}

func dropSchema(ctx context.Context, b *testing.B, db *sql.DB, schema string) {
	b.Helper()
	if _, err := db.ExecContext(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`); err != nil {
		b.Fatalf("drop %s: %v", schema, err)
	}
}
