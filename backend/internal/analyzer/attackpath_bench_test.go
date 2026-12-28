package analyzer

import (
	"context"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// genLayeredGraph builds a deterministic, scale-test attack surface: `layers`
// ranks of `width` nodes, every node wired forward to `fanout` nodes in the next
// rank with a pseudo-random exploit probability. The first `seeds` nodes of rank 0
// are internet-exposed; the last `jewels` nodes of the final rank are crown jewels.
// It is the synthetic load the pathfinding benchmarks scale up - large but bounded
// (a DAG), so a result is reproducible from `seed` and independent of wall clock.
func genLayeredGraph(seeds, jewels, layers, width, fanout int, seed int64) graph.Snapshot {
	rng := rand.New(rand.NewSource(seed))
	var snap graph.Snapshot

	id := func(layer, i int) string { return fmt.Sprintf("n-%d-%d", layer, i) }

	for l := 0; l < layers; l++ {
		for i := 0; i < width; i++ {
			n := ontology.Node{
				ID:         id(l, i),
				Label:      ontology.LabelContainer,
				Name:       id(l, i),
				Properties: map[string]any{},
			}
			if l == 0 && i < seeds {
				n.Properties[ontology.PropInternetExposed] = true
			}
			if l == layers-1 && i >= width-jewels {
				n.Properties[ontology.PropCrownJewel] = true
			}
			snap.Nodes = append(snap.Nodes, n)
		}
	}

	for l := 0; l < layers-1; l++ {
		for i := 0; i < width; i++ {
			for f := 0; f < fanout; f++ {
				to := rng.Intn(width)
				p := 0.2 + rng.Float64()*0.8 // (0.2, 1.0]
				snap.Edges = append(snap.Edges, ontology.Edge{
					Type:               ontology.EdgeConnectsTo,
					From:               id(l, i),
					To:                 id(l+1, to),
					ExploitProbability: p,
					Properties:         map[string]any{},
				})
			}
		}
	}
	return snap
}

// BenchmarkFindCriticalPaths measures the per-pass pathfinding cost as the graph
// and the number of entry points grow - the dimension that stresses the analyzer.
// Run: go test ./internal/analyzer -bench BenchmarkFindCriticalPaths -benchmem
func BenchmarkFindCriticalPaths(b *testing.B) {
	cases := []struct {
		name                              string
		seeds, jewels, layers, width, fan int
	}{
		{"small_8seeds", 8, 8, 6, 200, 4},
		{"medium_32seeds", 32, 16, 8, 500, 4},
		{"large_64seeds", 64, 32, 10, 1000, 5},
	}
	for _, c := range cases {
		snap := genLayeredGraph(c.seeds, c.jewels, c.layers, c.width, c.fan, 42)
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = FindCriticalPaths(snap)
			}
		})
	}
}

// BenchmarkBesideDecided measures what decisions add to a pass: the search behind each route
// somebody suppressed or refuted, for a growing share of the routes listed. Run:
// go test ./internal/analyzer -run '^$' -bench BenchmarkBesideDecided
func BenchmarkBesideDecided(b *testing.B) {
	snap := genLayeredGraph(64, 32, 10, 1000, 5, 42)
	found := FindCriticalPaths(snap)
	for _, n := range []int{1, 50, 500} {
		decided := map[string]bool{}
		for _, p := range found[:n] {
			decided[p.ID] = true
		}
		b.Run(fmt.Sprintf("%d_decided", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = besideDecided(context.Background(), snap, found, decided)
			}
		})
	}
}

// BenchmarkPathfindWorkers isolates the parallelism speedup: the same graph, the
// same result, run with a growing worker count. Run:
// go test ./internal/analyzer -bench BenchmarkPathfindWorkers
func BenchmarkPathfindWorkers(b *testing.B) {
	snap := genLayeredGraph(64, 32, 10, 1000, 5, 42)
	defer SetPathWorkers(0) // restore auto for any later test
	for _, w := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers_%d", w), func(b *testing.B) {
			SetPathWorkers(w)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = FindCriticalPaths(snap)
			}
		})
	}
}

// BenchmarkRiskSimulation measures the Monte Carlo as a pass runs it - headline, credible
// band and attacker profiles, spread over every core - on the graphs the pathfinding
// benchmark uses. It is most of a pass: pathfinding is the smaller cost. Run:
// go test ./internal/analyzer -run '^$' -bench BenchmarkRiskSimulation -benchtime 1x
func BenchmarkRiskSimulation(b *testing.B) {
	cases := []struct {
		name                              string
		seeds, jewels, layers, width, fan int
	}{
		{"small_8seeds", 8, 8, 6, 200, 4},
		{"medium_32seeds", 32, 16, 8, 500, 4},
		{"large_64seeds", 64, 32, 10, 1000, 5},
	}
	ctx := context.Background()
	for _, c := range cases {
		snap := genLayeredGraph(c.seeds, c.jewels, c.layers, c.width, c.fan, 42)
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := SimulateRiskWith(ctx, snap, DefaultRiskIterations, 1, RiskOptions{Parallel: true}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkRiskSimulationWorkers isolates the Monte Carlo's parallel speedup: the same
// graph and the same result (TestRiskSimulationSameForAnyWorkerCount) with a growing
// worker count. Run:
// go test ./internal/analyzer -run '^$' -bench BenchmarkRiskSimulationWorkers -benchtime 1x
func BenchmarkRiskSimulationWorkers(b *testing.B) {
	snap := genLayeredGraph(32, 16, 8, 500, 4, 42)
	defer SetPathWorkers(0) // restore auto for any later test
	ctx := context.Background()
	for _, w := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers_%d", w), func(b *testing.B) {
			SetPathWorkers(w)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := SimulateRiskWith(ctx, snap, DefaultRiskIterations, 1, RiskOptions{Parallel: true}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPassGrowth is the compute of one analyzer pass as the graph grows, on the
// layered graphs the growth table in docs/SCALE.md is measured on, 10k to 100k nodes:
// pathfinding, then the Monte Carlo as a pass runs it. It reports the two halves apart
// (pathfind-s, risk-s) because they grow differently - pathfinding is per-seed Dijkstra
// over a sparse graph, the simulation is trials times edges - and the simulation is most
// of the pass. About forty seconds on an 8-core laptop. Run: make bench
func BenchmarkPassGrowth(b *testing.B) {
	ctx := context.Background()
	for _, width := range []int{1000, 2500, 5000, 10000} {
		snap := genLayeredGraph(64, 32, 10, width, 5, 42)
		b.Run(fmt.Sprintf("%dk_nodes", len(snap.Nodes)/1000), func(b *testing.B) {
			b.ReportAllocs()
			var pathfind, risk time.Duration
			for i := 0; i < b.N; i++ {
				t := time.Now()
				_ = FindCriticalPaths(snap)
				pathfind += time.Since(t)
				t = time.Now()
				if _, err := SimulateRiskWith(ctx, snap, DefaultRiskIterations, 1, RiskOptions{Parallel: true}); err != nil {
					b.Fatal(err)
				}
				risk += time.Since(t)
			}
			b.ReportMetric(pathfind.Seconds()/float64(b.N), "pathfind-s")
			b.ReportMetric(risk.Seconds()/float64(b.N), "risk-s")
		})
	}
}
