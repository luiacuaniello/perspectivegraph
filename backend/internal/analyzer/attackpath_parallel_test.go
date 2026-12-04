package analyzer

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

// TestParallelMatchesSequential is the safety contract for the worker pool: the
// per-seed Dijkstra fan-out is a speedup, never a behavior change. The result must
// be byte-for-byte identical (same paths, same scores, same order) no matter how
// many workers ran - so parallelism can be tuned freely without affecting what the
// analyzer reports.
func TestParallelMatchesSequential(t *testing.T) {
	snap := genLayeredGraph(40, 20, 8, 400, 4, 7)
	defer SetPathWorkers(0) // restore auto for other tests

	SetPathWorkers(1)
	seq := FindCriticalPaths(snap)
	if len(seq) == 0 {
		t.Fatal("expected some critical paths in the synthetic graph")
	}

	for _, w := range []int{2, 4, 8, 16} {
		SetPathWorkers(w)
		got := FindCriticalPaths(snap)
		if len(got) != len(seq) {
			t.Fatalf("workers=%d: got %d paths, sequential had %d", w, len(got), len(seq))
		}
		for i := range seq {
			a, b := seq[i], got[i]
			if a.ID != b.ID || a.Score != b.Score || a.RuntimeConfirmed != b.RuntimeConfirmed {
				t.Fatalf("workers=%d: path %d differs: seq=(%s,%.6f) par=(%s,%.6f)",
					w, i, a.ID, a.Score, b.ID, b.Score)
			}
			if len(a.Nodes) != len(b.Nodes) {
				t.Fatalf("workers=%d: path %d node count differs: %d vs %d", w, i, len(a.Nodes), len(b.Nodes))
			}
			for j := range a.Nodes {
				if a.Nodes[j].ID != b.Nodes[j].ID {
					t.Fatalf("workers=%d: path %d node %d differs: %s vs %s", w, i, j, a.Nodes[j].ID, b.Nodes[j].ID)
				}
			}
		}
	}
}

// TestRiskSimulationSameForAnyWorkerCount holds the Monte Carlo to the same contract.
// The headline trials, the credible band's posterior samples and the attacker profiles
// are split across workers, and the result must not move by a bit: every trial is a
// pure function of its index, and every aggregate an integer count.
func TestRiskSimulationSameForAnyWorkerCount(t *testing.T) {
	snap := genLayeredGraph(4, 4, 6, 40, 2, 11)
	defer SetPathWorkers(0) // restore auto for other tests
	ctx := context.Background()

	seq, err := SimulateRiskWith(ctx, snap, 1000, 7, RiskOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// A graph every trial compromises, or none does, would split any way at all and
	// still agree: the outcome has to be uncertain for the comparison to mean anything.
	if p := seq.AnyCompromiseProbability; p <= 0.05 || p >= 0.95 {
		t.Fatalf("the synthetic graph should leave the outcome uncertain, got P(any)=%v", p)
	}
	if seq.SensitivityLow >= seq.SensitivityHigh || len(seq.ProfileCompromise) == 0 {
		t.Fatalf("expected a credible band and a profile breakdown, got %+v", seq)
	}

	// 3 and 7 split 1,000 trials and 65 band tasks unevenly; 16 is more workers than
	// most CI runners have cores.
	for _, w := range []int{1, 2, 3, 7, 16} {
		SetPathWorkers(w)
		got, err := SimulateRiskWith(ctx, snap, 1000, 7, RiskOptions{Parallel: true})
		if err != nil {
			t.Fatalf("workers=%d: %v", w, err)
		}
		if !reflect.DeepEqual(got, seq) {
			t.Fatalf("workers=%d: the simulation changed\n got %+v\nwant %+v", w, got, seq)
		}
	}
}

// TestForChunksCoversEveryIndexOnce: the split behind the parallel Monte Carlo hands
// out every index exactly once, in contiguous chunks numbered in order, and reports the
// error of the first failing chunk whichever goroutine finishes first.
func TestForChunksCoversEveryIndexOnce(t *testing.T) {
	for _, n := range []int{0, 1, 5, 64, 65, 1000} {
		for _, k := range []int{1, 2, 3, 7, 16, n + 5} {
			seen := make([]int, n)
			var mu sync.Mutex
			starts := map[int]int{}
			err := forChunks(n, k, func(c, lo, hi int) error {
				mu.Lock()
				defer mu.Unlock()
				starts[c] = lo
				for i := lo; i < hi; i++ {
					seen[i]++
				}
				return nil
			})
			if err != nil {
				t.Fatalf("n=%d k=%d: %v", n, k, err)
			}
			for i, s := range seen {
				if s != 1 {
					t.Fatalf("n=%d k=%d: index %d handed out %d times", n, k, i, s)
				}
			}
			for c := 1; c < len(starts); c++ {
				if starts[c] < starts[c-1] {
					t.Fatalf("n=%d k=%d: chunk %d starts at %d, before chunk %d at %d", n, k, c, starts[c], c-1, starts[c-1])
				}
			}
		}
	}

	first, second := errors.New("first"), errors.New("second")
	err := forChunks(100, 4, func(c, _, _ int) error {
		switch c {
		case 1:
			time.Sleep(20 * time.Millisecond) // finishes last, and still wins
			return first
		case 3:
			return second
		}
		return nil
	})
	if err != first { //nolint:errorlint // identity is the point
		t.Fatalf("want the error of the first failing chunk, got %v", err)
	}
}
