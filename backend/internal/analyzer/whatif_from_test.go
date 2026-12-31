package analyzer

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
)

// WhatIfFrom exists so a caller proving several cuts runs the uncut simulation once. It
// is only worth having if it changes nothing: given the same simulation WhatIf would have
// run, the result must be identical, field for field.
func TestWhatIfFromMatchesWhatIf(t *testing.T) {
	ctx := context.Background()
	snap := genLayeredGraph(4, 3, 4, 20, 3, 7)
	paths := FindCriticalPaths(snap)
	if len(paths) == 0 {
		t.Fatal("the test graph has no critical path to cut")
	}
	cut := []EdgeCut{{From: paths[0].Steps[0].From, To: paths[0].Steps[0].To}}

	want, err := WhatIf(ctx, snap, cut, 300, 9)
	if err != nil {
		t.Fatal(err)
	}
	before, err := SimulateRisk(ctx, snap, 300, 9)
	if err != nil {
		t.Fatal(err)
	}
	got, err := WhatIfFrom(ctx, snap, before, cut, 300, 9)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("WhatIfFrom differs from WhatIf:\n got  %+v\n want %+v", got.AfterRisk, want.AfterRisk)
	}
}

// endsAt is a context whose time is over from the nth time that somebody asks.
type endsAt struct {
	context.Context
	n, asked atomic.Int64
}

func (c *endsAt) Err() error {
	if c.asked.Add(1) >= c.n.Load() {
		return context.DeadlineExceeded
	}
	return nil
}

// A comparison that runs out of time is an error, wherever it does. A list that stops short has
// fewer routes in it, and the cut would look as if it had closed the missing ones.
func TestAWhatIfThatRunsOutOfTimeIsAnError(t *testing.T) {
	snap := genLayeredGraph(4, 3, 4, 20, 3, 7)
	decided := map[string]bool{}
	for _, p := range FindCriticalPaths(snap) {
		decided[p.ID] = true
	}
	point := RiskOptions{PointOnly: true, Decided: decided}
	before, err := SimulateRiskWith(context.Background(), snap, 100, 9, point)
	if err != nil {
		t.Fatal(err)
	}
	run := func(n int64) (WhatIfResult, int64, error) {
		ctx := &endsAt{Context: context.Background()}
		ctx.n.Store(n)
		res, err := WhatIfFromWith(ctx, snap, before, nil, 100, 9, point)
		return res, ctx.asked.Load(), err
	}
	whole, asked, err := run(1 << 60)
	if err != nil || len(whole.Before) <= len(decided) || len(whole.After) != len(whole.Before) {
		t.Fatalf("with time enough: %d routes before and %d after, %d decided, %v", len(whole.Before), len(whole.After), len(decided), err)
	}
	for n := int64(1); n <= asked; n++ {
		if res, _, err := run(n); err == nil {
			t.Fatalf("out of time at question %d of %d: no error, and %d routes before, %d after", n, asked, len(res.Before), len(res.After))
		}
	}
}

// `seed` is documented as the way to reproduce a simulation, and the whole of one - the
// credible band included - must come out the same for the same seed. The band used to
// differ on every call.
func TestSimulateRiskIsReproducibleFromItsSeed(t *testing.T) {
	snap := genLayeredGraph(4, 3, 4, 20, 3, 7)
	first, err := SimulateRisk(context.Background(), snap, 300, 9)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		again, err := SimulateRisk(context.Background(), snap, 300, 9)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(again, first) {
			t.Fatalf("run %d differs from the first with the same seed: band [%v, %v] vs [%v, %v]",
				i+2, again.SensitivityLow, again.SensitivityHigh, first.SensitivityLow, first.SensitivityHigh)
		}
	}
}
