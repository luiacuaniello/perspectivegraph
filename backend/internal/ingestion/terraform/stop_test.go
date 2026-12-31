package terraform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// endsAt is what a plan is read for - a request to the gate - when its deadline passes
// partway through the reading: once the reading has taken at steps. It stands in for a
// clock, so that a test can say where the end comes and see what the reading does after it.
type endsAt struct {
	context.Context
	p    *Plan
	at   int
	done chan struct{}
}

func newEndsAt(p *Plan, at int) *endsAt {
	return &endsAt{Context: context.Background(), p: p, at: at, done: make(chan struct{})}
}

func (c *endsAt) ended() bool {
	if c.p.cost < c.at {
		return false
	}
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return true
}

func (c *endsAt) Done() <-chan struct{} { c.ended(); return c.done }

func (c *endsAt) Err() error {
	if c.ended() {
		return context.DeadlineExceeded
	}
	return nil
}

// stepsAfterTheEnd is how many steps a reading may take once what it is read for has
// ended: the step that sees the end can weigh more than one, for a long reference, and
// the values one reference has led to are still told apart (valueKey). Nothing more is
// followed, and no expression is worked out anew (specific): measured, the reading stops
// at the very step that sees the end.
const stepsAfterTheEnd = 64

// A plan's references can take the reader as many steps as the plan's size allows, which
// at the gate's 32 MiB limit was measured at 6.7 s and 3.4 GiB. When the request a plan
// is read for ends first - its deadline passes, its caller goes away - the reading stops
// at the next step, not at the budget, and the plan is not answered. Steps are counted,
// not timed: a context that ends after a given number of them stands in for the clock.
//
// Stopping means following nothing more and working out nothing new: a plan whose
// instances are each declared by a block of their own, or whose routes are, still has an
// expression to work out for each of them after the end, a step each to pay, and
// stepsAfterTheEnd is far below the thousand they would take.
func TestAReadingStopsWhenWhatItIsReadForEnds(t *testing.T) {
	for _, c := range []struct {
		name string
		plan []byte
	}{
		{"instances each in the same groups", groupsForEveryInstance(t, 1000)}, // refused at the budget
		{"a block for each instance", blockPerInstance(t, 1000)},
		{"a block for each route", blockPerRoute(t, 1000)},
	} {
		t.Run(c.name, func(t *testing.T) {
			full, err := Read(bytes.NewReader(c.plan), "", "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := full.change(ingestion.Options{}); err != nil && !errors.Is(err, errTooCostly) {
				t.Fatal(err)
			}
			for _, at := range []int{1, full.cost / 2} {
				p, err := Read(bytes.NewReader(c.plan), "", "")
				if err != nil {
					t.Fatal(err)
				}
				p.ctx = newEndsAt(p, at)
				ch, err := p.change(ingestion.Options{})
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("ended at step %d: %v, want the deadline's error", at, err)
				}
				if ch.Before != nil || ch.After != nil || ch.Unknown != nil || ch.Outside != nil || ch.Settled != nil || ch.Supposed != nil || ch.Replaced != nil {
					t.Errorf("ended at step %d, the reading still answered: %d events before, %d after", at, len(ch.Before), len(ch.After))
				}
				if p.cost > at+stepsAfterTheEnd {
					t.Errorf("ended at step %d, the reading went on to step %d (to its end it takes %d)", at, p.cost, full.cost)
				}
				t.Logf("ended at step %d of the %d it takes to its end: stopped at %d", at, full.cost, p.cost)
			}
		})
	}

	// The same through ParseChangeContext, where the steps cannot be seen: each step asks
	// the context whether it has ended, so the askings count them. Read to the budget the
	// plan asks at every step; ended at the thousandth asking it stops there, refused with
	// the context's error and not the budget's. And a caller already gone is told apart
	// from a deadline passed: the error is whichever the context gives.
	raw := groupsForEveryInstance(t, 1000)
	whole, ended := newAsking(0), newAsking(1000)
	if _, err := New().ParseChangeContext(whole, bytes.NewReader(raw), ingestion.Options{}); !errors.Is(err, errTooCostly) {
		t.Fatalf("read to the end: %v, want the budget's refusal", err)
	}
	if _, err := New().ParseChangeContext(ended, bytes.NewReader(raw), ingestion.Options{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ended at the %dth asking: %v, want the deadline's error", ended.n, err)
	}
	if ended.asked != ended.n || whole.asked < 100*ended.n {
		t.Errorf("ended at the %dth asking, the reading asked %d times; read to the budget, %d: it does not stop where it is told",
			ended.n, ended.asked, whole.asked)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().ParseChangeContext(gone, bytes.NewReader(raw), ingestion.Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("a reading for a caller already gone: %v, want its context's error", err)
	}
}

// asking is a context that ends when it has been asked n times whether it has (never, for
// n 0), and counts the asking.
type asking struct {
	context.Context
	n, asked int
	done     chan struct{}
}

func newAsking(n int) *asking {
	return &asking{Context: context.Background(), n: n, done: make(chan struct{})}
}

func (c *asking) Done() <-chan struct{} { return c.done }

func (c *asking) Err() error {
	c.asked++
	if c.n == 0 || c.asked < c.n {
		return nil
	}
	if c.asked == c.n {
		close(c.done)
	}
	return context.DeadlineExceeded
}

// A plan read in part is never answered, though it is not too costly: the part says
// nothing of the state the plan describes, and comparing it would answer for one it does
// not. Ended halfway, the densest plan written for the tests - read whole well within its
// budget - is refused with the context's error; ended after its last step it is read
// whole, and answers what a reading with no end does.
func TestAPlanReadInPartIsNeverAnswered(t *testing.T) {
	raw := sixteenGroupsInAModule(t, 1000)
	whole, err := Read(bytes.NewReader(raw), "", "")
	if err != nil {
		t.Fatal(err)
	}
	want, err := whole.change(ingestion.Options{})
	if err != nil || len(want.After) == 0 {
		t.Fatalf("read whole: %d events, %v", len(want.After), err)
	}

	half, err := Read(bytes.NewReader(raw), "", "")
	if err != nil {
		t.Fatal(err)
	}
	half.ctx = newEndsAt(half, whole.cost/2)
	if ch, err := half.change(ingestion.Options{}); !errors.Is(err, context.DeadlineExceeded) || ch.After != nil {
		t.Errorf("ended at step %d of %d: %d events, %v; want no answer and the deadline's error", whole.cost/2, whole.cost, len(ch.After), err)
	}

	after, err := Read(bytes.NewReader(raw), "", "")
	if err != nil {
		t.Fatal(err)
	}
	after.ctx = newEndsAt(after, whole.cost+1)
	got, err := after.change(ingestion.Options{})
	if err != nil || len(got.After) != len(want.After) || after.cost != whole.cost {
		t.Errorf("ending after the last step changed the reading: %d events in %d steps, %v; want %d in %d",
			len(got.After), after.cost, err, len(want.After), whole.cost)
	}
}

// blockPerRoute: n routes, each declared by a block of its own, each to an integration of
// its own.
func blockPerRoute(t *testing.T, n int) []byte {
	var root planParts
	for i := 0; i < n; i++ {
		g, rt := fmt.Sprintf("integration_for_route_%06d", i), fmt.Sprintf("route_%06d", i)
		root.add("", "aws_apigatewayv2_integration", g, nil, map[string]any{"id": "integ-" + g, "api_id": "api-0public"}, nil)
		root.declare("aws_apigatewayv2_integration", g, map[string]any{})
		root.add("", "aws_apigatewayv2_route", rt, nil, map[string]any{"api_id": "api-0public", "route_key": fmt.Sprintf("GET /items/%d", i)},
			map[string]any{"target": true, "id": true})
		root.declare("aws_apigatewayv2_route", rt, map[string]any{"target": map[string]any{"references": refsTo("aws_apigatewayv2_integration", g)}})
	}
	return testPlanJSON(t, root, "", planParts{})
}

// What the verdict was decided on is no part of it: a plan that brings a network ACL into view,
// and opens nothing, has not changed what the internet reaches.
func TestReadingMoreOfTheNetworkIsNoOtherExposure(t *testing.T) {
	vm := func(ports, basis string) []ontology.Event {
		return []ontology.Event{{Nodes: []ontology.Node{{ID: "vm", Properties: map[string]any{
			ontology.PropNetworkExposed: true, "exposed_ports": ports, ontology.PropExposureBasis: basis}}}}}
	}
	if got := changedNodes(vm("tcp/443", "security groups"), vm("tcp/443", "security groups, network ACL")); len(got) != 0 {
		t.Errorf("the same exposure counts as another one: %v", got)
	}
	if got := changedNodes(vm("tcp/443", "security groups"), vm("tcp/22, tcp/443", "security groups")); !got["vm"] {
		t.Error("a port that opened does not count")
	}
}
