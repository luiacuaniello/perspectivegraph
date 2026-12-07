package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/ingestion"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// heldPlan stands in for a plan whose reading takes long - one whose references take the
// reader seconds to follow. Each reading says when it starts, then goes on until the test
// lets it finish or what it is read for ends, and the plan counts how many readings are
// under way at once.
type heldPlan struct {
	started chan struct{} // a value for each reading that starts
	finish  chan struct{} // closed: the readings finish
	mu      sync.Mutex
	reading int
	most    int
}

func newHeldPlan(readings int) *heldPlan {
	return &heldPlan{started: make(chan struct{}, readings), finish: make(chan struct{})}
}

func (*heldPlan) Source() string { return "plan" }

// mostAtOnce is the most readings that were under way at once.
func (p *heldPlan) mostAtOnce() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.most
}

func (p *heldPlan) Parse(r io.Reader, opts ingestion.Options) ([]ontology.Event, error) {
	ch, err := p.ParseChange(r, opts)
	return ch.After, err
}

func (p *heldPlan) ParseChange(r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	return p.ParseChangeContext(context.Background(), r, opts)
}

func (p *heldPlan) ParseChangeContext(ctx context.Context, r io.Reader, opts ingestion.Options) (ingestion.Change, error) {
	p.mu.Lock()
	p.reading++
	p.most = max(p.most, p.reading)
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.reading--
		p.mu.Unlock()
	}()
	p.started <- struct{}{}
	select {
	case <-p.finish:
	case <-ctx.Done():
		return ingestion.Change{}, ctx.Err()
	}
	after, err := fixture{events: []ontology.Event{reachesLedger()}}.Parse(r, opts)
	return ingestion.Change{After: after}, err
}

// passable is a request's context whose deadline passes when the test says so: the clock
// without the waiting.
type passable struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newPassable() *passable {
	return &passable{Context: context.Background(), done: make(chan struct{})}
}

func (c *passable) pass()                 { c.once.Do(func() { close(c.done) }) }
func (c *passable) Done() <-chan struct{} { return c.done }

func (c *passable) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// heldGate is the seeded estate with the gate reading the held plan, in a compute pool of
// the given slots; queued hears of each heavy analysis that waits for one.
func heldGate(t *testing.T, plan *heldPlan, slots int, queued chan struct{}) (*API, http.Handler) {
	t.Helper()
	a := seededAPI(t).WithGate([]ingestion.Collector{plan}, nil).WithAuth(auth.NewTokenStore("gate:viewer"), nil)
	a.heavySlots = make(chan struct{}, slots)
	a.heavyQueued = func() { queued <- struct{}{} }
	h, err := a.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return a, h
}

func postHeld(h http.Handler, ctx context.Context) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/gate/impact?source=plan&slug=acme/payments&sha=c0ffee", strings.NewReader(`{"report":"x"}`))
	r.Header.Set("Authorization", "Bearer gate")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// hangGuard is the hang guard of the tests below: they count events, not time, and this
// only turns a test that would hang into one that fails.
const hangGuard = time.Minute

// Following a plan's references can take its reader seconds and hundreds of megabytes,
// as many as the plan's size allows, and the gate read plans in its handler, outside the
// compute pool: as many at once as were posted, enough to run the process out of memory.
// Now each reading takes a slot of the pool, as each comparison does. Six plans posted at
// once, to a pool of two slots: two are read, and the other four wait for a slot - told
// apart by events, not by a clock - until a reading finishes.
func TestTheGateReadsNoMorePlansAtOnceThanThePoolHasSlots(t *testing.T) {
	const slots, posted = 2, 6
	plan := newHeldPlan(2 * posted)
	queued := make(chan struct{}, 4*posted)
	_, h := heldGate(t, plan, slots, queued)

	codes := make(chan int, posted)
	for i := 0; i < posted; i++ {
		go func() { codes <- postHeld(h, context.Background()).Code }()
	}
	finish := sync.OnceFunc(func() { close(plan.finish) })
	defer finish()

	// Until each request is reading or waiting. No reading finishes before the test lets
	// it, so no slot comes free: a request that waits now waits for one.
	reading, waiting := 0, 0
	for reading+waiting < posted {
		select {
		case <-plan.started:
			reading++
		case <-queued:
			waiting++
		case <-time.After(hangGuard):
			t.Fatalf("%d reading and %d waiting of %d posted, and nothing more happens", reading, waiting, posted)
		}
	}
	if reading != slots {
		t.Fatalf("%d plans were read at once in a pool of %d slots (%d waited for one)", reading, slots, waiting)
	}

	finish()
	for i := 0; i < posted; i++ {
		if code := <-codes; code != http.StatusOK {
			t.Errorf("status %d, want every plan read in turn and compared", code)
		}
	}
	if most := plan.mostAtOnce(); most > slots {
		t.Errorf("%d plans were read at once in a pool of %d slots", most, slots)
	}
}

// A plan that finds no slot free is not read, and when the request's time runs out while
// it waits it gets the answer a comparison gets that did not finish in time: 503, which the
// gate reports as an error that fails the build. The slot it never had stays free.
func TestAPlanThatFindsNoSlotIsNotRead(t *testing.T) {
	plan := newHeldPlan(1)
	queued := make(chan struct{}, 4)
	a, h := heldGate(t, plan, 1, queued)
	a.heavySlots <- struct{}{} // someone else's analysis

	ctx := newPassable()
	answer := make(chan *httptest.ResponseRecorder, 1)
	go func() { answer <- postHeld(h, ctx) }()
	select {
	case <-queued:
	case <-time.After(hangGuard):
		t.Fatal("the request never waited for a slot")
	}
	ctx.pass()
	var rec *httptest.ResponseRecorder
	select {
	case rec = <-answer:
	case <-time.After(hangGuard):
		t.Fatal("the request went on waiting after its time ran out")
	}
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "the report could not be read") {
		t.Errorf("status %d %s, want 503: the report could not be read in time", rec.Code, rec.Body.String())
	}
	if len(plan.started) != 0 {
		t.Error("the plan was read without a slot")
	}
	if len(a.heavySlots) != 1 {
		t.Errorf("%d slots taken, want only the other analysis's", len(a.heavySlots))
	}
}

// A reading under way stops when its request ends, as a comparison does: when its caller
// goes away nothing is answered, and when its time runs out the answer is 503, never a
// verdict from the part read.
func TestTheGateStopsAReadingWhenItsRequestEnds(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func() (context.Context, func())
		code int // 0: nothing answered
	}{
		{"its caller goes away", func() (context.Context, func()) { return context.WithCancel(context.Background()) }, 0},
		{"its time runs out", func() (context.Context, func()) { ctx := newPassable(); return ctx, ctx.pass }, http.StatusServiceUnavailable},
	} {
		t.Run(c.name, func(t *testing.T) {
			plan := newHeldPlan(1) // never let finish: only the request's end stops it
			_, h := heldGate(t, plan, 1, make(chan struct{}, 4))
			ctx, end := c.end()
			answer := make(chan *httptest.ResponseRecorder, 1)
			go func() { answer <- postHeld(h, ctx) }()
			select {
			case <-plan.started:
			case <-time.After(hangGuard):
				t.Fatal("the plan was never read")
			}
			end()
			var rec *httptest.ResponseRecorder
			select {
			case rec = <-answer:
			case <-time.After(hangGuard):
				t.Fatal("the reading went on after its request ended")
			}
			switch {
			case c.code == 0 && rec.Body.Len() != 0:
				t.Errorf("answered %d %s to a caller who has gone", rec.Code, rec.Body.String())
			case c.code != 0 && (rec.Code != c.code || !strings.Contains(rec.Body.String(), "the report could not be read")):
				t.Errorf("status %d %s, want %d: the report could not be read in time", rec.Code, rec.Body.String(), c.code)
			}
		})
	}
}

// Reading and comparing answer the same way when the pool does not let them finish: a
// busy server and a request out of time are 503 - a busy one was a 500, as if the server
// had failed - and a caller who has gone gets nothing. Any other error is the step's own.
func TestTheGateAnswersAReadingItCouldNotFinishAsAComparison(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int // 0: nothing answered
		ours bool
	}{
		{errServerBusy, http.StatusServiceUnavailable, true},
		{errComputeBudget, http.StatusServiceUnavailable, true},
		{fmt.Errorf("terraform plan: %w", context.DeadlineExceeded), http.StatusServiceUnavailable, true},
		{context.Canceled, 0, true},
		{errors.New("decode terraform plan: unexpected EOF"), 0, false},
	} {
		for _, step := range []string{"the report could not be read", "the change could not be evaluated"} {
			rec := httptest.NewRecorder()
			if got := gateHeavyFailed(rec, step, c.err); got != c.ours {
				t.Errorf("%s, %v: handled=%v, want %v", step, c.err, got, c.ours)
			}
			var body struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			switch {
			case c.code == 0 && rec.Body.Len() != 0:
				t.Errorf("%s, %v: answered %d %s, want nothing", step, c.err, rec.Code, rec.Body.String())
			case c.code != 0 && (rec.Code != c.code || !strings.HasPrefix(body.Error, step)):
				t.Errorf("%s, %v: %d %q, want %d", step, c.err, rec.Code, body.Error, c.code)
			}
		}
	}
}
