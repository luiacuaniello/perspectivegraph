package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// gatedStore holds every read until release is closed, and counts them.
type gatedStore struct {
	graph.Store
	reads   atomic.Int32
	release chan struct{}
	panics  bool
}

func (g *gatedStore) Snapshot(ctx context.Context) (graph.Snapshot, error) {
	g.reads.Add(1)
	if g.panics {
		panic("the driver fell over")
	}
	select {
	case <-g.release:
	case <-ctx.Done():
		return graph.Snapshot{}, ctx.Err()
	}
	return g.Store.Snapshot(ctx)
}

func gatedGraph(t *testing.T) (*gatedStore, *graph.VersionedStore) {
	t.Helper()
	gs := &gatedStore{Store: memory.New(), release: make(chan struct{})}
	vs := graph.NewVersionedStore(gs)
	if err := vs.UpsertNode(context.Background(), ontology.Node{ID: "lb", Label: ontology.LabelLoadBalancer, Name: "edge"}); err != nil {
		t.Fatal(err)
	}
	return gs, vs
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// Requests that want the same graph at the same time share one read of the store: the
// dashboard's poll, a gate's poll and an export arriving together are one scan, not three.
func TestConcurrentRequestsShareOneGraphRead(t *testing.T) {
	gs, vs := gatedGraph(t)
	var joins sync.WaitGroup
	f := &snapshotFlights{joined: joins.Done}

	const callers = 8
	joins.Add(callers - 1)
	var wg sync.WaitGroup
	got := make([]graph.Snapshot, callers)
	errs := make([]error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = f.read(context.Background(), "default", vs)
		}()
	}
	joins.Wait() // all but the first joined the first one's read
	close(gs.release)
	wg.Wait()

	if n := gs.reads.Load(); n != 1 {
		t.Fatalf("%d requests read the store %d times, want once", callers, n)
	}
	for i := range got {
		if errs[i] != nil || len(got[i].Nodes) != 1 {
			t.Fatalf("caller %d got %d nodes, err %v", i, len(got[i].Nodes), errs[i])
		}
	}

	// Nothing is kept once the read is done: the next request reads again.
	if _, err := f.read(context.Background(), "default", vs); err != nil {
		t.Fatal(err)
	}
	if n := gs.reads.Load(); n != 2 {
		t.Fatalf("a request after the shared read ended was served from it (%d reads)", n)
	}
}

// A write this process applied moves the graph version, and a request after it starts a
// read of its own instead of joining one that began before the write: a gate reading
// right after its own ingest sees it.
func TestARequestAfterAWriteDoesNotJoinAnOlderRead(t *testing.T) {
	gs, vs := gatedGraph(t)
	f := &snapshotFlights{}
	ctx := context.Background()

	first := make(chan graph.Snapshot, 1)
	go func() {
		s, _ := f.read(ctx, "default", vs)
		first <- s
	}()
	waitFor(t, "the first read to start", func() bool { return gs.reads.Load() == 1 })

	if err := vs.UpsertNode(ctx, ontology.Node{ID: "svc", Label: ontology.LabelContainer, Name: "payments"}); err != nil {
		t.Fatal(err)
	}
	second := make(chan graph.Snapshot, 1)
	go func() {
		s, _ := f.read(ctx, "default", vs)
		second <- s
	}()
	waitFor(t, "a read of its own for the request after the write", func() bool { return gs.reads.Load() == 2 })
	close(gs.release)
	if s := <-second; len(s.Nodes) != 2 {
		t.Fatalf("the request after the write saw %d nodes, want 2", len(s.Nodes))
	}
	<-first
}

// A caller that gives up stops waiting at once; the read goes on for the others, who
// still get the graph.
func TestACallerThatGivesUpDoesNotFailTheSharedRead(t *testing.T) {
	gs, vs := gatedGraph(t)
	var joins sync.WaitGroup
	f := &snapshotFlights{joined: joins.Done}
	joins.Add(1)

	starter, giveUp := context.WithCancel(context.Background())
	startErr := make(chan error, 1)
	go func() {
		_, err := f.read(starter, "default", vs)
		startErr <- err
	}()
	waitFor(t, "the first read to start", func() bool { return gs.reads.Load() == 1 })
	other := make(chan graph.Snapshot, 1)
	go func() {
		s, _ := f.read(context.Background(), "default", vs)
		other <- s
	}()
	joins.Wait()

	giveUp()
	if err := <-startErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("the caller that gave up got %v, want context.Canceled", err)
	}
	close(gs.release)
	if s := <-other; len(s.Nodes) != 1 {
		t.Fatalf("the read failed for the caller still waiting when the one that started it left: %d nodes", len(s.Nodes))
	}
}

// A store that panics fails the read - for every caller waiting on it - and not the
// process: the read runs off the request's goroutine, where net/http's recovery is not.
func TestAPanickingReadFailsTheReadNotTheProcess(t *testing.T) {
	gs, vs := gatedGraph(t)
	gs.panics = true
	_, err := (&snapshotFlights{}).read(context.Background(), "default", vs)
	if err == nil {
		t.Fatal("a panicking read returned no error")
	}
}

// Every GraphQL request has a deadline, which the graph read and the analyses respect:
// without one, a request the server had stopped writing to went on reading the graph.
func TestGraphQLRequestsHaveADeadline(t *testing.T) {
	var deadline time.Time
	var ok bool
	h := withRequestDeadline(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		deadline, ok = r.Context().Deadline()
	}))
	start := time.Now()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/graphql", nil))
	end := time.Now()
	if !ok {
		t.Fatal("the request has no deadline")
	}
	if !deadline.After(start.Add(requestComputeTime)) || deadline.After(end.Add(requestDeadline)) {
		t.Fatalf("deadline %v after the request, want past the compute budget (%v) and at most %v",
			deadline.Sub(start), requestComputeTime, requestDeadline)
	}
}
