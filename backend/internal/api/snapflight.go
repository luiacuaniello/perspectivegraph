package api

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// requestDeadline bounds everything one API request does. The heavy analyses already stop
// at requestComputeTime (compute.go); this bounds the rest - the graph read above all, which
// on a large estate is seconds and had no deadline, so a request the server had stopped
// writing to at its WriteTimeout went on holding a database connection with nobody left to
// answer. It sits under the dashboard proxy's 60 s and over the compute budget, so a
// request over budget gets the budget's error, which says what to do about it.
const requestDeadline = 55 * time.Second

// withRequestDeadline gives the request requestDeadline to finish.
func withRequestDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestDeadline)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// snapshotFlights shares one read of a tenant's graph among the requests that want it at
// the same time. The dashboard's poll, a gate's poll and an export each read the whole
// graph for themselves - N requests at once, N scans of the store, N copies in memory.
// Now a request that arrives while a read of the same graph is in flight waits for it and
// takes its result; the first to arrive after it ends starts the next one. Nothing is
// kept once a read is done: this saves reads, it never serves an old one.
//
// A read is shared only within one graph version. A write this process applied moves the
// version, so a request that follows it - a gate reading after its own ingest - starts a
// read of its own rather than joining one that began before the write.
//
// The graph is shared, not copied, so its consumers must not write to it. They already
// may not: an in-memory store hands out its own property maps (see impact.Evaluate).
type snapshotFlights struct {
	mu      sync.Mutex
	flights map[flightKey]*snapshotFlight
	joined  func() // tests: called when a request joins a read in flight
}

type flightKey struct {
	tenant  string
	version int64
}

type snapshotFlight struct {
	done chan struct{} // closed when snap and err are set
	snap graph.Snapshot
	err  error
}

// read returns the tenant's graph from store, sharing a read in flight for the same
// version. The read runs apart from any one request - the one that started it may give
// up, and the others still want it - and is bounded by requestDeadline. Each caller waits
// only as long as its own context allows.
func (f *snapshotFlights) read(ctx context.Context, tenant string, store *graph.VersionedStore) (graph.Snapshot, error) {
	key := flightKey{tenant, store.Version()}
	f.mu.Lock()
	if f.flights == nil {
		f.flights = map[flightKey]*snapshotFlight{}
	}
	fl, joined := f.flights[key]
	if !joined {
		fl = &snapshotFlight{done: make(chan struct{})}
		f.flights[key] = fl
		go f.run(ctx, key, fl, store)
	} else if f.joined != nil {
		f.joined()
	}
	f.mu.Unlock()
	if joined {
		metrics.APISnapshotReads.WithLabelValues("shared").Inc()
	} else {
		metrics.APISnapshotReads.WithLabelValues("read").Inc()
	}

	select {
	case <-fl.done:
		return fl.snap, fl.err
	case <-ctx.Done():
		return graph.Snapshot{}, ctx.Err()
	}
}

func (f *snapshotFlights) run(ctx context.Context, key flightKey, fl *snapshotFlight, store *graph.VersionedStore) {
	defer func() {
		// A store that panics fails this read, for every request waiting on it, rather
		// than the process: off the request's goroutine, net/http's recovery is not there.
		if r := recover(); r != nil {
			fl.snap, fl.err = graph.Snapshot{}, fmt.Errorf("reading the graph: %v", r)
		}
		f.mu.Lock()
		delete(f.flights, key)
		f.mu.Unlock()
		close(fl.done)
	}()
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestDeadline)
	defer cancel()
	fl.snap, fl.err = store.Snapshot(rctx)
}
