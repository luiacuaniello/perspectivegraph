package broker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// What the bus does while something it needs is away: the database, or its own disk.

// A report accepted while the database is away lands when it is back. The consumers are
// durable, so an install upgraded from a release that gave up after 8 deliveries has to be
// given the new number, also for the events it already holds.
func TestAnEventOutlastsALongOutageAlsoAfterAnUpgrade(t *testing.T) {
	saved := redeliveryBackoff
	redeliveryBackoff = []time.Duration{time.Millisecond}
	t.Cleanup(func() { redeliveryBackoff = saved })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()

	before := embedded(t, ctx, dir, Options{})
	olderReplicaConnects(t, ctx, before.js, before)
	if err := before.Publish(ctx, ontology.Event{Source: "trivy"}); err != nil {
		t.Fatal(err)
	}
	before.Close()

	after := embedded(t, ctx, dir, Options{})
	defer after.Close()
	landed := make(chan struct{})
	var tries atomic.Int32
	cctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = after.Consume(cctx, func(context.Context, ontology.Event) error {
			if tries.Add(1) <= 40 {
				return errors.New("the database is away")
			}
			close(landed)
			return nil
		})
	}()
	select {
	case <-landed:
	case <-ctx.Done():
		t.Fatalf("the event was given up after %d tries", tries.Load())
	}
	for _, c := range after.consumerConfigs() {
		cons, err := after.js.Consumer(ctx, after.stream, c.Durable)
		if err != nil {
			t.Fatal(err)
		}
		if got := cons.CachedInfo().Config.MaxDeliver; got != maxDeliver {
			t.Errorf("consumer %s: %d deliveries after the upgrade, want %d", c.Durable, got, maxDeliver)
		}
	}
}

// olderReplicaConnects does what a release up to 1.44 does to the consumers when it connects.
func olderReplicaConnects(t *testing.T, ctx context.Context, js jetstream.JetStream, b *Broker) {
	t.Helper()
	for _, c := range b.consumerConfigs() {
		c.MaxDeliver = olderMaxDeliver
		if _, err := js.CreateOrUpdateConsumer(ctx, b.stream, c); err != nil {
			t.Error(err)
		}
	}
}

// refusing is a bus that lets nobody change a consumer.
type refusing struct{ jetstream.JetStream }

func (refusing) CreateOrUpdateConsumer(context.Context, string, jetstream.ConsumerConfig) (jetstream.Consumer, error) {
	return nil, errors.New("not allowed")
}

// The replicas share the consumers, so in a rolling upgrade an older one that connects again
// lowers the number of deliveries for all. JetStream stops at that number and says nothing:
// the event neither lands nor is dead-lettered.
func TestAnOlderReplicaLosesNoEvent(t *testing.T) {
	saved := redeliveryBackoff
	redeliveryBackoff = []time.Duration{time.Millisecond}
	t.Cleanup(func() { redeliveryBackoff = saved })
	for _, tc := range []struct {
		name  string
		away  int32 // the tries that find no database
		bus   func(jetstream.JetStream) jetstream.JetStream
		lands bool
	}{
		{"its number is put back", 40, func(js jetstream.JetStream) jetstream.JetStream { return js }, true},
		{"its number cannot be put back", maxDeliver, func(js jetstream.JetStream) jetstream.JetStream { return refusing{js} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			b := embedded(t, ctx, t.TempDir(), Options{})
			defer b.Close()
			js := b.js
			b.js = tc.bus(js)
			dead, err := js.Stream(ctx, b.stream+"_DLQ")
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Publish(ctx, ontology.Event{Source: "trivy"}); err != nil {
				t.Fatal(err)
			}
			var tries atomic.Int32
			landed := make(chan struct{})
			go func() {
				_ = b.Consume(ctx, func(context.Context, ontology.Event) error {
					if tries.Add(1) > tc.away {
						close(landed)
						return nil
					}
					olderReplicaConnects(t, ctx, js, b)
					return errors.New("the database is away")
				})
			}()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-landed:
					if !tc.lands {
						t.Error("the event landed")
					}
					return
				case <-ctx.Done():
					t.Fatalf("after %d tries the event has neither landed nor been dead-lettered", tries.Load())
				case <-tick.C:
				}
				info, err := dead.Info(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if info.State.Msgs == 0 {
					continue
				}
				if n := tries.Load(); tc.lands || n != olderMaxDeliver {
					t.Errorf("dead-lettered after %d tries", n)
				}
				return
			}
		})
	}
}

// loseStore has b's disk refuse a write, root or not: a file stands where the next block of
// the stream would go.
func loseStore(t *testing.T, ctx context.Context, b *Broker, dir string) {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, "jetstream", "*", "streams", "EMBEDDED", "msgs"))
	if err != nil || len(found) != 1 {
		t.Fatalf("the stream's blocks are in %v, err %v; want one directory", found, err)
	}
	if err := os.RemoveAll(found[0]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(found[0], nil, 0o600); err != nil {
		t.Fatal(err)
	}
	big := ontology.Event{Source: "trivy", Nodes: []ontology.Node{{ID: "n", Label: ontology.LabelImage, Name: strings.Repeat("x", 900<<10)}}}
	for range 40 {
		pctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		err := b.Publish(pctx, big)
		cancel()
		if err != nil {
			return
		}
	}
	t.Fatal("the stream took 40 large events with nowhere to write them")
}

func connectedMetric() string {
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	_, value, _ := strings.Cut(rec.Body.String(), "\nperspectivegraph_broker_connected ")
	value, _, _ = strings.Cut(value, "\n")
	return value
}

// One write the disk refuses, and JetStream refuses every later event until the process
// starts again, also once the disk is well. The process ends then, and not before: started
// again on a disk that is still full it would end again, for ever.
func TestABusThatGaveUpItsStoreStartsAgainOnceTheDiskTakesWrites(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	b := embedded(t, ctx, dir, Options{})
	defer b.Close()
	if err := b.checkStore(dir); err != nil || connectedMetric() != "1" {
		t.Fatalf("a store in order: %v, connected %s", err, connectedMetric())
	}
	loseStore(t, ctx, b, dir)

	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	full := filepath.Join(dir, "no-room") // not there, so nothing can be written in it
	for range 3 {
		if err := b.checkStore(full); err != nil {
			t.Fatalf("the process ends while the disk still refuses: %v", err)
		}
	}
	if n := strings.Count(logged.String(), "store="+full); n != 1 {
		t.Errorf("%d lines name the disk, want one:\n%s", n, logged.String())
	}
	if got := connectedMetric(); got != "0" {
		t.Errorf("the bus counts as connected (%s) and takes no event", got)
	}
	if err := b.checkStore(dir); err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "write error") {
		t.Errorf("the disk takes writes again: %v; want the disk and the write that failed", err)
	}
}

// The way out is the one of a connection closed for good. Closing the bus is not a store lost.
func TestABusThatGaveUpItsStoreIsReported(t *testing.T) {
	saved := storeCheck
	storeCheck = time.Millisecond
	t.Cleanup(func() { storeCheck = saved })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for range 10 {
		b := embedded(t, ctx, t.TempDir(), Options{OnClosed: func(err error) { t.Errorf("Close was reported as a store lost: %v", err) }})
		b.Close()
	}

	lost := make(chan error, 2)
	dir := t.TempDir()
	b := embedded(t, ctx, dir, Options{OnClosed: func(err error) { lost <- err }})
	defer b.Close()
	loseStore(t, ctx, b, dir)
	select {
	case err := <-lost:
		if !strings.Contains(err.Error(), dir) {
			t.Errorf("reported %q, which does not name the disk", err)
		}
	case <-ctx.Done():
		t.Fatal("the bus gave up its store and nothing reported it")
	}
}

// A disk that is full at the start is said at once, whether the bus can start on it or not:
// for the API and the graph it does if it can. It has to start again once there is room, for
// JetStream limits itself to the space it found: with the disk empty again, a bus started on
// a full one went on refusing reports.
func TestABusOnAFullDiskSaysSoAtTheStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes in a directory without write permission")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	room := func(perm os.FileMode) {
		t.Helper()
		if err := os.Chmod(dir, perm); err != nil {
			t.Fatal(err)
		}
	}
	room(0o500)
	if b, err := Embedded(ctx, dir, "EMBEDDED", "perspective.events", Options{}); err == nil {
		b.Close()
		t.Fatal("the bus started without a place for its store")
	} else if !strings.Contains(err.Error(), "did not start in "+dir+": the disk is full or cannot be written: ") {
		t.Errorf("error %q does not say what is wrong with which disk", err)
	}

	room(0o700)
	embedded(t, ctx, dir, Options{}).Close()
	room(0o500)
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	b := embedded(t, ctx, dir, Options{})
	slog.SetDefault(prev)
	defer b.Close()
	if n := strings.Count(logged.String(), "level=ERROR"); n != 1 || !strings.Contains(logged.String(), "store="+dir) {
		t.Errorf("%d errors logged, want one that names the disk:\n%s", n, logged.String())
	}
	if err := b.checkStore(dir); err != nil || connectedMetric() != "0" {
		t.Errorf("a full disk: %v, connected %s; want no new start, and 0", err, connectedMetric())
	}
	room(0o700)
	if err := b.checkStore(dir); err == nil || !strings.Contains(err.Error(), dir) || !strings.Contains(err.Error(), "started without room") {
		t.Errorf("room again: %v; want a new start, the disk and the reason", err)
	}
}
