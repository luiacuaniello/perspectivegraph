package broker

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A gate's scan is not queued behind a backlog. Fifty events of a connector's resync are
// waiting, each taking a while to write; a gate's batch published after them is handled
// while most of them still wait, and its batch completes - which is what the gate polls.
// With one consumer it was handled fifty-first.
func TestAGateEventIsNotQueuedBehindTheBacklog(t *testing.T) {
	b := dial(t, "lanes")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	const backlog = 50
	for i := 0; i < backlog; i++ {
		if _, _, err := b.PublishBatch(ctx, []ontology.Event{event("aws", "bulk")}); err != nil {
			t.Fatalf("publish the backlog: %v", err)
		}
	}
	gate := event("trivy", "gate")
	id, _, err := b.PublishGateBatch(ctx, []ontology.Event{gate})
	if err != nil || id == "" {
		t.Fatalf("publish the gate's batch: %q, %v", id, err)
	}

	var bulkDone atomic.Int64
	bulkWhenGate := make(chan int64, 1)
	go func() {
		_ = b.Consume(ctx, func(_ context.Context, ev ontology.Event) error {
			if ev.Nodes[0].ID == "gate" {
				bulkWhenGate <- bulkDone.Load()
				return nil
			}
			time.Sleep(50 * time.Millisecond) // a resync's chunk takes a while to write
			bulkDone.Add(1)
			return nil
		})
	}()
	select {
	case n := <-bulkWhenGate:
		if n > backlog/5 {
			t.Errorf("the gate's event was handled after %d of the %d events before it: it queued behind them", n, backlog)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the gate's event never reached the handler")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := b.BatchStatus(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if st.Complete() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gate's batch never completed: %+v", st)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if done := bulkDone.Load(); done >= backlog {
		t.Errorf("the gate's batch completed after the whole backlog (%d events)", done)
	}
}

// Each event is handled once, whichever lane it took. Under InterestPolicy an event two
// consumers' filters both match is delivered to both, so the lanes' filters must be
// disjoint - and the bulk consumer of an earlier release, which filtered on base.>, is
// narrowed in place when the new release connects.
func TestEveryEventIsHandledOnceWhicheverItsLane(t *testing.T) {
	url := natsURL(t)
	const name = "onelane"
	dropStreams(t, url, "TEST_"+name)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// What an earlier release left: the stream and its one consumer on base.>.
	old, err := Connect(ctx, url, "TEST_"+name, "test."+name, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.js.CreateOrUpdateConsumer(ctx, old.stream, consumerConfig(durableName, old.streamSubject)); err != nil {
		t.Fatal(err)
	}
	old.Close()

	b, err := Connect(ctx, url, "TEST_"+name, "test."+name, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	for _, c := range []struct{ durable, want string }{
		{durableName, "test." + name + ".*"},
		{gateDurable, "test." + name + ".gate.*"},
	} {
		cons, err := b.js.Consumer(ctx, b.stream, c.durable)
		if err != nil {
			t.Fatal(err)
		}
		if got := cons.CachedInfo().Config.FilterSubject; got != c.want {
			t.Errorf("consumer %s filters %q, want %q", c.durable, got, c.want)
		}
	}

	var mu sync.Mutex
	seen := map[string]int{}
	go func() {
		_ = b.Consume(ctx, func(_ context.Context, ev ontology.Event) error {
			mu.Lock()
			seen[ev.Nodes[0].ID]++
			mu.Unlock()
			return nil
		})
	}()
	if _, _, err := b.PublishBatch(ctx, []ontology.Event{event("gate", "bulk-from-a-source-named-gate")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.PublishGateBatch(ctx, []ontology.Event{event("trivy", "gate-event")}); err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(ctx, event("aws", "plain-publish")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // long enough for a second delivery to arrive, were there one
	mu.Lock()
	defer mu.Unlock()
	for _, id := range []string{"bulk-from-a-source-named-gate", "gate-event", "plain-publish"} {
		if seen[id] != 1 {
			t.Errorf("event %s was handled %d times, want once", id, seen[id])
		}
	}
	s, err := b.js.Stream(ctx, b.stream)
	if err != nil {
		t.Fatal(err)
	}
	info, err := s.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.State.Msgs != 0 {
		t.Errorf("%d event(s) still held after every one was acked: a consumer nobody drains wants them", info.State.Msgs)
	}
}
