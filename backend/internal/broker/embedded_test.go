package broker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// The embedded bus is what a single node runs instead of a NATS server, so it has to keep
// the promises the server kept. These need no NATS to run against: they start their own.

func embedded(t *testing.T, ctx context.Context, dir string, o Options) *Broker {
	t.Helper()
	b, err := Embedded(ctx, dir, "EMBEDDED", "perspective.events", o)
	if err != nil {
		t.Fatalf("start the embedded bus: %v", err)
	}
	return b
}

// The ingest endpoint answers 202 once the bus holds an event, so an event accepted before
// a restart has to be applied after it: the store is a directory that outlives the process,
// and Close has to leave it for the next one to open.
func TestAnEmbeddedBusKeepsWhatItAcceptedAcrossARestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()

	first := embedded(t, ctx, dir, Options{})
	ev := ontology.Event{Source: "trivy", Nodes: []ontology.Node{{ID: "img-1", Label: ontology.LabelContainer, Name: "img-1"}}}
	if err := first.Publish(ctx, ev); err != nil {
		t.Fatalf("publish: %v", err)
	}
	first.Close()

	second := embedded(t, ctx, dir, Options{})
	defer second.Close()
	got := make(chan ontology.Event, 1)
	cctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_ = second.Consume(cctx, func(_ context.Context, e ontology.Event) error {
			got <- e
			return nil
		})
	}()
	select {
	case e := <-got:
		if e.Source != "trivy" || len(e.Nodes) != 1 || e.Nodes[0].ID != "img-1" {
			t.Fatalf("delivered %+v, want the event published before the restart", e)
		}
	case <-ctx.Done():
		t.Fatal("the event published before the restart was not delivered after it")
	}
}

// A report the store refuses comes back once a newer one has been applied. It keeps the time
// at which the bus received it, by which the store tells that it is the older of the two.
func TestAReportThatHadToWaitDoesNotUndoANewerOne(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := embedded(t, ctx, t.TempDir(), Options{})
	defer b.Close()
	for _, open := range []bool{true, false} {
		if err := b.Publish(ctx, ontology.Event{Source: "k8s", Nodes: []ontology.Node{{ID: "svc", Label: ontology.LabelContainer,
			Name: "svc", Properties: map[string]any{"open": open}}}}); err != nil {
			t.Fatalf("publish: %v", err)
		}
	}

	store := memory.New()
	away, applied := true, make(chan bool, 2)
	go func() {
		_ = b.Consume(ctx, func(ctx context.Context, ev ontology.Event) error {
			open := ev.Nodes[0].Bool("open")
			if open && away {
				away = false
				return errors.New("the database is away")
			}
			err := graph.ApplyEvent(ctx, store, ev)
			applied <- open
			return err
		})
	}()
	for _, want := range []bool{false, true} {
		select {
		case open := <-applied:
			if open != want {
				t.Fatalf("the reports were applied in the order they were sent: this test needs the first one last")
			}
		case <-ctx.Done():
			t.Fatal("the reports were not applied")
		}
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Nodes[0].Bool("open") {
		t.Error("the report that had to wait was written over the one sent after it")
	}
}

// The store holds the events in flight - scanner findings and the estate's shape - so it
// is the process's alone.
func TestTheEmbeddedStoreIsPrivate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "nats")
	embedded(t, ctx, dir, Options{}).Close()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Errorf("the store directory is %o, want 700", perm)
	}
}

// Nothing listens, so there is nothing to authenticate to and no transport to encrypt:
// settings meant for a NATS server of its own must not stop the embedded one. And nothing
// must listen - a NATS server's default is every interface, with no credential asked, and
// anyone reaching it could publish past the ingest endpoint's signature check.
func TestAnEmbeddedBusIgnoresTheSettingsOfAServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := embedded(t, ctx, t.TempDir(), Options{
		TLS:  TLSConfig{CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")},
		User: "perspectivegraph", Password: "secret",
	})
	defer b.Close()
	if addr := b.ns.Addr(); addr != nil {
		t.Errorf("the embedded server listens on %s, want no port at all", addr)
	}
	if err := b.Publish(ctx, ontology.Event{Source: "trivy"}); err != nil {
		t.Fatalf("publish: %v", err)
	}
}

// A store JetStream cannot open leaves the server running without JetStream, which would
// fail every publish. Startup has to fail instead, at once and saying why.
func TestAnEmbeddedBusRefusesAStoreItCannotOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	// JetStream keeps its files under dir/jetstream: a file in its place stops it, root or not.
	if err := os.WriteFile(filepath.Join(dir, "jetstream"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	b, err := Embedded(ctx, dir, "EMBEDDED", "perspective.events", Options{})
	if err == nil {
		b.Close()
		t.Fatal("the embedded bus started on a store JetStream could not open")
	}
	if !strings.Contains(err.Error(), "did not start in "+dir) || !strings.Contains(err.Error(), "JetStream") {
		t.Errorf("error %q does not say the bus did not start, where, and why", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %s to refuse, want it at once", took)
	}
}

// Only Close stops the server. Should it stop any other way, the connection would retry
// for ever and the process would ingest nothing while looking healthy, so it is reported
// as a connection closed for good is - and Close itself is not.
func TestAnEmbeddedServerThatStopsIsReported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	closed := make(chan error, 2)
	b := embedded(t, ctx, t.TempDir(), Options{OnClosed: func(err error) { closed <- err }})
	b.ns.Shutdown()
	select {
	case err := <-closed:
		if !strings.Contains(err.Error(), "embedded server stopped") {
			t.Errorf("reported %q, want the embedded server stopped", err)
		}
	case <-ctx.Done():
		t.Fatal("the embedded server stopped and nothing reported it")
	}
	b.Close()

	quiet := make(chan error, 1)
	embedded(t, ctx, t.TempDir(), Options{OnClosed: func(err error) { quiet <- err }}).Close()
	select {
	case err := <-quiet:
		t.Fatalf("Close was reported as the bus lost: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}
