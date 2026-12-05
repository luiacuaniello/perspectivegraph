package broker

import (
	"context"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing/tracingtest"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// A report's trace crosses the bus. The batch published under the ingest's span is one
// producer span, its child; each message's handling is a consumer span, the child of the
// producer's through the message's headers, and the handler's context carries it - so
// the normalizer's work joins the trace in whichever replica consumes the message. A
// single Publish, as the connectors use, does the same.
func TestATraceCrossesTheBus(t *testing.T) {
	b := dial(t, "trace")
	col := tracingtest.Install(t, tracing.Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	ingest, root := tracing.StartKind(ctx, tracing.KindServer, "POST /ingest/{source}")
	if _, _, err := b.PublishBatch(ingest, []ontology.Event{event("trivy", "traced-1"), event("trivy", "traced-2")}); err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(ingest, event("aws", "traced-3")); err != nil {
		t.Fatal(err)
	}
	root.End()

	handled := make(chan tracing.SpanContext, 3)
	go func() {
		_ = b.Consume(ctx, func(hctx context.Context, _ ontology.Event) error {
			handled <- tracing.SpanContextFrom(hctx)
			return nil
		})
	}()
	var inHandler []tracing.SpanContext
	for len(inHandler) < 3 {
		select {
		case sc := <-handled:
			inHandler = append(inHandler, sc)
		case <-ctx.Done():
			t.Fatalf("%d of 3 events handled", len(inHandler))
		}
	}
	trace := root.SpanContext().TraceID
	for _, sc := range inHandler {
		if sc.TraceID != trace || !sc.Sampled {
			t.Errorf("a handler ran in trace %s (sampled %v), want the ingest's %s", sc.TraceID, sc.Sampled, trace)
		}
	}

	// The consumer spans end after the handler returns: wait for all five.
	var spans []tracingtest.Span
	for deadline := time.Now().Add(10 * time.Second); ; {
		if spans = col.Flush(t); len(spans) >= 6 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	byID := map[string]tracingtest.Span{}
	for _, s := range spans {
		byID[s.SpanID] = s
	}
	var producers, consumers int
	for _, s := range spans {
		if s.TraceID != trace.String() {
			t.Errorf("span %q is in trace %s", s.Name, s.TraceID)
		}
		switch s.Kind {
		case 4:
			producers++
			if s.ParentID != root.SpanContext().SpanID.String() || s.Attrs["messaging.system"] != "nats" {
				t.Errorf("producer %q: parent %s, attributes %v", s.Name, s.ParentID, s.Attrs)
			}
		case 5:
			consumers++
			parent, ok := byID[s.ParentID]
			if !ok || parent.Kind != 4 || s.Flags&0x200 == 0 {
				t.Errorf("consumer %q: parent %+v (found %v), flags %#x - not the producer's child through the headers", s.Name, parent, ok, s.Flags)
			}
			if s.Attrs["perspectivegraph.nodes"] != int64(1) || s.Attrs["messaging.delivery.attempt"] != int64(1) {
				t.Errorf("consumer %q: attributes %v", s.Name, s.Attrs)
			}
		}
	}
	if producers != 2 || consumers != 3 {
		t.Errorf("%d producer and %d consumer spans, want 2 and 3", producers, consumers)
	}
}
