package normalization

import (
	"context"
	"errors"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/graph"
	"github.com/luiacuaniello/perspectivegraph/internal/graph/memory"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing/tracingtest"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

// waitingStore leaves every edge waiting for its endpoints, as a store that parks them does.
type waitingStore struct{ *memory.Store }

func (w waitingStore) UpsertBatch(ctx context.Context, nodes []ontology.Node, edges []ontology.Edge) error {
	if err := w.Store.UpsertBatch(ctx, nodes, nil); err != nil {
		return err
	}
	return graph.EndpointsMissing(edges)
}

func (w waitingStore) UpsertBatchFrom(ctx context.Context, _ graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	return w.UpsertBatch(ctx, nodes, edges)
}

// failingStore refuses every write.
type failingStore struct{ *memory.Store }

func (failingStore) UpsertBatch(context.Context, []ontology.Node, []ontology.Edge) error {
	return errors.New("the database is away")
}

func (f failingStore) UpsertBatchFrom(ctx context.Context, _ graph.Origin, nodes []ontology.Node, edges []ontology.Edge) error {
	return f.UpsertBatch(ctx, nodes, edges)
}

// The graph write is a span of the event's trace, with what it wrote. An edge left waiting
// for its endpoint is said so on it, not as an error - it lands when the endpoint comes; a
// write that failed is an error.
func TestTheGraphWriteIsASpanOfTheEventsTrace(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{})
	ev := ontology.Event{Source: "test", Tenant: "acme", Nodes: []ontology.Node{
		{ID: "web", Label: ontology.LabelContainer, Name: "web"},
	}, Edges: []ontology.Edge{{Type: ontology.EdgeAssumes, From: "web", To: "not-yet", ExploitProbability: 0.5}}}

	for _, c := range []struct {
		store   graph.Store
		waiting bool
		failed  bool
	}{
		{waitingStore{memory.New()}, true, false},
		{failingStore{memory.New()}, false, true},
	} {
		ctx := context.Background()
		n := New(managerFor(ctx, t, c.store)).WithScrub(false)
		ctx, consumer := tracing.StartKind(ctx, tracing.KindConsumer, "process test")
		err := n.Handle(ctx, ev)
		consumer.End()
		if c.waiting != errors.Is(err, graph.ErrEndpointsMissing) || c.failed != (err != nil && !c.waiting) {
			t.Fatalf("Handle: %v", err)
		}
		col.Flush(t)
		var write *tracingtest.Span
		for _, s := range col.Named("graph.apply") {
			if s.ParentID == consumer.SpanContext().SpanID.String() {
				write = &s
			}
		}
		if write == nil {
			t.Fatalf("no graph.apply span under the consumer's (all: %+v)", col.Spans())
		}
		if write.Attrs["perspectivegraph.tenant"] != "acme" || write.Attrs["perspectivegraph.nodes"] != int64(1) ||
			write.Attrs["perspectivegraph.edges"] != int64(1) {
			t.Errorf("graph.apply: attributes %v", write.Attrs)
		}
		if waiting, _ := write.Attrs["perspectivegraph.edges_waiting"].(bool); waiting != c.waiting || (write.StatusCode == 2) != c.failed {
			t.Errorf("waiting=%v failed=%v: attributes %v, status %d", c.waiting, c.failed, write.Attrs, write.StatusCode)
		}
	}
}
