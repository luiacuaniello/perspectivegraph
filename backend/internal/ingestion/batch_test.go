package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing/tracingtest"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

type batchPublisher struct {
	capturingPublisher
	batches int
	err     error
}

func (p *batchPublisher) PublishBatch(_ context.Context, events []ontology.Event) (string, int, error) {
	if p.err != nil {
		return "", 0, p.err
	}
	p.batches++
	p.got = append(p.got, events...)
	return "0123456789abcdef0123456789abcdef", 3, nil
}

type tooBig struct{}

func (tooBig) Error() string  { return "one element is too large" }
func (tooBig) TooLarge() bool { return true }

// One request is one batch, and the response names it, so the gate can wait for all of
// it to reach the graph before it trusts a verdict.
func TestAnIngestIsPublishedAsOneNamedBatch(t *testing.T) {
	pub := &batchPublisher{}
	h := NewServer(pub).Handler()
	body, _ := json.Marshal(ontology.Event{Source: "k8s", Nodes: []ontology.Node{{ID: "n", Label: ontology.LabelContainer}}})
	req := httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(string(body)))
	req = req.WithContext(auth.WithPrincipal(req.Context(), auth.Principal{Tenant: "acme"}))
	rec := do(h, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var resp struct {
		Batch    string `json:"batch"`
		Messages int    `json:"messages"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if pub.batches != 1 || resp.Batch != "0123456789abcdef0123456789abcdef" || resp.Messages != 3 {
		t.Errorf("batches=%d response=%+v; want one batch, named, with its message count", pub.batches, resp)
	}
	if pub.got[0].Tenant != "acme" {
		t.Errorf("tenant %q, want the principal's", pub.got[0].Tenant)
	}
}

// An element too large for any message cannot succeed on a retry, so it is not a 502:
// the sender is told the request itself is too large.
func TestAnElementTooLargeForTheBusIs413(t *testing.T) {
	h := NewServer(&batchPublisher{err: tooBig{}}).Handler()
	body, _ := json.Marshal(ontology.Event{Source: "k8s", Nodes: []ontology.Node{{ID: "n", Label: ontology.LabelContainer}}})
	rec := do(h, httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(string(body))))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", rec.Code)
	}
	if rec := do(NewServer(&batchPublisher{err: errors.New("nats down")}).Handler(),
		httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(string(body)))); rec.Code != http.StatusBadGateway {
		t.Fatalf("a bus failure answered %d, want 502", rec.Code)
	}
}

// lanePublisher records which lane each batch took.
type lanePublisher struct {
	batchPublisher
	lanes []string
}

func (p *lanePublisher) PublishBatch(ctx context.Context, events []ontology.Event) (string, int, error) {
	p.lanes = append(p.lanes, "bulk")
	return p.batchPublisher.PublishBatch(ctx, events)
}

func (p *lanePublisher) PublishGateBatch(ctx context.Context, events []ontology.Event) (string, int, error) {
	p.lanes = append(p.lanes, "gate")
	return p.batchPublisher.PublishBatch(ctx, events)
}

// A report that names a commit is CI's, and a merge gate may be polling for it: it takes the
// gate lane, so it is not queued behind a connector's resync. Everything else - a scheduled
// scan, pre-normalized events - takes the bulk lane, as before.
func TestAnIngestThatNamesACommitTakesTheGateLane(t *testing.T) {
	pub := &lanePublisher{}
	h := NewServer(pub, &fakeCollector{source: "trivy", produces: oneEvent("trivy")}).Handler()
	for _, target := range []string{
		"/ingest/trivy?slug=acme/api&sha=deadbeef&pr=7",
		"/ingest/trivy?slug=acme/api",
	} {
		if rec := do(h, httptest.NewRequest(http.MethodPost, target, strings.NewReader("{}"))); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: status %d: %s", target, rec.Code, rec.Body)
		}
	}
	body, _ := json.Marshal(ontology.Event{Source: "k8s", Nodes: []ontology.Node{{ID: "n", Label: ontology.LabelContainer}}})
	if rec := do(h, httptest.NewRequest(http.MethodPost, "/ingest/events", strings.NewReader(string(body)))); rec.Code != http.StatusAccepted {
		t.Fatalf("/ingest/events: status %d: %s", rec.Code, rec.Body)
	}
	if want := []string{"gate", "bulk", "bulk"}; strings.Join(pub.lanes, ",") != strings.Join(want, ",") {
		t.Errorf("lanes %v, want %v", pub.lanes, want)
	}
}

// tracingPublisher records the trace each publish ran in.
type tracingPublisher struct {
	batchPublisher
	traces []tracing.SpanContext
}

func (p *tracingPublisher) PublishBatch(ctx context.Context, events []ontology.Event) (string, int, error) {
	p.traces = append(p.traces, tracing.SpanContextFrom(ctx))
	return p.batchPublisher.PublishBatch(ctx, events)
}

// An ingest is the root of the report's trace - or the child of the CI job's, when the
// scanner sends a traceparent - and the publish runs inside it, so the bus carries the
// trace on to the normalizer.
func TestAnIngestIsTraced(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{})
	pub := &tracingPublisher{}
	h := NewServer(pub, &fakeCollector{source: "trivy", produces: oneEvent("trivy")}).Handler()
	req := httptest.NewRequest(http.MethodPost, "/ingest/trivy", strings.NewReader("{}"))
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if rec := do(h, req); rec.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	spans := col.Flush(t)
	if len(spans) != 1 || spans[0].Name != "POST /ingest/{source}" {
		t.Fatalf("spans %+v, want the ingest's server span", spans)
	}
	in := spans[0]
	if in.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || in.ParentID != "00f067aa0ba902b7" {
		t.Errorf("the ingest span is in trace %s under %s, want the CI job's", in.TraceID, in.ParentID)
	}
	if len(pub.traces) != 1 || pub.traces[0].SpanID.String() != in.SpanID {
		t.Errorf("published in %+v, want inside the ingest's span %s", pub.traces, in.SpanID)
	}
}
