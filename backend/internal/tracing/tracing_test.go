package tracing_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing/tracingtest"
)

const (
	remoteTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
	remoteSpan  = "00f067aa0ba902b7"
)

type headers map[string]string

func (h headers) Get(k string) string { return h[k] }
func (h headers) Set(k, v string)     { h[k] = v }

// Off, tracing is a nil check: the context comes back as it was, the span is nil, and
// every method of a nil span does nothing.
func TestOffStartReturnsTheContextAndANilSpan(t *testing.T) {
	tracing.Install(nil)
	ctx := context.Background()
	got, span := tracing.Start(ctx, "nothing", tracing.String("k", "v"))
	if got != ctx || span != nil {
		t.Fatalf("off: ctx changed=%v span=%v", got != ctx, span)
	}
	span.SetName("x")
	span.SetAttributes(tracing.Int("n", 1))
	span.RecordError(errors.New("e"))
	span.Fail("f")
	span.End()
	if span.SpanContext().IsValid() || tracing.SpanContextFrom(got).IsValid() {
		t.Error("a nil span has a context")
	}
	h := headers{}
	tracing.Inject(got, h)
	if len(h) != 0 {
		t.Errorf("off, Inject wrote %v", h)
	}
}

// What leaves the process is what a collector reads: the trace a caller started, a
// server span under it and a child under that, each attribute with its type, the error
// as the exception event and an error status, the resource naming the service, and the
// configured headers on the request.
func TestAnExportedSpanIsWhatACollectorReads(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{
		ServiceName:        "pg-test",
		ResourceAttributes: "deployment.environment.name=test, service.name=not-this",
		Headers:            "x-api-key=s%3Dcret,x-team = blue",
		Version:            "1.2.3",
	})
	ctx := tracing.Extract(context.Background(), headers{
		"traceparent": "00-" + remoteTrace + "-" + remoteSpan + "-01",
		"tracestate":  "vendor=x",
	})
	ctx, root := tracing.StartKind(ctx, tracing.KindServer, "root",
		tracing.String("s", "v"), tracing.Int("i", -7), tracing.Int64("i64", 1<<40),
		tracing.Bool("yes", true), tracing.Bool("no", false))
	if tracing.SpanContextFrom(ctx) != root.SpanContext() {
		t.Fatal("the span is not in its context")
	}
	_, child := tracing.Start(ctx, "child")
	child.RecordError(errors.New("boom"))
	child.End()
	root.SetAttributes(tracing.String("s", "replaced"))
	root.End()
	root.SetAttributes(tracing.String("late", "ignored")) // after End: not recorded

	spans := col.Flush(t)
	if len(spans) != 2 {
		t.Fatalf("%d spans exported, want 2", len(spans))
	}
	c, r := spans[0], spans[1]
	if r.Name != "root" || c.Name != "child" {
		t.Fatalf("exported %q then %q", c.Name, r.Name)
	}
	if r.TraceID != remoteTrace || c.TraceID != remoteTrace || r.ParentID != remoteSpan || c.ParentID != r.SpanID {
		t.Errorf("trace %s/%s, parents %s/%s: not the caller's trace", r.TraceID, c.TraceID, r.ParentID, c.ParentID)
	}
	if r.TraceState != "vendor=x" || c.TraceState != "vendor=x" {
		t.Errorf("tracestate %q/%q, want the caller's", r.TraceState, c.TraceState)
	}
	if r.Kind != 2 || c.Kind != 1 {
		t.Errorf("kinds %d/%d, want server (2) and internal (1)", r.Kind, c.Kind)
	}
	if r.Flags != 0x301 || c.Flags != 0x101 {
		t.Errorf("flags %#x/%#x, want a remote parent (0x301) and a local one (0x101)", r.Flags, c.Flags)
	}
	want := map[string]any{"s": "replaced", "i": int64(-7), "i64": int64(1 << 40), "yes": true, "no": false}
	for k, v := range want {
		if r.Attrs[k] != v {
			t.Errorf("attribute %s = %#v, want %#v", k, r.Attrs[k], v)
		}
	}
	if _, late := r.Attrs["late"]; late || len(r.Attrs) != len(want) {
		t.Errorf("attributes %v", r.Attrs)
	}
	if c.StatusCode != 2 || c.StatusMessage != "boom" || len(c.Events) != 1 ||
		c.Events[0].Name != "exception" || c.Events[0].Attrs["exception.message"] != "boom" {
		t.Errorf("the error recorded as status %d %q, events %+v", c.StatusCode, c.StatusMessage, c.Events)
	}
	if r.StatusCode != 0 {
		t.Errorf("a span with no error has status %d", r.StatusCode)
	}
	if !r.Start.Before(r.End) && !r.Start.Equal(r.End) || time.Since(r.Start) > time.Minute {
		t.Errorf("root ran from %v to %v", r.Start, r.End)
	}
	res := col.Resource()
	for k, v := range map[string]any{"service.name": "pg-test", "service.version": "1.2.3",
		"deployment.environment.name": "test", "telemetry.sdk.language": "go"} {
		if res[k] != v {
			t.Errorf("resource %s = %#v, want %#v", k, res[k], v)
		}
	}
	if id, _ := res["service.instance.id"].(string); len(id) != 32 {
		t.Errorf("service.instance.id %q", id)
	}
	if col.Scope() != "github.com/luiacuaniello/perspectivegraph" {
		t.Errorf("scope %q", col.Scope())
	}
	h := col.Requests()[0]
	if h.Get("X-Api-Key") != "s=cret" || h.Get("X-Team") != "blue" {
		t.Errorf("request headers %v", h)
	}
}

// A trace the sampler drops is dropped everywhere it goes: its context still travels,
// marked not sampled, so the spans after it - here and in the process it reaches - make
// the same decision rather than starting traces of their own. A caller's sampled trace is
// kept by the parent-based sampler whatever its root rule.
func TestTheSamplerDecisionTravelsWithTheTrace(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{Sampler: "parentbased_always_off"})
	ctx, dropped := tracing.Start(context.Background(), "dropped")
	if dropped == nil || !dropped.SpanContext().IsValid() || dropped.SpanContext().Sampled {
		t.Fatalf("a dropped root: %+v", dropped.SpanContext())
	}
	h := headers{}
	tracing.Inject(ctx, h)
	if !strings.HasSuffix(h["traceparent"], "-00") || !strings.Contains(h["traceparent"], dropped.SpanContext().TraceID.String()) {
		t.Errorf("traceparent %q, want the trace marked not sampled", h["traceparent"])
	}
	next, child := tracing.Start(tracing.Extract(context.Background(), h), "downstream")
	if child.SpanContext().TraceID != dropped.SpanContext().TraceID || child.SpanContext().Sampled {
		t.Errorf("downstream: %+v", child.SpanContext())
	}
	child.End()
	dropped.End()
	_ = next

	_, kept := tracing.Start(tracing.Extract(context.Background(), headers{"traceparent": "00-" + remoteTrace + "-" + remoteSpan + "-01"}), "kept")
	kept.End()
	spans := col.Flush(t)
	if len(spans) != 1 || spans[0].Name != "kept" {
		t.Fatalf("exported %+v, want only the span of the caller's sampled trace", spans)
	}
}

// 429, 502, 503 and 504 are retried; the batch goes on the attempt that succeeds.
func TestARetryableAnswerIsRetried(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{}, http.StatusServiceUnavailable, http.StatusTooManyRequests)
	before := spansCounted(t, "exported")
	_, s := tracing.Start(context.Background(), "once")
	s.End()
	if spans := col.Flush(t); len(spans) != 1 {
		t.Fatalf("%d spans after two refusals, want 1", len(spans))
	}
	if n := len(col.Requests()); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
	if got := spansCounted(t, "exported") - before; got != 1 {
		t.Errorf("exported counted %v, want 1", got)
	}
}

// Any other refusal loses the batch at once, counted - retrying a 400 sends it again for
// the same answer.
func TestARefusalIsNotRetriedAndIsCounted(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{}, http.StatusBadRequest)
	before := spansCounted(t, "failed")
	_, s := tracing.Start(context.Background(), "refused")
	s.End()
	if spans := col.Flush(t); len(spans) != 0 {
		t.Fatalf("%d spans received after a 400", len(spans))
	}
	if n := len(col.Requests()); n != 1 {
		t.Errorf("%d requests for a 400, want 1", n)
	}
	if got := spansCounted(t, "failed") - before; got != 1 {
		t.Errorf("failed counted %v, want 1", got)
	}
}

// Shutdown exports what is queued; a span that ends afterwards is dropped, not sent.
func TestShutdownExportsWhatIsQueued(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{})
	_, s := tracing.Start(context.Background(), "before")
	_, late := tracing.Start(context.Background(), "after")
	s.End()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := col.Tracer().Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	dropped := spansCounted(t, "dropped")
	late.End()
	if got := spansCounted(t, "dropped") - dropped; got != 1 {
		t.Errorf("a span ended after shutdown counted %v dropped, want 1", got)
	}
	if spans := col.Spans(); len(spans) != 1 || spans[0].Name != "before" {
		t.Errorf("exported %+v, want the span that ended before shutdown", spans)
	}
	if err := col.Tracer().ForceFlush(ctx); err != nil {
		t.Errorf("a flush after shutdown: %v", err)
	}
}

// A request is a server span named after its route, the child of the caller's trace, with
// the status it was answered with; a 5xx is an error, a 4xx is not. The handler finds the
// span in its context. Probes and scrapes are not traced.
func TestTheHandlerNamesTheSpanAfterTheRoute(t *testing.T) {
	col := tracingtest.Install(t, tracing.Config{})
	var inHandler tracing.SpanContext
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ingest/{source}", func(w http.ResponseWriter, r *http.Request) {
		inHandler = tracing.SpanContextFrom(r.Context())
		w.WriteHeader(http.StatusAccepted)
	})
	mux.HandleFunc("GET /boom", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	mux.HandleFunc("GET /nope", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusNotFound) })
	mux.HandleFunc("GET /plain", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {})
	srv := httptest.NewServer(tracing.Handler(mux))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ingest/trivy?sha=abc", nil)
	req.Header.Set("traceparent", "00-"+remoteTrace+"-"+remoteSpan+"-01")
	for _, r := range []*http.Request{req, get(t, srv.URL+"/boom"), get(t, srv.URL+"/nope"), get(t, srv.URL+"/plain"), get(t, srv.URL+"/healthz")} {
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if !inHandler.IsValid() {
		t.Fatal("the handler's context carries no span")
	}
	byName := map[string]tracingtest.Span{}
	for _, s := range col.Flush(t) {
		byName[s.Name] = s
	}
	if len(byName) != 4 {
		t.Fatalf("spans %v, want four and none for /healthz", byName)
	}
	in := byName["POST /ingest/{source}"]
	if in.TraceID != remoteTrace || in.ParentID != remoteSpan || in.Kind != 2 || in.SpanID != inHandler.SpanID.String() {
		t.Errorf("the ingest span %+v", in)
	}
	if in.Attrs["http.route"] != "/ingest/{source}" || in.Attrs["url.path"] != "/ingest/trivy" ||
		in.Attrs["http.request.method"] != "POST" || in.Attrs["http.response.status_code"] != int64(202) || in.StatusCode != 0 {
		t.Errorf("the ingest span's attributes %v, status %d", in.Attrs, in.StatusCode)
	}
	if b := byName["GET /boom"]; b.StatusCode != 2 || b.Attrs["http.response.status_code"] != int64(502) {
		t.Errorf("a 502: status %d, attributes %v", b.StatusCode, b.Attrs)
	}
	if n := byName["GET /nope"]; n.StatusCode != 0 || n.Attrs["http.response.status_code"] != int64(404) {
		t.Errorf("a 404: status %d, attributes %v", n.StatusCode, n.Attrs)
	}
	if p := byName["GET /plain"]; p.Attrs["http.response.status_code"] != int64(200) {
		t.Errorf("a write with no WriteHeader: %v", p.Attrs)
	}
}

func get(t *testing.T, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A setting the tracer cannot honour stops it from starting, with the key named; no
// endpoint is no tracer.
func TestNewRefusesWhatItCannotHonour(t *testing.T) {
	if tr, err := tracing.New(tracing.Config{Sampler: "nonsense"}); tr != nil || err != nil {
		t.Fatalf("no endpoint: %v, %v", tr, err)
	}
	for name, c := range map[string]tracing.Config{
		"OTEL_EXPORTER_OTLP_PROTOCOL":        {Endpoint: "http://c:4318", Protocol: "grpc"},
		"OTEL_EXPORTER_OTLP_ENDPOINT":        {Endpoint: "ftp://c:4318"},
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": {TracesEndpoint: "http://user:pass@c:4318/v1/traces"},
		"OTEL_EXPORTER_OTLP_HEADERS":         {Endpoint: "http://c:4318", Headers: "novalue"},
		"not a valid header name":            {Endpoint: "http://c:4318", Headers: "bad name=v"},
		"OTEL_TRACES_SAMPLER=":               {Endpoint: "http://c:4318", Sampler: "jaeger_remote"},
		"OTEL_TRACES_SAMPLER_ARG":            {Endpoint: "http://c:4318", Sampler: "traceidratio", SamplerArg: "1.5"},
		"OTEL_RESOURCE_ATTRIBUTES":           {Endpoint: "http://c:4318", ResourceAttributes: "k=%zz"},
	} {
		if _, err := tracing.New(c); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%+v: err %v, want one naming %s", c, err, name)
		}
	}
	// The start ends with the error in the log, and these hold a credential.
	for c, name := range map[tracing.Config]string{
		{Endpoint: "user:s3cret@c:4318"}:                                       "OTEL_EXPORTER_OTLP_ENDPOINT",
		{Endpoint: "http://user:s3cret@c:43x18"}:                               "OTEL_EXPORTER_OTLP_ENDPOINT",
		{Endpoint: "ftp://user:s3cret@c:4318"}:                                 "OTEL_EXPORTER_OTLP_ENDPOINT",
		{Endpoint: "http://c:4318", Headers: "Authorization: Bearer s3cret"}:   "OTEL_EXPORTER_OTLP_HEADERS",
		{Endpoint: "http://c:4318", Headers: "Authorization: Bearer s3cret=="}: "OTEL_EXPORTER_OTLP_HEADERS",
	} {
		if _, err := tracing.New(c); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%+v: err %v, want %s named and not its value", c, err, name)
		}
	}
	for c, want := range map[tracing.Config]string{
		{Endpoint: "http://c:4318"}:                                           "http://c:4318/v1/traces",
		{Endpoint: "https://c/otlp/"}:                                         "https://c/otlp/v1/traces",
		{Endpoint: "http://c:4318", TracesEndpoint: "http://t:9/custom/path"}: "http://t:9/custom/path",
		{Endpoint: "http://c:4318", Protocol: "http/protobuf"}:                "http://c:4318/v1/traces",
	} {
		tr, err := tracing.New(c)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if tr.Endpoint() != want {
			t.Errorf("%+v posts to %s, want %s", c, tr.Endpoint(), want)
		}
		_ = tr.Shutdown(context.Background())
	}
}

// spansCounted reads perspectivegraph_tracing_spans_total for an outcome the way Prometheus
// does, from the exposition the metrics handler serves.
func spansCounted(t *testing.T, outcome string) float64 {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	prefix := `perspectivegraph_tracing_spans_total{outcome="` + outcome + `"} `
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(line, prefix); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
	}
	t.Fatalf("no %s line in the exposition", prefix)
	return 0
}
