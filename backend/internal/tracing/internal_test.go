package tracing

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// traceparent as W3C writes it, and every way it can be wrong.
func TestParseTraceparent(t *testing.T) {
	const trace, span = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	sc, ok := parseTraceparent(" 00-" + trace + "-" + span + "-01 ")
	if !ok || sc.TraceID.String() != trace || sc.SpanID.String() != span || !sc.Sampled {
		t.Fatalf("a valid header: %+v %v", sc, ok)
	}
	if sc, ok := parseTraceparent("00-" + trace + "-" + span + "-02"); !ok || sc.Sampled {
		t.Errorf("flags 02 are not sampled: %+v %v", sc, ok)
	}
	if _, ok := parseTraceparent("01-" + trace + "-" + span + "-01-what-comes-next"); !ok {
		t.Error("a later version with more fields was refused")
	}
	for _, bad := range []string{
		"",
		"00-" + trace + "-" + span,               // short
		"00-" + trace + "-" + span + "-01-extra", // version 00 has four fields
		"ff-" + trace + "-" + span + "-01",       // version ff is invalid
		"00-" + strings.ToUpper(trace) + "-" + span + "-01",   // uppercase hex
		"00-00000000000000000000000000000000-" + span + "-01", // zero trace
		"00-" + trace + "-0000000000000000-01",                // zero span
		"00-" + trace + "-" + span + "-0g",                    // not hex
		"00_" + trace + "-" + span + "-01",                    // not a dash
		"01-" + trace + "-" + span + "-01x",                   // a later version, no dash before the rest
		"0x-" + trace + "-" + span + "-01",                    // version not hex
		"00-" + trace[:31] + "z-" + span + "-01",              // trace not hex
		"00-" + trace + "-" + span[:15] + "z-01",              // span not hex
	} {
		if _, ok := parseTraceparent(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
	if got := cleanTracestate("a=1, b=2"); got != "a=1, b=2" {
		t.Errorf("tracestate %q", got)
	}
	if cleanTracestate(strings.Repeat("a", 513)) != "" || cleanTracestate("a=\x01") != "" {
		t.Error("an oversize or control-character tracestate was passed on")
	}
}

// The ratio rule reads the trace id's low 63 bits: under the ratio's share of them, kept.
// Parent-based, a parent's decision wins; otherwise the parent is not consulted.
func TestSampler(t *testing.T) {
	id := func(low uint64) TraceID {
		var t TraceID
		binary.BigEndian.PutUint64(t[8:], low)
		return t
	}
	quarter, err := newSampler("traceidratio", "0.25")
	if err != nil {
		t.Fatal(err)
	}
	limit := uint64(1<<63) / 4 // in the low 63 bits; the id holds them shifted left by one
	if !quarter.sample(SpanContext{}, id((limit-1)<<1)) || quarter.sample(SpanContext{}, id(limit<<1)) {
		t.Error("the ratio's boundary is not where a quarter of the ids fall")
	}
	sampled := SpanContext{TraceID: id(1), SpanID: SpanID{1}, Sampled: true}
	notSampled := sampled
	notSampled.Sampled = false
	if quarter.sample(sampled, id(^uint64(0))) {
		t.Error("the plain ratio rule followed the parent")
	}
	pb, _ := newSampler("parentbased_traceidratio", "0")
	if !pb.sample(sampled, id(0)) || pb.sample(notSampled, id(0)) || pb.sample(SpanContext{}, id(0)) {
		t.Error("parent-based: a parent's decision does not win, or ratio 0 kept a root")
	}
	for name, root := range map[string]bool{"": true, "parentbased_always_on": true, "always_on": true,
		"always_off": false, "parentbased_always_off": false, "traceidratio": true} {
		s, err := newSampler(name, "")
		if err != nil {
			t.Fatal(name, err)
		}
		if s.sample(SpanContext{}, id(^uint64(0))) != root {
			t.Errorf("%q decides %v for a root, want %v", name, !root, root)
		}
	}
	if s, _ := newSampler("always_on", ""); !s.sample(notSampled, id(0)) {
		t.Error("always_on followed a parent that was not sampled")
	}
}

// A full queue drops the span and counts it rather than block whatever ended it.
func TestAFullQueueDropsTheSpan(t *testing.T) {
	tr := &Tracer{queue: make(chan *Span, 1)}
	before := spansCounted(t, "dropped")
	tr.enqueue(&Span{})
	tr.enqueue(&Span{})
	if got := spansCounted(t, "dropped") - before; got != 1 {
		t.Errorf("dropped counted %v, want 1", got)
	}
	if len(tr.queue) != 1 {
		t.Errorf("%d spans queued", len(tr.queue))
	}
}

// A span holds at most maxAttributes attributes, a key set twice keeps the later value,
// and a long value is cut on a character boundary.
func TestASpanIsBounded(t *testing.T) {
	tr := &Tracer{queue: make(chan *Span, 4), sampler: sampler{always: true}}
	_, s := tr.start(context.Background(), KindInternal, "bounded", nil)
	for i := 0; i < maxAttributes+10; i++ {
		s.SetAttributes(Int(strings.Repeat("k", i+1), i))
	}
	s.SetAttributes(Int("k", 99))
	long := strings.Repeat("é", maxValueBytes) // two bytes each
	s.SetAttributes(String("k", long))
	for i := 0; i < maxEvents+5; i++ {
		s.RecordError(context.Canceled)
	}
	if len(s.attrs) != maxAttributes || s.attrs[0].Key != "k" || len(s.attrs[0].str) > maxValueBytes || !utf8.ValidString(s.attrs[0].str) {
		t.Errorf("%d attributes, the first %q of %d bytes", len(s.attrs), s.attrs[0].Key, len(s.attrs[0].str))
	}
	if len(s.events) != maxEvents {
		t.Errorf("%d events", len(s.events))
	}
	s.End()
	s.End()
	if len(tr.queue) != 1 {
		t.Errorf("ended twice, queued %d times", len(tr.queue))
	}
	s.SetName("renamed")
	s.Fail("late")
	if s.name != "bounded" || s.message == "late" {
		t.Error("a span changed after it ended")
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
