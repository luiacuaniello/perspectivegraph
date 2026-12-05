// Package tracing records OpenTelemetry spans - a report from the ingest webhook through
// the bus, the normalizer and the graph write; each analysis pass; each API request - and
// exports them over OTLP/HTTP to the collector OTEL_EXPORTER_OTLP_ENDPOINT names.
//
// It is not the OpenTelemetry SDK. The SDK and its OTLP exporter would add a dozen modules
// to a project that counts them, for what is here a span, a sampler, the W3C traceparent
// header and one protobuf message - encoded with protowire, which the binary already links
// through the Prometheus client. What it leaves out is what this engine does not use:
// metrics and logs over OTLP, gRPC, span links, baggage.
//
// Off - the default - it costs a nil check: Start returns the context it was given and a
// nil *Span, whose methods do nothing.
package tracing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Kind is a span's OTLP SpanKind: what side of a call it is.
type Kind int8

// The kinds this engine records.
const (
	KindInternal Kind = 1
	KindServer   Kind = 2
	KindProducer Kind = 4
	KindConsumer Kind = 5
)

// Limits on what one span carries, so a span that loops cannot grow without bound.
const (
	maxAttributes = 64
	maxEvents     = 16
	maxValueBytes = 2048
)

// TraceID identifies a trace: every span of one report's journey shares it.
type TraceID [16]byte

// SpanID identifies a span within its trace.
type SpanID [8]byte

// String is the id in lowercase hex, as traceparent and every trace viewer write it.
func (t TraceID) String() string { return hex.EncodeToString(t[:]) }

// String is the id in lowercase hex.
func (s SpanID) String() string { return hex.EncodeToString(s[:]) }

// SpanContext is what crosses a process boundary: the trace, the span, and whether the
// trace is sampled.
type SpanContext struct {
	TraceID    TraceID
	SpanID     SpanID
	Sampled    bool
	Remote     bool   // it came from another process, through a header
	TraceState string // the W3C tracestate, passed on as it came
}

// IsValid reports whether the context names a trace and a span: W3C forbids both zero ids.
func (sc SpanContext) IsValid() bool { return sc.TraceID != TraceID{} && sc.SpanID != SpanID{} }

// ctxKey holds the innermost of a *Span started here and a SpanContext extracted from a
// header, so whichever came last is the parent of the next span.
type ctxKey struct{}

// SpanContextFrom returns the context of the span in ctx, local or remote; an invalid one
// when there is none.
func SpanContextFrom(ctx context.Context) SpanContext {
	switch v := ctx.Value(ctxKey{}).(type) {
	case *Span:
		return v.sc
	case SpanContext:
		return v
	}
	return SpanContext{}
}

var global atomic.Pointer[Tracer]

// Install makes t the tracer Start uses; nil turns tracing off.
func Install(t *Tracer) { global.Store(t) }

// Start begins an internal span, a child of the span ctx carries if it carries one.
func Start(ctx context.Context, name string, attrs ...Attr) (context.Context, *Span) {
	return StartKind(ctx, KindInternal, name, attrs...)
}

// StartKind begins a span of the given kind. With no tracer installed it returns ctx and
// a nil *Span.
func StartKind(ctx context.Context, kind Kind, name string, attrs ...Attr) (context.Context, *Span) {
	t := global.Load()
	if t == nil {
		return ctx, nil
	}
	return t.start(ctx, kind, name, attrs)
}

func (t *Tracer) start(ctx context.Context, kind Kind, name string, attrs []Attr) (context.Context, *Span) {
	parent := SpanContextFrom(ctx)
	s := &Span{tracer: t, kind: kind, name: name}
	s.sc.SpanID = newSpanID()
	if parent.IsValid() {
		s.sc.TraceID, s.sc.TraceState = parent.TraceID, parent.TraceState
		s.parent, s.parentRemote = parent.SpanID, parent.Remote
	} else {
		s.sc.TraceID = newTraceID()
	}
	// A span the sampler drops still goes into the context: the spans after it, here and
	// in the processes the trace reaches, then make the same decision.
	s.sc.Sampled = t.sampler.sample(parent, s.sc.TraceID)
	if s.sc.Sampled {
		s.start = time.Now()
		s.SetAttributes(attrs...)
	}
	return context.WithValue(ctx, ctxKey{}, s), s
}

// Span is one timed operation. A nil *Span is valid and records nothing, and so is one the
// sampler dropped, apart from carrying its trace onward.
type Span struct {
	tracer       *Tracer
	sc           SpanContext
	parent       SpanID
	parentRemote bool
	kind         Kind
	start        time.Time

	mu      sync.Mutex
	name    string
	attrs   []Attr
	events  []event
	failed  bool
	message string
	end     time.Time
	ended   bool
}

type event struct {
	at    time.Time
	name  string
	attrs []Attr
}

// SpanContext returns the span's identity, as a child or another process sees it.
func (s *Span) SpanContext() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.sc
}

func (s *Span) recording() bool { return s != nil && s.sc.Sampled }

// SetName renames the span: a server span learns its route only once the request is routed.
func (s *Span) SetName(name string) {
	if !s.recording() {
		return
	}
	s.mu.Lock()
	if !s.ended {
		s.name = name
	}
	s.mu.Unlock()
}

// SetAttributes adds attributes to the span; a key set twice keeps the later value.
func (s *Span) SetAttributes(attrs ...Attr) {
	if !s.recording() || len(attrs) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
next:
	for _, a := range attrs {
		a = a.clipped()
		for i := range s.attrs {
			if s.attrs[i].Key == a.Key {
				s.attrs[i] = a
				continue next
			}
		}
		if len(s.attrs) < maxAttributes {
			s.attrs = append(s.attrs, a)
		}
	}
}

// RecordError marks the span failed with err, recorded as the OpenTelemetry exception
// event. A nil err records nothing.
func (s *Span) RecordError(err error) {
	if !s.recording() || err == nil {
		return
	}
	msg := clip(err.Error())
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.failed, s.message = true, msg
	if len(s.events) < maxEvents {
		s.events = append(s.events, event{at: time.Now(), name: "exception",
			attrs: []Attr{String("exception.message", msg)}})
	}
}

// Fail marks the span failed, with a reason: for a failure that is not a Go error, a
// server's 5xx answer.
func (s *Span) Fail(reason string) {
	if !s.recording() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ended {
		s.failed, s.message = true, clip(reason)
	}
}

// End completes the span and hands it to the exporter. A second End does nothing.
func (s *Span) End() {
	if !s.recording() {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended, s.end = true, time.Now()
	s.mu.Unlock()
	s.tracer.enqueue(s)
}

func newTraceID() TraceID {
	var id TraceID
	for id == (TraceID{}) {
		_, _ = rand.Read(id[:]) // crypto/rand.Read does not fail (Go 1.24+)
	}
	return id
}

func newSpanID() SpanID {
	var id SpanID
	for id == (SpanID{}) {
		_, _ = rand.Read(id[:])
	}
	return id
}

// Attr is a span attribute: a key and a string, integer or boolean value.
type Attr struct {
	Key  string
	kind attrKind
	str  string
	num  int64
}

type attrKind uint8

const (
	attrString attrKind = iota
	attrBool
	attrInt
)

// String is a string attribute.
func String(key, value string) Attr { return Attr{Key: key, kind: attrString, str: value} }

// Int is an integer attribute.
func Int(key string, value int) Attr { return Attr{Key: key, kind: attrInt, num: int64(value)} }

// Int64 is an integer attribute.
func Int64(key string, value int64) Attr { return Attr{Key: key, kind: attrInt, num: value} }

// Bool is a boolean attribute.
func Bool(key string, value bool) Attr {
	a := Attr{Key: key, kind: attrBool}
	if value {
		a.num = 1
	}
	return a
}

func (a Attr) clipped() Attr {
	if a.kind == attrString {
		a.str = clip(a.str)
	}
	return a
}

// clip bounds a value at maxValueBytes without cutting a character in two.
func clip(s string) string {
	if len(s) <= maxValueBytes {
		return s
	}
	cut := maxValueBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
