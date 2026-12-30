// Package tracingtest receives what the tracer exports, for tests: an OTLP/HTTP endpoint
// that decodes each request with protowire, field by field and wire type by wire type, as
// a collector reads it - a field written under the wrong number or type fails the test.
package tracingtest

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
)

// Span is an exported span as the collector read it.
type Span struct {
	TraceID, SpanID, ParentID string
	TraceState                string
	Name                      string
	Kind                      int
	Start, End                time.Time
	Attrs                     map[string]any
	Events                    []Event
	StatusCode                int
	StatusMessage             string
	Flags                     uint32
}

// Event is a span event as the collector read it.
type Event struct {
	Name  string
	At    time.Time
	Attrs map[string]any
}

// Collector is an OTLP/HTTP endpoint keeping what it receives.
type Collector struct {
	URL string

	mu       sync.Mutex
	spans    []Span
	resource map[string]any
	scope    string
	headers  []http.Header
	answers  []int
	tracer   *tracing.Tracer
}

// Install starts a collector and installs a tracer that exports to it, with c's sampler
// and headers when given; both are undone when the test ends. Answers are the status codes
// of the first requests, 200 after them.
func Install(t testing.TB, c tracing.Config, answers ...int) *Collector {
	t.Helper()
	col := &Collector{answers: answers}
	srv := httptest.NewServer(http.HandlerFunc(col.serve(t)))
	col.URL = srv.URL + "/v1/traces"
	c.TracesEndpoint = col.URL
	tr, err := tracing.New(c)
	if err != nil {
		srv.Close()
		t.Fatalf("tracing.New: %v", err)
	}
	col.tracer = tr
	tracing.Install(tr)
	t.Cleanup(func() {
		tracing.Install(nil)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tr.Shutdown(ctx)
		srv.Close()
	})
	return col
}

// Tracer is the tracer the collector receives from.
func (c *Collector) Tracer() *tracing.Tracer { return c.tracer }

// Flush exports what has ended, and returns every span received so far.
func (c *Collector) Flush(t testing.TB) []Span {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.tracer.ForceFlush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return c.Spans()
}

// Spans returns every span received so far.
func (c *Collector) Spans() []Span {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Span(nil), c.spans...)
}

// Resource returns the resource attributes of the last request.
func (c *Collector) Resource() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resource
}

// Scope returns the instrumentation scope's name of the last request.
func (c *Collector) Scope() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.scope
}

// Requests returns the headers of every request received.
func (c *Collector) Requests() []http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]http.Header(nil), c.headers...)
}

// Named returns the received spans called name.
func (c *Collector) Named(name string) []Span {
	var out []Span
	for _, s := range c.Spans() {
		if s.Name == name {
			out = append(out, s)
		}
	}
	return out
}

func (c *Collector) serve(t testing.TB) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("collector: read: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.headers = append(c.headers, r.Header.Clone())
		status := http.StatusOK
		if len(c.answers) > 0 {
			status, c.answers = c.answers[0], c.answers[1:]
		}
		c.mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Errorf("collector: %s with Content-Type %q, want a POST of application/x-protobuf", r.Method, r.Header.Get("Content-Type"))
		}
		resource, scope, spans, err := decodeRequest(body)
		if err != nil {
			t.Errorf("collector: the request is not an ExportTraceServiceRequest: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.resource, c.scope = resource, scope
		c.spans = append(c.spans, spans...)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}
}

// field is one field of a protobuf message.
type field struct {
	num   protowire.Number
	typ   protowire.Type
	u     uint64
	bytes []byte
}

// signed is a number that may be below zero, which protobuf writes as the uint64 with its bits.
func (f field) signed() int64 { return int64(f.u) } // #nosec G115

func fields(b []byte) ([]field, error) {
	var out []field
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		f := field{num: num, typ: typ}
		switch typ {
		case protowire.VarintType:
			f.u, n = protowire.ConsumeVarint(b)
		case protowire.Fixed64Type:
			f.u, n = protowire.ConsumeFixed64(b)
		case protowire.Fixed32Type:
			var v uint32
			v, n = protowire.ConsumeFixed32(b)
			f.u = uint64(v)
		case protowire.BytesType:
			f.bytes, n = protowire.ConsumeBytes(b)
		default:
			return nil, fmt.Errorf("field %d: wire type %d", num, typ)
		}
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		out = append(out, f)
	}
	return out, nil
}

// expect checks a known field's wire type: a mismatch is what a collector rejects.
func expect(msg string, f field, typ protowire.Type) error {
	if f.typ != typ {
		return fmt.Errorf("%s field %d: wire type %d, want %d", msg, f.num, f.typ, typ)
	}
	return nil
}

func decodeRequest(b []byte) (map[string]any, string, []Span, error) {
	fs, err := fields(b)
	if err != nil {
		return nil, "", nil, err
	}
	var resource map[string]any
	var scope string
	var spans []Span
	for _, f := range fs {
		if f.num != 1 {
			return nil, "", nil, fmt.Errorf("ExportTraceServiceRequest: unknown field %d", f.num)
		}
		if err := expect("ExportTraceServiceRequest", f, protowire.BytesType); err != nil {
			return nil, "", nil, err
		}
		rfs, err := fields(f.bytes)
		if err != nil {
			return nil, "", nil, err
		}
		for _, rf := range rfs {
			if err := expect("ResourceSpans", rf, protowire.BytesType); err != nil {
				return nil, "", nil, err
			}
			switch rf.num {
			case 1: // resource
				if resource, err = decodeResource(rf.bytes); err != nil {
					return nil, "", nil, err
				}
			case 2: // scope_spans
				s, sp, err := decodeScopeSpans(rf.bytes)
				if err != nil {
					return nil, "", nil, err
				}
				scope, spans = s, append(spans, sp...)
			default:
				return nil, "", nil, fmt.Errorf("ResourceSpans: unknown field %d", rf.num)
			}
		}
	}
	return resource, scope, spans, nil
}

func decodeResource(b []byte) (map[string]any, error) {
	fs, err := fields(b)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, f := range fs {
		if f.num != 1 {
			return nil, fmt.Errorf("Resource: unknown field %d", f.num)
		}
		if err := expect("Resource", f, protowire.BytesType); err != nil {
			return nil, err
		}
		k, v, err := decodeKeyValue(f.bytes)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func decodeScopeSpans(b []byte) (string, []Span, error) {
	fs, err := fields(b)
	if err != nil {
		return "", nil, err
	}
	var scope string
	var spans []Span
	for _, f := range fs {
		if err := expect("ScopeSpans", f, protowire.BytesType); err != nil {
			return "", nil, err
		}
		switch f.num {
		case 1: // scope: InstrumentationScope{name=1, version=2}
			sfs, err := fields(f.bytes)
			if err != nil {
				return "", nil, err
			}
			for _, sf := range sfs {
				if err := expect("InstrumentationScope", sf, protowire.BytesType); err != nil {
					return "", nil, err
				}
				if sf.num == 1 {
					scope = string(sf.bytes)
				}
			}
		case 2:
			s, err := decodeSpan(f.bytes)
			if err != nil {
				return "", nil, err
			}
			spans = append(spans, s)
		default:
			return "", nil, fmt.Errorf("ScopeSpans: unknown field %d", f.num)
		}
	}
	return scope, spans, nil
}

func decodeSpan(b []byte) (Span, error) {
	fs, err := fields(b)
	if err != nil {
		return Span{}, err
	}
	s := Span{Attrs: map[string]any{}}
	wire := map[protowire.Number]protowire.Type{
		1: protowire.BytesType, 2: protowire.BytesType, 3: protowire.BytesType, 4: protowire.BytesType,
		5: protowire.BytesType, 6: protowire.VarintType, 7: protowire.Fixed64Type, 8: protowire.Fixed64Type,
		9: protowire.BytesType, 11: protowire.BytesType, 15: protowire.BytesType, 16: protowire.Fixed32Type,
	}
	for _, f := range fs {
		want, known := wire[f.num]
		if !known {
			return Span{}, fmt.Errorf("Span: unexpected field %d", f.num)
		}
		if err := expect("Span", f, want); err != nil {
			return Span{}, err
		}
		switch f.num {
		case 1:
			if len(f.bytes) != 16 {
				return Span{}, fmt.Errorf("trace_id of %d bytes", len(f.bytes))
			}
			s.TraceID = hex.EncodeToString(f.bytes)
		case 2:
			if len(f.bytes) != 8 {
				return Span{}, fmt.Errorf("span_id of %d bytes", len(f.bytes))
			}
			s.SpanID = hex.EncodeToString(f.bytes)
		case 3:
			s.TraceState = string(f.bytes)
		case 4:
			if len(f.bytes) != 8 {
				return Span{}, fmt.Errorf("parent_span_id of %d bytes", len(f.bytes))
			}
			s.ParentID = hex.EncodeToString(f.bytes)
		case 5:
			s.Name = string(f.bytes)
		case 6:
			s.Kind = int(f.signed())
		case 7:
			s.Start = time.Unix(0, f.signed())
		case 8:
			s.End = time.Unix(0, f.signed())
		case 9:
			k, v, err := decodeKeyValue(f.bytes)
			if err != nil {
				return Span{}, err
			}
			s.Attrs[k] = v
		case 11:
			e, err := decodeEvent(f.bytes)
			if err != nil {
				return Span{}, err
			}
			s.Events = append(s.Events, e)
		case 15:
			sfs, err := fields(f.bytes)
			if err != nil {
				return Span{}, err
			}
			for _, sf := range sfs {
				switch sf.num {
				case 2:
					if err := expect("Status", sf, protowire.BytesType); err != nil {
						return Span{}, err
					}
					s.StatusMessage = string(sf.bytes)
				case 3:
					if err := expect("Status", sf, protowire.VarintType); err != nil {
						return Span{}, err
					}
					s.StatusCode = int(sf.signed())
				default:
					return Span{}, fmt.Errorf("unexpected field %d in Status", sf.num)
				}
			}
		case 16:
			s.Flags = uint32(f.u) // #nosec G115 -- a fixed32 on the wire
		}
	}
	return s, nil
}

func decodeEvent(b []byte) (Event, error) {
	fs, err := fields(b)
	if err != nil {
		return Event{}, err
	}
	e := Event{Attrs: map[string]any{}}
	for _, f := range fs {
		switch f.num {
		case 1:
			if err := expect("Event", f, protowire.Fixed64Type); err != nil {
				return Event{}, err
			}
			e.At = time.Unix(0, f.signed())
		case 2:
			if err := expect("Event", f, protowire.BytesType); err != nil {
				return Event{}, err
			}
			e.Name = string(f.bytes)
		case 3:
			if err := expect("Event", f, protowire.BytesType); err != nil {
				return Event{}, err
			}
			k, v, err := decodeKeyValue(f.bytes)
			if err != nil {
				return Event{}, err
			}
			e.Attrs[k] = v
		default:
			return Event{}, fmt.Errorf("Event: unexpected field %d", f.num)
		}
	}
	return e, nil
}

// decodeKeyValue reads a KeyValue{key=1, value=2 AnyValue}; an AnyValue must hold exactly
// one of string=1, bool=2, int=3 - the kinds the exporter writes.
func decodeKeyValue(b []byte) (string, any, error) {
	fs, err := fields(b)
	if err != nil {
		return "", nil, err
	}
	var key string
	var value any
	var set bool
	for _, f := range fs {
		if err := expect("KeyValue", f, protowire.BytesType); err != nil {
			return "", nil, err
		}
		switch f.num {
		case 1:
			key = string(f.bytes)
		case 2:
			vfs, err := fields(f.bytes)
			if err != nil {
				return "", nil, err
			}
			if len(vfs) != 1 {
				return "", nil, fmt.Errorf("AnyValue of %q holds %d values", key, len(vfs))
			}
			v := vfs[0]
			wire := map[protowire.Number]protowire.Type{1: protowire.BytesType, 2: protowire.VarintType, 3: protowire.VarintType}
			want, known := wire[v.num]
			if !known {
				return "", nil, fmt.Errorf("AnyValue of %q: field %d", key, v.num)
			}
			if err := expect("AnyValue", v, want); err != nil {
				return "", nil, err
			}
			switch v.num {
			case 1:
				value = string(v.bytes)
			case 2:
				value = v.u != 0
			case 3:
				value = v.signed()
			}
			set = true
		default:
			return "", nil, fmt.Errorf("KeyValue: unexpected field %d", f.num)
		}
	}
	if key == "" || !set {
		return "", nil, fmt.Errorf("KeyValue %q without a key or a value", key)
	}
	return key, value, nil
}
