package tracing

import (
	"context"
	"encoding/hex"
	"strings"
)

// Carrier is a set of headers a trace travels in: http.Header and nats.Header both are.
type Carrier interface {
	Get(key string) string
	Set(key, value string)
}

const (
	headerTraceparent = "traceparent"
	headerTracestate  = "tracestate"
	maxTracestate     = 512 // W3C: 32 entries; a vendor may cut at 512 characters
)

// Inject writes the trace ctx carries into c, as W3C traceparent and tracestate, so the
// process that reads c continues it. Nothing is written when ctx carries no trace.
func Inject(ctx context.Context, c Carrier) {
	sc := SpanContextFrom(ctx)
	if !sc.IsValid() {
		return
	}
	flags := "00"
	if sc.Sampled {
		flags = "01"
	}
	c.Set(headerTraceparent, "00-"+sc.TraceID.String()+"-"+sc.SpanID.String()+"-"+flags)
	if sc.TraceState != "" {
		c.Set(headerTracestate, sc.TraceState)
	}
}

// Extract returns ctx carrying the trace c names, the parent of the next span started
// from it; ctx as it was when c names none, or names it in a form W3C does not allow.
func Extract(ctx context.Context, c Carrier) context.Context {
	sc, ok := parseTraceparent(c.Get(headerTraceparent))
	if !ok {
		return ctx
	}
	sc.Remote = true
	sc.TraceState = cleanTracestate(c.Get(headerTracestate))
	return context.WithValue(ctx, ctxKey{}, sc)
}

// parseTraceparent reads a W3C traceparent: version-traceid-parentid-flags, lowercase hex.
// A version above 00 may append fields after a dash, which are ignored; version ff and
// all-zero ids are invalid.
func parseTraceparent(h string) (SpanContext, bool) {
	h = strings.TrimSpace(h)
	if len(h) < 55 || h[2] != '-' || h[35] != '-' || h[52] != '-' {
		return SpanContext{}, false
	}
	version, ok := lowerHex(h[0:2])
	if !ok || version[0] == 0xff || (version[0] == 0 && len(h) != 55) || (len(h) > 55 && h[55] != '-') {
		return SpanContext{}, false
	}
	var sc SpanContext
	trace, ok1 := lowerHex(h[3:35])
	span, ok2 := lowerHex(h[36:52])
	flags, ok3 := lowerHex(h[53:55])
	if !ok1 || !ok2 || !ok3 {
		return SpanContext{}, false
	}
	copy(sc.TraceID[:], trace)
	copy(sc.SpanID[:], span)
	sc.Sampled = flags[0]&1 == 1
	return sc, sc.IsValid()
}

// lowerHex decodes hex that W3C allows: digits and lowercase letters only.
func lowerHex(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'F' {
			return nil, false
		}
	}
	b, err := hex.DecodeString(s)
	return b, err == nil
}

// cleanTracestate passes a tracestate on as it came, or not at all when it is longer than
// W3C allows or holds a character no header may: it is another vendor's state, not ours
// to repair.
func cleanTracestate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxTracestate {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return s
}
