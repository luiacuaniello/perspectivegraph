package tracing

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
)

// The batching the OpenTelemetry SDKs default to (OTEL_BSP_*): spans wait in a bounded
// queue and leave in batches, every few seconds or as soon as a batch is full. A full
// queue drops the span rather than block the request, the pass or the write that ended it.
const (
	queueSize     = 2048
	batchSize     = 512
	flushInterval = 5 * time.Second
	exportTimeout = 10 * time.Second
	maxAttempts   = 4
	failLogEvery  = time.Minute
)

// Tracer starts spans and exports the sampled ones over OTLP/HTTP, protobuf-encoded.
type Tracer struct {
	sampler  sampler
	endpoint string
	headers  map[string]string
	client   *http.Client
	resource []byte // the encoded Resource every request carries
	scope    []byte // the encoded InstrumentationScope

	queue    chan *Span
	flushes  chan chan struct{}
	stop     chan struct{}
	done     chan struct{}
	ctx      context.Context // cancelled when a shutdown runs out of time
	cancel   context.CancelFunc
	stopping atomic.Bool

	failMu     sync.Mutex
	lastFailAt time.Time
	failed     int // spans lost since the failure last logged
	backoff    func(attempt int) time.Duration
}

func newTracer(endpoint string, headers map[string]string, smp sampler, resource []Attr, version string) *Tracer {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Tracer{
		sampler:  smp,
		endpoint: endpoint,
		headers:  headers,
		client:   &http.Client{Timeout: exportTimeout},
		queue:    make(chan *Span, queueSize),
		flushes:  make(chan chan struct{}),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		ctx:      ctx,
		cancel:   cancel,
		backoff:  func(attempt int) time.Duration { return time.Duration(1<<attempt) * 500 * time.Millisecond },
	}
	for _, a := range resource {
		t.resource = appendMessage(t.resource, 1, a.encode())
	}
	t.scope = appendString(t.scope, 1, "github.com/luiacuaniello/perspectivegraph")
	if version != "" {
		t.scope = appendString(t.scope, 2, version)
	}
	go t.run()
	return t
}

// Endpoint is the URL spans are posted to.
func (t *Tracer) Endpoint() string { return t.endpoint }

// enqueue hands an ended span to the exporter, or drops it when the queue is full or the
// tracer is shutting down.
func (t *Tracer) enqueue(s *Span) {
	if t.stopping.Load() {
		metrics.TracingSpans.WithLabelValues("dropped").Inc()
		return
	}
	select {
	case t.queue <- s:
	default:
		metrics.TracingSpans.WithLabelValues("dropped").Inc()
	}
}

func (t *Tracer) run() {
	defer close(t.done)
	tick := time.NewTicker(flushInterval)
	defer tick.Stop()
	batch := make([]*Span, 0, batchSize)
	flush := func() {
		if len(batch) > 0 {
			t.export(batch)
			batch = batch[:0]
		}
	}
	add := func(s *Span) {
		if batch = append(batch, s); len(batch) == batchSize {
			flush()
		}
	}
	// drain takes what is queued, then exports it all.
	drain := func() {
		for {
			select {
			case s := <-t.queue:
				add(s)
			default:
				flush()
				return
			}
		}
	}
	for {
		select {
		case s := <-t.queue:
			add(s)
		case <-tick.C:
			flush()
		case done := <-t.flushes:
			drain()
			close(done)
		case <-t.stop:
			drain()
			return
		}
	}
}

// ForceFlush exports every span that ended before it was called, and returns once the
// collector has answered, or ctx ended.
func (t *Tracer) ForceFlush(ctx context.Context) error {
	done := make(chan struct{})
	select {
	case t.flushes <- done:
	case <-t.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown exports what is queued and stops the tracer. Spans that end afterwards are
// dropped. When ctx ends first, the export under way is abandoned.
func (t *Tracer) Shutdown(ctx context.Context) error {
	if t.stopping.CompareAndSwap(false, true) {
		close(t.stop)
	}
	select {
	case <-t.done:
		return nil
	case <-ctx.Done():
		t.cancel()
		<-t.done
		return ctx.Err()
	}
}

// export posts one batch, retrying what the OTLP specification calls retryable - 429, 502,
// 503, 504 and a connection that failed - with a growing pause, honouring Retry-After.
func (t *Tracer) export(spans []*Span) {
	body := t.encode(spans)
	ctx, cancel := context.WithTimeout(t.ctx, exportTimeout)
	defer cancel()
	var last error
attempts:
	for attempt := 0; attempt < maxAttempts; attempt++ {
		retry, wait, err := t.post(ctx, body)
		if err == nil {
			metrics.TracingSpans.WithLabelValues("exported").Add(float64(len(spans)))
			return
		}
		last = err
		if !retry || attempt == maxAttempts-1 {
			break
		}
		if wait <= 0 {
			wait = t.backoff(attempt)
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			last = fmt.Errorf("%w (gave up: %v)", last, ctx.Err())
			break attempts
		}
	}
	metrics.TracingSpans.WithLabelValues("failed").Add(float64(len(spans)))
	t.logFailure(len(spans), last)
}

func (t *Tracer) post(ctx context.Context, body []byte) (retry bool, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return ctx.Err() == nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 == 2 {
		return false, 0, nil
	}
	err = fmt.Errorf("the collector answered %s", resp.Status)
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		if secs, perr := strconv.Atoi(resp.Header.Get("Retry-After")); perr == nil && secs > 0 {
			wait = min(time.Duration(secs)*time.Second, exportTimeout)
		}
		return true, wait, err
	}
	return false, 0, err
}

// logFailure logs a lost batch - the first, then at most once a minute with how many spans
// were lost since - so a collector that is down does not flood the log it would explain.
func (t *Tracer) logFailure(n int, err error) {
	t.failMu.Lock()
	defer t.failMu.Unlock()
	t.failed += n
	if !t.lastFailAt.IsZero() && time.Since(t.lastFailAt) < failLogEvery {
		return
	}
	slog.Warn("tracing: spans not exported", "endpoint", t.endpoint, "spans_lost", t.failed, "err", err)
	t.lastFailAt, t.failed = time.Now(), 0
}

// encode is an ExportTraceServiceRequest (opentelemetry-proto, collector/trace/v1): one
// ResourceSpans with this process's resource, one ScopeSpans, the spans.
func (t *Tracer) encode(spans []*Span) []byte {
	var scoped []byte
	scoped = appendMessage(scoped, 1, t.scope)
	for _, s := range spans {
		scoped = appendMessage(scoped, 2, s.encode())
	}
	var rs []byte
	rs = appendMessage(rs, 1, t.resource)
	rs = appendMessage(rs, 2, scoped)
	return appendMessage(nil, 1, rs)
}

// Span flags (trace.proto): the W3C trace flags in the low byte, then whether the parent's
// remoteness is known and whether it was remote.
const (
	flagSampled        = 0x01
	flagHasIsRemote    = 0x100
	flagParentIsRemote = 0x200
)

// encode is the Span message (opentelemetry-proto, trace/v1).
func (s *Span) encode() []byte {
	var b []byte
	b = appendBytes(b, 1, s.sc.TraceID[:])
	b = appendBytes(b, 2, s.sc.SpanID[:])
	if s.sc.TraceState != "" {
		b = appendString(b, 3, s.sc.TraceState)
	}
	if s.parent != (SpanID{}) {
		b = appendBytes(b, 4, s.parent[:])
	}
	b = appendString(b, 5, s.name)
	b = appendVarint(b, 6, uint64(s.kind)) // #nosec G115 -- how protobuf writes a signed number
	b = appendFixed64(b, 7, uint64(s.start.UnixNano()))
	b = appendFixed64(b, 8, uint64(s.end.UnixNano()))
	for _, a := range s.attrs {
		b = appendMessage(b, 9, a.encode())
	}
	for _, e := range s.events {
		var ev []byte
		ev = appendFixed64(ev, 1, uint64(e.at.UnixNano()))
		ev = appendString(ev, 2, e.name)
		for _, a := range e.attrs {
			ev = appendMessage(ev, 3, a.encode())
		}
		b = appendMessage(b, 11, ev)
	}
	if s.failed {
		var st []byte
		if s.message != "" {
			st = appendString(st, 2, s.message)
		}
		st = appendVarint(st, 3, 2) // STATUS_CODE_ERROR
		b = appendMessage(b, 15, st)
	}
	flags := uint32(flagSampled | flagHasIsRemote)
	if s.parentRemote {
		flags |= flagParentIsRemote
	}
	b = protowire.AppendTag(b, 16, protowire.Fixed32Type)
	return protowire.AppendFixed32(b, flags)
}

// encode is the KeyValue message (common/v1), its value an AnyValue. A oneof member is
// written even at its zero value: that is how the receiver tells false from absent.
func (a Attr) encode() []byte {
	var v []byte
	switch a.kind {
	case attrString:
		v = appendString(v, 1, a.str)
	case attrBool:
		v = appendVarint(v, 2, uint64(a.num)) // #nosec G115 -- how protobuf writes a signed number
	case attrInt:
		v = appendVarint(v, 3, uint64(a.num)) // #nosec G115 -- how protobuf writes a signed number
	}
	kv := appendString(nil, 1, a.Key)
	return appendMessage(kv, 2, v)
}

func appendMessage(b []byte, n protowire.Number, msg []byte) []byte {
	b = protowire.AppendTag(b, n, protowire.BytesType)
	return protowire.AppendBytes(b, msg)
}

func appendBytes(b []byte, n protowire.Number, v []byte) []byte { return appendMessage(b, n, v) }

func appendString(b []byte, n protowire.Number, v string) []byte {
	b = protowire.AppendTag(b, n, protowire.BytesType)
	return protowire.AppendString(b, v)
}

func appendVarint(b []byte, n protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, n, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func appendFixed64(b []byte, n protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, n, protowire.Fixed64Type)
	return protowire.AppendFixed64(b, v)
}
