// Package broker wraps NATS JetStream, the event bus that decouples collectors
// (producers) from the normalization layer (consumer). JetStream gives us
// at-least-once delivery and buffering so a burst of scanner output never
// overwhelms the graph core.
package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	neturl "net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/httpx"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// dlqPrefix roots the dead-letter subjects. It is intentionally OUTSIDE the main
// stream's base.> filter so dead-lettered events are retained in their own stream and
// never re-consumed by the normalizer.
const dlqPrefix = "perspectivegraph.dlq"

// dlqSubjectFor scopes the dead-letter subject to one deployment's stream.
//
// It used to be a single constant while the DLQ STREAM was already named per-stream, and
// the mismatch had a sharp edge: two deployments sharing a NATS - staging and production
// on one cluster is the ordinary case - both claimed the same subject, so the second
// refused to start with "subjects overlap with an existing stream" and nothing in that
// message pointed at the cause. Found by giving each integration test its own stream.
func dlqSubjectFor(stream string) string {
	return dlqPrefix + "." + sanitizeToken(stream)
}

// maxDeliver caps the deliveries of a failing event: over redeliveryBackoff they last an
// hour. What makes an event fail is most often a database that is away - a restart, a
// failover, a managed service's upgrade - and 8 deliveries were spent within four minutes of
// it, and reports answered 202 were dead-lettered. An event still failing after an hour is
// poison, and is terminated instead of looping for ever.
const maxDeliver = 65

// olderMaxDeliver is what releases up to 1.44 allowed.
const olderMaxDeliver = 8

// redeliveryBackoff spaces out retries of a failing event; attempts beyond the
// list reuse the last delay.
var redeliveryBackoff = []time.Duration{
	time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute,
}

// DefaultMaxAge is how long an event may wait in the stream, and how long a
// dead-lettered one is kept, when Options.MaxAge is unset. A week matches the graph TTL
// the production values set: an event older than that would land already stale.
const DefaultMaxAge = 7 * 24 * time.Hour

// durableName is the consumer that drains the stream's bulk lane, and gateDurable the one
// that drains its gate lane. Every replica binds the same two durables, so JetStream hands
// each event to exactly one of them.
//
// Two lanes. The stream binds base.>, and the durables drain it on disjoint subjects:
//
//   - base.<source>, every event as it always was, goes to durableName;
//   - base.gate.<source>, an ingest that names a commit - a scan a merge gate may be
//     waiting on (PublishGateBatch) - goes to gateDurable.
//
// One consumer took events in the order they arrived, so a gate's scan of one image queued
// behind whatever had been published before it: a connector's resync of a large account
// is thousands of messages, and the build waited for all of them, or the gate gave up and
// said UNKNOWN. A replica consumes the two lanes side by side, so a gate's event waits for
// the bulk event being written at most - the graph's write lock serializes the two - and
// not for the backlog.
//
// The filters must not overlap: under InterestPolicy an event two consumers want is
// delivered to both. base.* matches one token after the base, so base.gate.trivy - two -
// is the gate lane's alone, and every subject an earlier release published to is still
// the bulk lane's.
const (
	durableName = "normalizer"
	gateDurable = "normalizer-gate"
	gateToken   = "gate"
)

// ackWait is how long JetStream waits for an ack before redelivering, and progressEvery
// how often an event still being handled asks for more time. The pair covers two
// failure modes at once: a replica that dies mid-event gets its event redelivered within
// ackWait, and a large event that legitimately takes longer than that is not redelivered
// to another replica while the first is still writing it - which used to happen past the
// 30s default and put two writers on the same nodes.
//
// Variables rather than constants so the integration test can prove the pair works
// without waiting minutes.
var (
	ackWait       = 2 * time.Minute
	progressEvery = 30 * time.Second
)

// pullBuffer caps how many events a replica holds before handling them. The handler runs
// one event at a time, and an event's ack timer starts when the server sends it, not when
// the handler reaches it: the client default of 500 left most of a backlog timing out in
// memory and being redelivered to someone else, and at up to 1 MB an event it was also
// half a gigabyte of heap.
const pullBuffer = 4

// Broker publishes and consumes ontology.Events over NATS JetStream.
type Broker struct {
	nc            *nats.Conn
	js            jetstream.JetStream
	stream        string
	streamSubject string // what the stream binds and the consumer filters (base.>)
	base          string // publish prefix: base + "." + source token
	dlq           string // dead-letter subject, scoped to this stream
	maxAge        time.Duration
	closing       atomic.Bool
	// kv records which messages of an ingest batch were applied (batch.go). Behind an
	// atomic pointer because a reconnect may create it while consumers read it.
	kv atomic.Pointer[kvHolder]
	// sweeper applies complete snapshots once their batch is applied (snapshot.go).
	sweeper Sweeper
	// ns is the server Embedded started, which Close stops; nil after Connect. storeFull
	// says that its disk took no writes when last tried; watchStore's alone once it runs.
	ns        *server.Server
	storeFull bool
}

type kvHolder struct{ jetstream.KeyValue }

// batches returns the batch bucket, or nil when it could not be created.
func (b *Broker) batches() jetstream.KeyValue {
	if h := b.kv.Load(); h != nil {
		return h.KeyValue
	}
	return nil
}

// Connect dials NATS and ensures the durable stream and its consumer exist. The
// configured subject is treated as a base ("perspective.events"); legacy values with a
// trailing ".*" or ".>" wildcard are accepted too. The stream always binds base.> so
// every published source token matches.
// TLSConfig points at PEM files for NATS transport security (all empty → no
// app-level TLS: plain nats://, or a tls:// URL that trusts the system store, or a
// service mesh that wraps the traffic). CAFile trusts a private CA for server-auth;
// CertFile + KeyFile add a client certificate for mutual TLS.
type TLSConfig struct {
	CAFile   string
	CertFile string
	KeyFile  string
}

// Options configures Connect. The zero value is valid: no TLS, DefaultMaxAge, and a
// connection that closes for good is only logged.
type Options struct {
	TLS TLSConfig
	// User and Password authenticate to a NATS that requires it - the chart's bundled
	// server does. Without them any workload that can reach the bus publishes events
	// straight onto it, past the ingest webhook's signature check. Empty User sends none.
	User, Password string
	// MaxAge bounds how long an event may wait in the stream, and how long a
	// dead-lettered one is kept, before JetStream discards it. <=0 means DefaultMaxAge.
	MaxAge time.Duration
	// OnClosed is called once if the connection closes for good while the broker is
	// still in use - not when Close is called - or an embedded server gives up its store.
	// The process should stop: nothing it ingests reaches the graph any more, and nothing
	// will reconnect it.
	OnClosed func(error)
}

func Connect(ctx context.Context, url, stream, subject string, o Options) (*Broker, error) {
	b := newBroker(stream, subject, o)
	nc, err := nats.Connect(url, b.connectOptions(o)...)
	if u := (*neturl.Error)(nil); errors.As(err, &u) {
		return nil, fmt.Errorf("nats connect: NATS_URL cannot be read as an address: %s", httpx.Reason(err))
	}
	if err != nil {
		return nil, fmt.Errorf("nats connect: %w", err)
	}
	return b.finishConnect(ctx, nc, stream)
}

// newBroker is a broker for stream and subject, not yet connected.
func newBroker(stream, subject string, o Options) *Broker {
	b := &Broker{stream: stream, dlq: dlqSubjectFor(stream), maxAge: o.MaxAge}
	if b.maxAge <= 0 {
		b.maxAge = DefaultMaxAge
	}
	b.streamSubject, b.base = normalizeSubject(subject)
	return b
}

// connectOptions are the client options Connect dials with.
func (b *Broker) connectOptions(o Options) []nats.Option {
	opts := []nats.Option{
		nats.Name("perspectivegraph"),
		// Reconnect for as long as it takes. The client default gives up after 60
		// attempts - about two minutes - and then closes the connection for good: the
		// consumer stops, the process keeps serving the API, and from then on every
		// ingest is lost behind a /healthz that still says ok. A NATS pod being
		// rescheduled takes longer than that often enough to matter.
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			metrics.BrokerConnected.Set(0)
			if !b.closing.Load() {
				slog.Warn("broker disconnected, reconnecting", "err", err)
			}
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			metrics.BrokerConnected.Set(1)
			slog.Info("broker reconnected", "url", nc.ConnectedUrlRedacted())
			// The server we reconnected to may not have our stream: a NATS without a
			// persistent volume comes back empty. Without this, publishes fail with "no
			// responders" and the consumer asks a consumer that no longer exists for
			// messages, for ever. Off the callback goroutine, which serialises every
			// connection callback.
			go func() {
				ectx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				if err := b.ensure(ectx); err != nil {
					slog.Error("broker reconnected but could not restore its stream", "err", err)
				}
			}()
		}),
		nats.ClosedHandler(func(nc *nats.Conn) {
			metrics.BrokerConnected.Set(0)
			if b.closing.Load() {
				return
			}
			err := nc.LastError()
			if err == nil {
				err = errors.New("connection closed")
			}
			slog.Error("broker connection closed for good", "err", err)
			if o.OnClosed != nil {
				o.OnClosed(fmt.Errorf("nats: %w", err))
			}
		}),
	}
	if o.User != "" {
		opts = append(opts, nats.UserInfo(o.User, o.Password))
	}
	if o.TLS.CAFile != "" {
		opts = append(opts, nats.RootCAs(o.TLS.CAFile))
	}
	if o.TLS.CertFile != "" && o.TLS.KeyFile != "" {
		opts = append(opts, nats.ClientCert(o.TLS.CertFile, o.TLS.KeyFile))
	}
	return opts
}

// finishConnect makes a dialled connection the broker's: the stream, its consumer and the
// batch bucket.
func (b *Broker) finishConnect(ctx context.Context, nc *nats.Conn, stream string) (*Broker, error) {
	b.nc = nc
	metrics.BrokerConnected.Set(1)
	fail := func(err error) (*Broker, error) {
		b.closing.Store(true)
		nc.Close()
		b.stopServer()
		return nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return fail(fmt.Errorf("jetstream init: %w", err))
	}
	b.js = js
	if err := b.ensure(ctx); err != nil {
		return fail(err)
	}

	url := nc.ConnectedUrlRedacted()
	if b.ns != nil {
		url = "in-process"
	}
	slog.Info("broker connected", "url", url, "stream", stream, "subject", b.streamSubject, "max_age", b.maxAge)
	return b, nil
}

// ensure creates, or brings up to date, the event stream, its dead-letter stream and the
// consumer. It is idempotent, and runs at Connect and again after every reconnect.
func (b *Broker) ensure(ctx context.Context) error {
	if err := b.ensureStream(ctx, streamConfig(b.stream, b.streamSubject, b.maxAge)); err != nil {
		return fmt.Errorf("create stream %q: %w", b.stream, err)
	}
	// Dead-letter stream: retains events that exhausted redelivery so an operator
	// (or a future replay tool) can inspect them instead of losing them silently.
	if err := b.ensureStream(ctx, dlqStreamConfig(b.stream, b.maxAge)); err != nil {
		return fmt.Errorf("create DLQ stream: %w", err)
	}
	// The consumer is created HERE, before anything can publish, not when Consume starts.
	// The stream keeps an event only while a consumer is interested in it, and one
	// published before the first consumer exists is discarded on arrival - measured on
	// NATS 2.15. On a fresh install the ingest listener can accept a scan before the
	// consumer goroutine has run.
	for _, c := range b.consumerConfigs() {
		if _, err := b.js.CreateOrUpdateConsumer(ctx, b.stream, c); err != nil {
			return fmt.Errorf("create consumer %q: %w", c.Durable, err)
		}
	}
	// The batch bucket is bookkeeping for the merge gate, not delivery: without it events
	// still flow, and a gate waiting on a batch reports UNKNOWN. So its failure is logged,
	// never fatal.
	kv, err := b.js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:  "PG_BATCHES_" + sanitizeToken(b.stream),
		TTL:     batchTTL,
		History: 1,
		Storage: jetstream.FileStorage,
	})
	if err != nil {
		slog.Warn("ingest batches will not be tracked; the gate cannot wait for a whole report", "err", err)
		return nil
	}
	b.kv.Store(&kvHolder{kv})
	return nil
}

// ensureStream creates the stream from want, or brings an existing one's subjects,
// retention and age limit in line with it - and leaves every other setting as it finds
// it.
//
// Replacing the whole configuration, as CreateOrUpdateStream does, reset whatever the
// operator had set on the stream to its default, and the one that matters is the replica
// count. The HA recipe points the backend at a clustered NATS, and a stream forced back
// to one replica there loses its events with the node that holds them; the operator's
// `nats stream edit --replicas 3` was undone at every start, and since the stream is
// re-ensured after each reconnect, at every reconnect as well.
func (b *Broker) ensureStream(ctx context.Context, want jetstream.StreamConfig) error {
	for attempt := 0; ; attempt++ {
		s, err := b.js.Stream(ctx, want.Name)
		if errors.Is(err, jetstream.ErrStreamNotFound) {
			_, err = b.js.CreateStream(ctx, want)
			if errors.Is(err, jetstream.ErrStreamNameAlreadyInUse) && attempt == 0 {
				continue // another replica created it first: update that one instead
			}
			return err
		}
		if err != nil {
			return err
		}
		have := s.CachedInfo().Config
		cfg := have
		cfg.Subjects = want.Subjects
		cfg.Retention = want.Retention
		cfg.MaxAge = want.MaxAge
		if cfg.Retention == have.Retention && cfg.MaxAge == have.MaxAge && slices.Equal(cfg.Subjects, have.Subjects) {
			return nil
		}
		_, err = b.js.UpdateStream(ctx, cfg)
		return err
	}
}

// streamConfig is the event stream: file-backed, drained by one durable consumer.
//
// InterestPolicy deletes an event as soon as that consumer acks (or terminates) it, so
// the stream holds the backlog and nothing else. It used to be the default LimitsPolicy
// with no limit set, which kept every event ever ingested - a scan per build and a
// connector pass every fifteen minutes, on a volume nothing ever emptied. MaxAge is the
// backstop for a backlog nobody is draining.
//
// Not WorkQueuePolicy, which reads as the obvious choice: JetStream refuses to change an
// existing stream to or from it, so every deployment upgraded from a release that
// created the stream would fail to start. Limits to Interest is an update it accepts.
func streamConfig(stream, subject string, maxAge time.Duration) jetstream.StreamConfig {
	return jetstream.StreamConfig{
		Name:      stream,
		Subjects:  []string{subject},
		Storage:   jetstream.FileStorage,
		Retention: jetstream.InterestPolicy,
		MaxAge:    maxAge,
	}
}

// dlqStreamConfig keeps dead-lettered events for MaxAge. Nothing consumes this stream,
// so it keeps the default LimitsPolicy: under InterestPolicy it would keep nothing.
func dlqStreamConfig(stream string, maxAge time.Duration) jetstream.StreamConfig {
	return jetstream.StreamConfig{
		Name:     stream + "_DLQ",
		Subjects: []string{dlqSubjectFor(stream)},
		Storage:  jetstream.FileStorage,
		MaxAge:   maxAge,
	}
}

func consumerConfig(durable, filter string) jetstream.ConsumerConfig {
	return jetstream.ConsumerConfig{
		Durable:       durable,
		FilterSubject: filter,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       ackWait,
		MaxDeliver:    maxDeliver,
	}
}

// consumerConfigs are the two lanes' consumers, the gate lane first.
func (b *Broker) consumerConfigs() []jetstream.ConsumerConfig {
	return []jetstream.ConsumerConfig{
		consumerConfig(gateDurable, b.base+"."+gateToken+".*"),
		consumerConfig(durableName, b.base+".*"),
	}
}

// Publish serializes an event and pushes it onto the bus, split into chunks when it
// exceeds the server's message limit (batch.go). The subject is suffixed with the event
// source so consumers can filter by collector.
func (b *Broker) Publish(ctx context.Context, ev ontology.Event) error {
	bodies, err := splitEvent(ev, b.messageLimit())
	if err != nil {
		return err
	}
	subject := b.subjectFor(ev.Source)
	ctx, span := tracing.StartKind(ctx, tracing.KindProducer, "publish "+subject,
		tracing.String("messaging.system", "nats"),
		tracing.String("messaging.destination.name", subject),
		tracing.Int("messaging.batch.message_count", len(bodies)))
	defer span.End()
	for _, data := range bodies {
		msg := &nats.Msg{Subject: subject, Data: data, Header: nats.Header{}}
		tracing.Inject(ctx, msg.Header)
		if _, err := b.js.PublishMsg(ctx, msg); err != nil {
			span.RecordError(err)
			return fmt.Errorf("publish %q: %w", subject, err)
		}
	}
	return nil
}

// Consume invokes handler for every event on the two consumers Connect created, the gate
// lane's and the bulk lane's, side by side. Failing events are redelivered with backoff up
// to maxDeliver times, then terminated.
//
// It blocks until ctx is cancelled, and returns an error if a consumer stops on its own
// first - the connection closed, or someone deleted the consumer. That used to go
// unnoticed: Consume sat on ctx while nothing arrived, so the process looked healthy and
// ingested nothing.
func (b *Broker) Consume(ctx context.Context, handler func(context.Context, ontology.Event) error) error {
	var lanes []jetstream.ConsumeContext
	defer func() {
		for _, cc := range lanes {
			cc.Stop()
		}
	}()
	for _, c := range b.consumerConfigs() {
		cons, err := b.js.Consumer(ctx, b.stream, c.Durable)
		if err != nil {
			return fmt.Errorf("consumer %q: %w", c.Durable, err)
		}
		cc, err := cons.Consume(b.deliver(ctx, handler),
			jetstream.PullMaxMessages(pullBuffer),
			jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, err error) {
				slog.Warn("broker consumer error", "consumer", c.Durable, "err", err)
			}),
		)
		if err != nil {
			return fmt.Errorf("start consume %q: %w", c.Durable, err)
		}
		lanes = append(lanes, cc)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-lanes[0].Closed():
	case <-lanes[1].Closed():
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("broker consumer stopped: the connection closed or a consumer was deleted")
}

// deliver is the consume callback: handle one message, then ack it, or have it redelivered
// later, or dead-letter it.
func (b *Broker) deliver(ctx context.Context, handler func(context.Context, ontology.Event) error) jetstream.MessageHandler {
	return func(msg jetstream.Msg) {
		// The message's own context, the child of the span that published it: ctx is the
		// consumer's, shared by every delivery, so it is never reassigned here.
		mctx, span := tracing.StartKind(tracing.Extract(ctx, msg.Headers()), tracing.KindConsumer, "process "+msg.Subject(),
			tracing.String("messaging.system", "nats"),
			tracing.String("messaging.destination.name", msg.Subject()))
		defer span.End()
		attempt, received, durable := uint64(1), time.Time{}, ""
		if meta, merr := msg.Metadata(); merr == nil {
			attempt, received, durable = meta.NumDelivered, meta.Timestamp, meta.Consumer
		}
		span.SetAttributes(tracing.Int64("messaging.delivery.attempt", int64(attempt)))
		var ev ontology.Event
		if err := json.Unmarshal(msg.Data(), &ev); err != nil {
			span.RecordError(err)
			slog.Error("drop malformed event", "err", err)
			metrics.NormalizeEvents.WithLabelValues("error").Inc()
			b.deadLetter(ctx, msg.Data())
			_ = msg.Term() // poison message - do not redeliver
			return
		}
		ev.Received = received
		span.SetAttributes(tracing.String("perspectivegraph.source", ev.Source), tracing.String("perspectivegraph.tenant", ev.Tenant),
			tracing.Int("perspectivegraph.nodes", len(ev.Nodes)), tracing.Int("perspectivegraph.edges", len(ev.Edges)))
		stop := keepInProgress(msg, progressEvery)
		err := handler(mctx, ev)
		stop()
		if err != nil {
			span.RecordError(err)
			metrics.NormalizeEvents.WithLabelValues("error").Inc()
			delay, giveUp := retryOrDeadLetter(attempt)
			if giveUp || !b.comesAgain(ctx, durable, attempt) {
				slog.Error("handler failed, giving up after max deliveries - dead-lettering",
					"source", ev.Source, "attempts", attempt, "err", err)
				b.deadLetter(ctx, msg.Data())
				_ = msg.Term()
				return
			}
			slog.Warn("handler failed, will redeliver",
				"source", ev.Source, "attempt", attempt, "retry_in", delay, "err", err)
			_ = msg.NakWithDelay(delay)
			return
		}
		metrics.NormalizeEvents.WithLabelValues("ok").Inc()
		b.recordSnapshot(mctx, msg.Headers(), ev) // before the mark, so a complete batch has all its records
		b.markApplied(mctx, msg.Headers())
		_ = msg.Ack()
		b.maybeSweep(mctx, msg.Headers())
	}
}

// keepInProgress tells JetStream, every `every`, that msg is still being worked on, so
// its ack timer restarts instead of expiring into a redelivery. The returned func stops
// it and must be called before the message is acked.
func keepInProgress(msg jetstream.Msg, every time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				_ = msg.InProgress()
			}
		}
	}()
	return func() { close(done) }
}

// Close drains and closes the underlying connection, and stops the embedded server if
// there is one. OnClosed is not called for it.
func (b *Broker) Close() {
	b.closing.Store(true)
	if b.nc != nil {
		_ = b.nc.Drain()
	}
	b.stopServer()
}

// subjectFor is the bulk lane's subject for an event from source, gateSubjectFor the gate
// lane's (see durableName).
func (b *Broker) subjectFor(source string) string {
	return b.base + "." + sanitizeToken(source)
}

func (b *Broker) gateSubjectFor(source string) string {
	return b.base + "." + gateToken + "." + sanitizeToken(source)
}

// deadLetter retains an undeliverable event in the DLQ stream and counts it.
// Best-effort: a failed DLQ publish is logged, never blocks Term.
func (b *Broker) deadLetter(ctx context.Context, data []byte) {
	metrics.BrokerDeadLettered.Inc()
	if _, err := b.js.Publish(context.WithoutCancel(ctx), b.dlq, data); err != nil {
		slog.Warn("dead-letter publish failed", "err", err)
	}
}

// normalizeSubject turns the configured subject into the stream binding and
// the publish base. "perspective.events", "perspective.events.*" and
// "perspective.events.>" all yield ("perspective.events.>", "perspective.events").
func normalizeSubject(configured string) (streamSubject, base string) {
	base = strings.TrimSpace(configured)
	base = strings.TrimSuffix(base, ".>")
	base = strings.TrimSuffix(base, ".*")
	base = strings.TrimSuffix(base, ".")
	if base == "" {
		base = "perspective.events"
	}
	return base + ".>", base
}

// sanitizeToken makes an event source safe to embed as a single NATS subject
// token: anything outside [A-Za-z0-9_-] (dots, spaces, wildcards, …) becomes
// '-', and an empty source becomes "unknown".
func sanitizeToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "unknown"
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			sb.WriteRune(r)
		default:
			sb.WriteRune('-')
		}
	}
	return sb.String()
}

// retryOrDeadLetter decides what a failed delivery has earned: another attempt after a
// backoff, or the dead-letter queue.
//
// It is a function rather than three lines inside the consume callback because the
// boundary is the whole point and it is off-by-one country. Give up one delivery too
// early and an event that would have succeeded on its last retry is dead-lettered - a
// node missing from the graph, so an attack path that never appears. Give up one too
// late and a permanently failing event is redelivered for ever, and the backlog behind
// it never drains. `attempt` is 1-based: it is NumDelivered, which is 1 on the first
// delivery, so the cap is reached when attempt EQUALS maxDeliver.
func retryOrDeadLetter(attempt uint64) (delay time.Duration, giveUp bool) {
	if attempt >= maxDeliver {
		return 0, true
	}
	return backoffFor(attempt), false
}

// comesAgain reports whether JetStream will deliver an event again after this attempt. All
// replicas share the two consumers, and each puts its own release's number of deliveries on
// them when it connects: during a rolling upgrade an older one that reconnects lowers it.
// JetStream stops at that number without a dead letter or a word. So this release's number
// is put back in time, and where that cannot be done the event is given up on the last
// delivery that somebody receives.
func (b *Broker) comesAgain(ctx context.Context, durable string, attempt uint64) bool {
	if attempt < olderMaxDeliver-1 {
		return true
	}
	cons, err := b.js.Consumer(ctx, b.stream, durable)
	if err != nil {
		return true // the bus is away, and delivers the event again when it is back
	}
	limit := cons.CachedInfo().Config.MaxDeliver
	if limit <= 0 || limit >= maxDeliver {
		return true
	}
	for _, c := range b.consumerConfigs() {
		if c.Durable == durable {
			_, err = b.js.CreateOrUpdateConsumer(ctx, b.stream, c)
		}
	}
	if err != nil {
		slog.Warn("an older replica lowered the number of deliveries on the event bus, and it cannot be put back",
			"consumer", durable, "deliveries", limit, "err", err)
		return attempt < uint64(limit) // #nosec G115 -- positive, checked above
	}
	slog.Info("an older replica lowered the number of deliveries on the event bus: put back",
		"consumer", durable, "was", limit, "now", maxDeliver)
	return true
}

// backoffFor returns the redelivery delay after the given (1-based) attempt.
func backoffFor(attempt uint64) time.Duration {
	i := int(attempt) - 1 // #nosec G115 -- redelivery attempt is small, bounded by MaxDeliver
	if i < 0 {
		i = 0
	}
	if i >= len(redeliveryBackoff) {
		i = len(redeliveryBackoff) - 1
	}
	return redeliveryBackoff[i]
}
