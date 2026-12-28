package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/audit"
	"github.com/luiacuaniello/perspectivegraph/internal/auth"
	"github.com/luiacuaniello/perspectivegraph/internal/clientip"
	"github.com/luiacuaniello/perspectivegraph/internal/coverage"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/luiacuaniello/perspectivegraph/internal/ratelimit"
	"github.com/luiacuaniello/perspectivegraph/internal/reqid"
	"github.com/luiacuaniello/perspectivegraph/internal/tracing"
	"github.com/luiacuaniello/perspectivegraph/pkg/ontology"
)

const maxIngestBody = 32 << 20 // 32 MiB

// MaxBody is the largest report the ingestion endpoint accepts, for senders that check
// before they send (perspectivegraph ingest) rather than learn it from a 413.
const MaxBody = maxIngestBody

// Publisher pushes normalized events onto the bus (implemented by broker.Broker).
type Publisher interface {
	Publish(ctx context.Context, ev ontology.Event) error
}

// BatchPublisher is a Publisher that can send one request's events as a tracked batch,
// so the caller can later ask whether all of it has reached the graph (see
// broker.PublishBatch). The id is empty when the batch cannot be tracked.
type BatchPublisher interface {
	PublishBatch(ctx context.Context, events []ontology.Event) (id string, messages int, err error)
}

// GatePublisher is a BatchPublisher with a lane for an ingest a merge gate may be waiting
// on - one that names a commit - so it is not queued behind a connector's resync (see
// broker.PublishGateBatch).
type GatePublisher interface {
	PublishGateBatch(ctx context.Context, events []ontology.Event) (id string, messages int, err error)
}

// tooLarge is implemented by a Publisher's error for an event holding an element too large
// to send (broker.ErrTooLarge). It is answered 413 rather than 502: the request cannot
// succeed by being retried.
type tooLarge interface{ TooLarge() bool }

// Server receives scanner output over HTTP and publishes normalized events.
type Server struct {
	pub        Publisher
	collectors map[string]Collector
	hmac       *auth.HMACVerifier
	audit      audit.Recorder
	limiter    *ratelimit.Limiter
	connStatus func() any // agentless connector health, for GET /connectors
	coverage   *coverage.Store
	ips        *clientip.Resolver // how the log names a sender's address
}

func NewServer(pub Publisher, collectors ...Collector) *Server {
	m := make(map[string]Collector, len(collectors))
	for _, c := range collectors {
		m[c.Source()] = c
	}
	return &Server{pub: pub, collectors: m, audit: audit.Nop{}}
}

// WithRateLimit caps ingest webhook requests per client IP. Returns the server
// for chaining; a nil limiter is a no-op.
func (s *Server) WithRateLimit(l *ratelimit.Limiter) *Server {
	s.limiter = l
	return s
}

// WithHMAC requires an HMAC-SHA256 body signature on every ingest webhook.
// Returns the server for chaining.
func (s *Server) WithHMAC(v *auth.HMACVerifier) *Server {
	s.hmac = v
	return s
}

// WithAudit records verified ingests to the audit log. Returns the server for
// chaining.
func (s *Server) WithAudit(rec audit.Recorder) *Server {
	if rec != nil {
		s.audit = rec
	}
	return s
}

// WithConnectorStatus exposes agentless-connector health at GET /connectors. The
// provider returns the status snapshot (e.g. *connector.Scheduler.Status); a nil
// provider serves an empty list. Returns the server for chaining.
func (s *Server) WithConnectorStatus(fn func() any) *Server {
	s.connStatus = fn
	return s
}

// WithCoverage records what each collector actually delivered, so the engine can later
// distinguish "no attack path" from "nothing was ever ingested about that". Returns the
// server for chaining; a nil store is a no-op.
func (s *Server) WithCoverage(c *coverage.Store) *Server {
	s.coverage = c
	return s
}

// Handler builds the HTTP routes for the ingestion endpoint. The ingest routes
// (the write path) are HMAC-protected when a verifier is configured; /healthz
// stays open.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	// Agentless connector health (open, like /healthz and /metrics): source,
	// last run, last error, events last run. No secrets - operational state only.
	mux.HandleFunc("GET /connectors", s.handleConnectors)

	// Rate limit, then HMAC-verify (when configured), then handle. The limiter
	// runs first so unauthenticated floods are dropped cheaply.
	guard := func(h http.Handler) http.Handler {
		if s.hmac != nil && s.hmac.Enabled() {
			h = s.hmac.Require(s.audit, h)
		}
		return s.limiter.Middleware(h)
	}
	// Tool-specific webhook, e.g. POST /ingest/trivy
	mux.Handle("POST /ingest/{source}", s.counted(guard(http.HandlerFunc(s.handleTool))))
	// Generic pre-normalized events (one Event or a JSON array of Events).
	mux.Handle("POST /ingest/events", s.counted(guard(http.HandlerFunc(s.handleEvents))))
	// Outermost, as on the API: a rejected webhook is the one an operator asks about.
	return reqid.Middleware(tracing.Handler(mux))
}

func (s *Server) handleConnectors(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var v any = []any{}
	if s.connStatus != nil {
		if st := s.connStatus(); st != nil {
			v = st
		}
	}
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleTool(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	c, ok := s.collectors[source]
	if !ok {
		known := append(slices.Collect(maps.Keys(s.collectors)), "events")
		slices.Sort(known)
		http.Error(w, "unknown collector: "+source+" - known: "+strings.Join(known, ", "), http.StatusNotFound)
		return
	}
	defer r.Body.Close()

	q := r.URL.Query()
	var notes Notes
	opts := Options{
		Repository: q.Get("repo"),
		RepoSlug:   q.Get("slug"),
		CommitSHA:  q.Get("sha"),
		Account:    q.Get("account"),
		Cluster:    q.Get("cluster"),
		Notes:      &notes,
	}
	if scope := q.Get("snapshot"); scope != "none" {
		opts.Snapshot = scope
	}
	if n, err := strconv.Atoi(q.Get("pr")); err == nil {
		opts.PRNumber = n
	}
	events, err := c.Parse(http.MaxBytesReader(w, r.Body, maxIngestBody), opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := declareSnapshot(events, q.Get("snapshot"), opts.PRProps() != nil, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// Declared complete, and not: it is taken for what it holds, and takes nothing away. What it
	// adds belongs to that scope all the same, for the next complete report to take back.
	if notes.Incomplete != "" {
		for i := range events {
			if sn := events[i].Snapshot; sn != nil {
				events[i].Snapshot, events[i].PartialOf = nil, sn.Scope
			}
		}
		slog.Warn("a report declared complete is not: nothing was retracted",
			"source", source, "scope", opts.Snapshot, "why", notes.Incomplete)
	}
	if len(notes.Ignored) > 0 {
		// Cut, because the names are the sender's and there may be any number of them.
		slog.Info("a report holds resources of types this source does not read",
			"source", source, "types", fmt.Sprintf("%.500s", fmt.Sprint(notes.Ignored)))
	}
	// A report that names a commit comes from CI, and a merge gate may be waiting on it.
	s.publishAll(w, r.Context(), events, opts.CommitSHA != "", notes)
}

// declareSnapshot settles whether an ingest is a complete snapshot, whose omissions the
// engine retracts once it has landed (ontology.Snapshot), from the ?snapshot= parameter:
//
//   - absent: the collector decides - Trivy for an image scanned by reference, Semgrep
//     for a named repository; every other source is partial;
//   - "none": the ingest is partial, whatever the collector would say - a scan filtered
//     by severity, say, beside an unfiltered feed of the same image;
//   - anything else: the scope this ingest describes in full, chosen by whoever sent it -
//     "cluster:prod" for a whole cluster's manifests, "aws:123456789012/eu-west-1" for a
//     whole account and region.
//
// A pull request's ingest is never complete: it describes a change that may never be
// merged, and retracting on its word would erase what runs. Asking for it is refused.
// Taken is stamped here, by the engine, so a sender's clock cannot order snapshots.
func declareSnapshot(events []ontology.Event, param string, pr bool, now time.Time) error {
	if param != "" && param != "none" {
		if !ontology.ValidScope(param) {
			return fmt.Errorf("snapshot scope must be 1-%d printable characters without spaces", ontology.MaxScopeLen)
		}
		if pr {
			return errors.New("a pull request's scan cannot be a complete snapshot: it describes a change, not what runs")
		}
	}
	for i := range events {
		ev := &events[i]
		switch {
		case pr || param == "none":
			ev.Snapshot, ev.PartialOf = nil, ""
		case param != "":
			ev.Snapshot = &ontology.Snapshot{Scope: param}
		}
		if sn := ev.CompleteSnapshot(); sn != nil {
			ev.Snapshot = &ontology.Snapshot{Scope: sn.Scope, Taken: now}
		} else {
			ev.Snapshot = nil
		}
	}
	return nil
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxIngestBody))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	var notes Notes
	events, err := readEvents(body, &notes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A snapshot is declared with the query parameter, never by a field in the body: one
	// way to ask, and not one an event copied from elsewhere can carry in unnoticed.
	for i := range events {
		events[i].Snapshot, events[i].PartialOf = nil, ""
	}
	if err := declareSnapshot(events, r.URL.Query().Get("snapshot"), false, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.publishAll(w, r.Context(), events, false, notes)
}

// publishAll puts a request's events on the bus, on the gate lane when gate is set and the
// publisher has one, and answers with what was taken and with the notes on it.
func (s *Server) publishAll(w http.ResponseWriter, ctx context.Context, events []ontology.Event, gate bool, notes Notes) {
	tenant := auth.PrincipalFromContext(ctx).Tenant
	// The vocabulary is a closed set, and this is the door an arbitrary one comes
	// through: /ingest/events takes pre-normalized Events, so a poster chooses every
	// label and edge type. Rejecting here - before the bus - gives the sender a usable
	// error instead of a node that is dropped silently three layers later.
	for _, ev := range events {
		if err := ontology.ValidateVocabulary(ev); err != nil {
			http.Error(w, "outside the ontology: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	var nodes, edges int
	for i := range events {
		events[i].Tenant = tenant // route to the authenticated tenant's graph
	}
	fail := func(err error) {
		if errors.Is(err, context.Canceled) {
			return
		}
		var tl tooLarge
		if errors.As(err, &tl) && tl.TooLarge() {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		slog.Error("publish failed", "err", err)
		http.Error(w, "publish failed", http.StatusBadGateway)
	}
	batch, messages := "", 0
	if bp, ok := s.pub.(BatchPublisher); ok {
		publish := bp.PublishBatch
		if gp, ok := s.pub.(GatePublisher); ok && gate {
			publish = gp.PublishGateBatch
		}
		id, n, err := publish(ctx, events)
		if err != nil {
			fail(err)
			return
		}
		batch, messages = id, n
	} else {
		for _, ev := range events {
			if err := s.pub.Publish(ctx, ev); err != nil {
				fail(err)
				return
			}
		}
		messages = len(events)
	}
	for _, ev := range events {
		metrics.IngestEvents.WithLabelValues(ev.Source).Inc()
		nodes += len(ev.Nodes)
		edges += len(ev.Edges)
	}
	metrics.IngestNodes.Add(float64(nodes))
	metrics.IngestEdges.Add(float64(edges))
	// Recorded only once the events are actually on the bus: coverage must describe
	// what the graph received, not what someone attempted to send.
	for _, ev := range events {
		s.coverage.Record(tenant, ev.Source, len(ev.Nodes), len(ev.Edges))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	resp := map[string]any{
		"accepted_events": len(events),
		"nodes":           nodes,
		"edges":           edges,
		"messages":        messages,
	}
	// The batch id lets a caller wait until every message of this request has reached
	// the graph - the merge gate does, before it trusts a verdict (GraphQL ingestBatch).
	if batch != "" {
		resp["batch"] = batch
	}
	if notes.Incomplete != "" {
		resp["incomplete"] = notes.Incomplete
	}
	if len(notes.Ignored) > 0 {
		resp["ignored"] = notes.Ignored
	}
	if len(notes.Warnings) > 0 {
		resp["warnings"] = notes.Warnings
	}
	_ = json.NewEncoder(w).Encode(resp)
}
