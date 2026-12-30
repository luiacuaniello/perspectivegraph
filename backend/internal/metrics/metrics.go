// Package metrics is the Prometheus instrumentation surface. A security platform
// you can't observe is one you operate blind - so ingest throughput, the
// normalization outcome, broker dead-letters, and analyzer pass timing are all
// exported here and scraped at /metrics. Collectors are package-level so any
// layer can record without plumbing a handle through every constructor.
package metrics

import (
	"net/http"
	"slices"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// passBuckets time a pass and its parts. The library's default buckets end at 10 s, and a
// quantile is never above the last one: on a large graph, where a pass takes minutes, the
// alert on slow passes could not fire and the dashboard showed 10 s for all of them.
var passBuckets = slices.Concat(prometheus.DefBuckets, []float64{30, 60, 120, 300, 600})

var (
	// reg is a private registry: we control exactly what is exposed (no global
	// default-registry surprises) and still ship Go runtime + process metrics.
	reg = prometheus.NewRegistry()

	// BuildInfo is the gauge that is always 1 and whose labels say what is running - the
	// Prometheus convention for telling which release answered a scrape, and for watching
	// a rollout reach every replica.
	BuildInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_build_info",
		Help: "Always 1; the labels name the release and the Go toolchain of the running binary.",
	}, []string{"version", "goversion"})

	// GraphStoreInfo is 1, and its label names the store the graph is kept in, as BuildInfo's
	// name the release: postgres-tables, apache-age, or memory-degraded when the database could
	// not be opened. Apache AGE is deprecated and 2.0.0 removes it: the
	// PerspectiveGraphApacheAGEDeprecated alert fires on a backend still keeping the graph there,
	// and a migration is done once no replica reports it.
	GraphStoreInfo = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_graph_store_info",
		Help: "Always 1; the label names the store the graph is kept in: postgres-tables, apache-age (deprecated: 2.0.0 removes it), or memory-degraded (the database could not be opened, and nothing is persisted).",
	}, []string{"backend"})

	IngestEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_ingest_events_total",
		Help: "Events accepted at the ingest webhook, by source collector.",
	}, []string{"source"})

	// IngestRequests counts the reports sent to the ingest endpoint by what became of them.
	// IngestEvents counts only what was taken: a refused report left no trace of itself, so a
	// scanner whose reports stopped arriving looked like one with no news. One refused for its
	// signature is in AuthDenied as well.
	IngestRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_ingest_requests_total",
		Help: "Reports sent to the ingest endpoint, by source collector (events: pre-normalized ones; unknown: a source without a collector) and result: accepted, refused (for its signature, its size or its content), limited (over INGEST_RATE_RPS) or failed (the event bus did not take it).",
	}, []string{"source", "result"})

	IngestNodes = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_ingest_nodes_total",
		Help: "Nodes carried by accepted ingest events.",
	})

	IngestEdges = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_ingest_edges_total",
		Help: "Edges carried by accepted ingest events.",
	})

	// NormalizeEvents counts every delivery the consumer handles: one "error" per failed
	// attempt, so a redelivered event that then succeeds counts both. It was registered
	// and never incremented, which left the PerspectiveGraphIngestErrors alert built on it
	// unable to fire.
	NormalizeEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_normalize_events_total",
		Help: "Events processed by the normalizer, by result (ok|error).",
	}, []string{"result"})

	BrokerDeadLettered = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_broker_dead_lettered_total",
		Help: "Events terminated after exhausting redeliveries (sent to the DLQ).",
	})

	// BrokerConnected is 1 while the NATS connection is up. It goes to 0 during a
	// reconnect, when events are still accepted by nobody: ingest returns 502 and the
	// consumer waits. So it does while the disk of an embedded bus is full. Alert on it
	// staying 0, not on a single dip.
	BrokerConnected = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "perspectivegraph_broker_connected",
		Help: "1 while the connection to the NATS event bus is up, 0 while it is reconnecting or closed, or while the disk of an embedded bus is full.",
	})

	AnalyzerPasses = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_analyzer_passes_total",
		Help: "Completed analyzer passes (all tenants).",
	})

	AnalyzerPassSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "perspectivegraph_analyzer_pass_seconds",
		Help:    "Duration of a single tenant's analyzer pass.",
		Buckets: passBuckets,
	})

	AnalyzerCriticalPaths = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_analyzer_critical_paths",
		Help: "Critical attack paths found in the latest pass, by tenant.",
	}, []string{"tenant"})

	// Scale visibility: the graph the analyzer reasons over, and how long the
	// (parallel) per-seed pathfinding itself takes - so an operator can see growth
	// and pass latency before either becomes a problem.
	AnalyzerGraphNodes = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_analyzer_graph_nodes",
		Help: "Nodes in the snapshot the analyzer last reasoned over, by tenant.",
	}, []string{"tenant"})

	AnalyzerGraphEdges = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_analyzer_graph_edges",
		Help: "Edges in the snapshot the analyzer last reasoned over, by tenant.",
	}, []string{"tenant"})

	AnalyzerPathfindSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "perspectivegraph_analyzer_pathfind_seconds",
		Help:    "Duration of just the critical-path search within a pass (parallel per-seed Dijkstra), and of the search behind the routes somebody suppressed or refuted.",
		Buckets: passBuckets,
	})

	// AnalyzerRiskSeconds is the Monte Carlo's share of a pass: on a large graph most of it.
	// The paths are published before it starts, so it delays the risk figure, not the paths.
	AnalyzerRiskSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "perspectivegraph_analyzer_risk_seconds",
		Help:    "Duration of the risk simulation within a pass (Monte Carlo over ANALYZER_WORKERS).",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300},
	})

	// Snapshot acquisition cost and mode: a full re-read of the graph vs an
	// incremental delta patched onto the in-process cache (Service.WithIncremental,
	// which the engine does not turn on).
	AnalyzerSnapshotSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "perspectivegraph_analyzer_snapshot_seconds",
		Help:    "Duration of acquiring the graph snapshot for a pass (full read or delta patch).",
		Buckets: passBuckets,
	})

	AnalyzerSnapshots = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_analyzer_snapshots_total",
		Help: "Snapshot acquisitions by mode (full|delta).",
	}, []string{"mode"})

	// AnalyzerTenants is how many tenants this replica analyses. With leases the replicas
	// share the tenants out, and one that analyses none serves the passes the others
	// publish: a replica at 0 beside others above it is working.
	AnalyzerTenants = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "perspectivegraph_analyzer_tenants",
		Help: "Tenants this replica analyses; the others it serves from the passes their holders publish.",
	})

	// AnalyzerChecks counts, per tenant, the ticks at which the replica analysing it found
	// its analysis current: a pass computed, or the graph unchanged since the last one. A
	// tenant whose sum over the replicas stops moving is analysed by no one. Passes alone
	// cannot say that: on a steady graph a pass runs once an hour.
	AnalyzerChecks = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_analyzer_checks_total",
		Help: "Analyzer ticks that found a tenant's analysis current (a pass computed, or the graph unchanged), by tenant.",
	}, []string{"tenant"})

	// AnalyzerPassesLoaded counts the passes this replica loaded rather than computed: those
	// of the tenants another replica analyses, by view - the merge gate's, published as soon
	// as the paths are known, and the rest of the API's, once the risk is.
	AnalyzerPassesLoaded = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_analyzer_passes_loaded_total",
		Help: "Passes loaded from the replica that computed them, by view (gate|complete).",
	}, []string{"view"})

	// GraphPendingEdges is how many edges wait for an endpoint no event has brought yet.
	// A few that come and go are feeds arriving out of order; a number that only grows
	// is a feed naming assets nothing else describes, which never become routes.
	GraphPendingEdges = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "perspectivegraph_graph_pending_edges",
		Help: "Edges parked until their missing endpoint arrives (dropped after 7 days), by tenant.",
	}, []string{"tenant"})

	GraphPrunedNodes = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_graph_pruned_nodes_total",
		Help: "Stale nodes removed by the TTL pruner (assets that left the source feeds).",
	})

	GraphPrunedEdges = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_graph_pruned_edges_total",
		Help: "Stale edges removed by the TTL pruner.",
	})

	GraphSwept = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_graph_swept_total",
		Help: "Graph elements a complete snapshot retracted, by kind: node and edge removed, parked (an edge another source still asserts, set to wait for a node that was removed), claim (what the source had said of an asset that stays, such as that it is public).",
	}, []string{"kind"})
	GraphSweeps = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_graph_sweeps_total",
		Help: "Complete snapshots applied, by source and result (ok, error).",
	}, []string{"source", "result"})
	AuditPrunedRecords = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "perspectivegraph_audit_pruned_records_total",
		Help: "Audit records removed by retention (AUDIT_RETENTION), oldest first.",
	})
	// AuditWriteFailures counts the audit records not written as they were. Any increase
	// is an action the log was meant to record and did not record whole: "tombstoned" when
	// a stand-in kept the who and what in the chain, "lost" when nothing was written - a
	// full disk, an unreachable database, a queue that overflowed.
	AuditWriteFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_audit_write_failures_total",
		Help: "Audit records not written as they were, by backend (file|postgres) and outcome: tombstoned (a stand-in record took their place in the chain) or lost (nothing was written).",
	}, []string{"backend", "outcome"})

	// AuthDenied counts refused credentials where the refusal is decided, by surface
	// (api|ingest) and a short reason. The HTTP counter below records only status
	// classes, so an alert on 401/403 there could never match; and ingest requests were
	// not counted at all.
	AuthDenied = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_auth_denied_total",
		Help: "Requests refused for their credential, by surface (api|ingest) and reason.",
	}, []string{"surface", "reason"})

	// IngestSignatures counts accepted ingest signatures by version. v1 covers the body
	// only; when it stays at zero, every sender signs v2 and INGEST_HMAC_ACCEPT_V1 can be
	// turned off.
	IngestSignatures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_ingest_signatures_total",
		Help: "Accepted ingest HMAC signatures, by version (v1|v2).",
	}, []string{"version"})

	HTTPRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_http_requests_total",
		Help: "HTTP requests served, by handler and status class.",
	}, []string{"handler", "code"})

	// APIHeavyRefused counts heavy analyses (what-ifs, fix verifications, custom risk
	// simulations, k-shortest searches) the API refused: "budget" when one request asked
	// for more than its share, "busy" when no slot freed up in time. A steady "busy" rate
	// means real demand is outgrowing the cores; bursts of "budget" mean someone is
	// asking for everything at once.
	APIHeavyRefused = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_api_heavy_refused_total",
		Help: "Heavy GraphQL analyses refused, by reason (budget|busy).",
	}, []string{"reason"})

	// APISnapshotReads counts the API's reads of a tenant's graph: "read" when a request
	// read the store, "shared" when it took a read another request had in flight. A high
	// shared share is concurrent load the store did not have to carry.
	APISnapshotReads = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_api_snapshot_reads_total",
		Help: "API graph reads, by result (read|shared).",
	}, []string{"result"})

	ConnectorRuns = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_connector_runs_total",
		Help: "Agentless connector collection runs, by source and result (ok|error).",
	}, []string{"source", "result"})

	ConnectorEvents = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_connector_events_total",
		Help: "Events emitted by agentless connectors, by source.",
	}, []string{"source"})

	// OutboundFailures counts what another system did not take, by kind: a drift alert, a
	// ticket, a comment on a pull or merge request, a commit status. The finding is on the
	// board all the same; that nobody was told of it showed in the log alone.
	OutboundFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_outbound_failures_total",
		Help: "Attempts to tell another system something that failed, by kind: alert (a drift alert), ticket, comment (on a pull or merge request) or status (of a commit).",
	}, []string{"kind"})

	// TracingSpans counts the sampled spans the tracer handled, when tracing is on: a
	// trace viewer cannot show what it never received, so the losses are counted here.
	TracingSpans = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "perspectivegraph_tracing_spans_total",
		Help: "Sampled spans, by outcome: exported; dropped (the export queue was full, or the process was stopping); failed (the collector refused them or could not be reached).",
	}, []string{"outcome"})
)

func init() {
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		BuildInfo, GraphStoreInfo,
		IngestEvents, IngestRequests, IngestNodes, IngestEdges,
		NormalizeEvents, BrokerDeadLettered, BrokerConnected,
		AnalyzerPasses, AnalyzerPassSeconds, AnalyzerCriticalPaths,
		AnalyzerGraphNodes, AnalyzerGraphEdges, AnalyzerPathfindSeconds, AnalyzerRiskSeconds,
		AnalyzerSnapshotSeconds, AnalyzerSnapshots, AnalyzerTenants, AnalyzerChecks, AnalyzerPassesLoaded,
		GraphPrunedNodes, GraphPrunedEdges, GraphPendingEdges, GraphSwept, GraphSweeps, AuditPrunedRecords,
		AuditWriteFailures, HTTPRequests, APIHeavyRefused, APISnapshotReads, AuthDenied, IngestSignatures,
		ConnectorRuns, ConnectorEvents, OutboundFailures, TracingSpans,
	)
	// Both results exist from the first scrape, so a panel or a ratio reads 0 rather than
	// "no data" on an instance that has not failed yet.
	NormalizeEvents.WithLabelValues("ok")
	NormalizeEvents.WithLabelValues("error")
	APISnapshotReads.WithLabelValues("read")
	APISnapshotReads.WithLabelValues("shared")
	AnalyzerPassesLoaded.WithLabelValues("gate")
	AnalyzerPassesLoaded.WithLabelValues("complete")
	for _, kind := range []string{"alert", "ticket", "comment", "status"} {
		OutboundFailures.WithLabelValues(kind)
	}
	for _, outcome := range []string{"exported", "dropped", "failed"} {
		TracingSpans.WithLabelValues(outcome)
	}
	for _, backend := range []string{"file", "postgres"} {
		AuditWriteFailures.WithLabelValues(backend, "tombstoned")
		AuditWriteFailures.WithLabelValues(backend, "lost")
	}
}

// Handler serves the Prometheus exposition format for our registry.
func Handler() http.Handler {
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

// Count records an HTTP request outcome for a named handler.
func Count(handler string, code int) {
	HTTPRequests.WithLabelValues(handler, codeClass(code)).Inc()
}

func codeClass(code int) string {
	switch {
	case code >= 500:
		return "5xx"
	case code >= 400:
		return "4xx"
	case code >= 300:
		return "3xx"
	default:
		return "2xx"
	}
}
