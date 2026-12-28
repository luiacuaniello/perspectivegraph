# Observability

Ready-to-use monitoring for a PerspectiveGraph deployment:

- `grafana-dashboard.json` - a Grafana dashboard for the `perspectivegraph_*` metrics
  (analyzer pass time, graph size, critical paths, ingest and connector rates, HTTP codes,
  dead-lettering, TTL pruning, the tenants each replica analyses and how often each tenant
  is checked).
- `prometheus-alerts.yaml` - alerting rules for the SLOs in
  [../../docs/OPERATIONS.md](../../docs/OPERATIONS.md#6-observability--slos).

## Scrape the metrics

The backend exposes Prometheus metrics at `GET /metrics` on the API port (8080), or on the
address in `METRICS_ADDR` when that is set. A minimal scrape config, for a Prometheus on the
network of the Compose stack:

```yaml
scrape_configs:
  - job_name: perspectivegraph
    metrics_path: /metrics
    static_configs:
      - targets: ["backend:8080"]
```

On Kubernetes, with the Prometheus Operator, create a `PodMonitor` in the release's namespace.
`perspective` is the name of the release:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: perspectivegraph
  labels: {} # those your Prometheus chooses its monitors by
spec:
  selector:
    matchLabels:
      app.kubernetes.io/instance: perspective
      app.kubernetes.io/component: backend
  podMetricsEndpoints:
    - port: metrics
```

- `metrics` is the port in `backend.metricsAddr`: `:9090` in `values-production.yaml`. The
  chart's own default is empty, and `/metrics` is then on the API port: write `port: api`.
- If `networkPolicy.backendFrom` is set, name the namespace of your Prometheus in it.
- Without the operator, scrape the pods themselves (`kubernetes_sd_configs` with
  `role: pod`). The Service `<release>-perspectivegraph-backend` does not have the metrics
  port, and with more than one replica each scrape of a Service reaches a different one.

## Load the alert rules

- Plain Prometheus: reference the file from `rule_files:` in `prometheus.yml`.
- Prometheus Operator: wrap the `groups:` in a `PrometheusRule` custom resource.

## Import the dashboard

Grafana → Dashboards → New → Import → upload `grafana-dashboard.json`, then pick your
Prometheus data source when prompted (the dashboard uses a `datasource` variable, so it is
not tied to a specific data-source UID).

## What to watch

The dashboard and alerts track the four signals that matter operationally: the **analyzer**
keeping the attack-path view current (every tenant checked, p95 pass time), **ingestion** health
(rates, normalize errors, dead-lettering), **connector** health (runs by result), and the
**API** (request rate by code, 401/403 and 5xx).

Two critical alerts say that the other rules have nothing to read, or nothing worth reading:

- `PerspectiveGraphDown`: no backend has answered a scrape for five minutes. Either none runs,
  or Prometheus does not reach `/metrics`, as before the first scrape job is set up.
- `PerspectiveGraphRunsInMemory`: a backend could not open its database at start and keeps the
  graph in memory, where it began empty. Leave this rule out for a demo that runs without a
  database on purpose.

`PerspectiveGraphIngestRefused` fires on the first report the backend refuses
(`perspectivegraph_ingest_requests_total{result="refused"}`), because a pipeline that ignores the
answer goes on as if the report had arrived. The backend's log has the address it came from and
the reason: the report cannot be read, say, or it is signed with an old secret. With `this signature
was already used` nothing is missing: the sender repeated a request that had arrived. A report over
the rate limit does not count, because its sender has to try again.

`PerspectiveGraphPendingEdgesStay`, at severity `info`, is about edges that have waited for a day for
an asset no feed describes.

Two alerts wait for a second failure, so their times follow your schedule. If your
`CONNECTOR_INTERVAL` is longer than 15 minutes, the default, set `[30m]` and `for: 30m` in
`PerspectiveGraphConnectorFailing` to twice your interval, and `[30m]` in the dashboard's panel on
connector runs. If a source comes less often than every 30 minutes - one you send, or a connector
with a longer interval - set `[1h]` and `for: 1h` in `PerspectiveGraphDeadLettering` to twice its
interval.

Two of the alerts without a panel need a word. Audit records that
were not written whole (`perspectivegraph_audit_write_failures_total`) are an action the trail
does not hold - critical, and it fires on the first one. A backend that keeps the graph
in Apache AGE (`perspectivegraph_graph_store_info{backend="apache-age"}`) is a deadline,
not a fault: AGE is deprecated and 2.0.0 removes it, so
`PerspectiveGraphApacheAGEDeprecated` fires, at severity `info`, until the graph is copied
into plain tables
([UPGRADING](../../docs/UPGRADING.md#plain-tables-are-the-default-and-apache-age-is-deprecated)).

For load/scale characterization of the analyzer, see [../../docs/SCALE.md](../../docs/SCALE.md).
