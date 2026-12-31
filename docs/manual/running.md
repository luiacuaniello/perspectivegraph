# Running it: freshness, backup and scaling

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Keeping the graph fresh, backing it up and restoring it, scaling the analyzer, and tracing what it does.

## Operating it: freshness, backup & DR

A correlation engine that only *adds* drifts toward fiction: a pod is deleted, a
security group is torn down, but the path through it lingers and gets reported
forever. Three things keep the graph honest over time.

- **Complete snapshots (`GRAPH_SWEEP`, on by default).** The engine records who said
  each node and edge exists: the source, and the scope when the source described that
  scope in full. When a complete snapshot of a scope has landed - every message of the
  ingest, however it was split - whatever the same source said about that scope before
  and did not say again is withdrawn. An element leaves the graph only when *no* source
  asserts it any more. So a CVE fixed in an image disappears at the image's next scan,
  and an instance terminated at the next AWS pull, instead of lingering for a TTL.

  A complete snapshot does not withdraw what the source sent earlier without a scope: a
  first dump without `?snapshot=`, a pull request's scan, a report sent with
  `?snapshot=none`. That stays until `GRAPH_TTL`, so name the scope from the first report on.

  Who declares a snapshot complete is whoever can vouch for it:

  | Source | Complete for | When |
  |---|---|---|
  | Trivy | the image (`image:<ref>`, its registry included) | scanned by reference, its packages scanned, no PR context |
  | Semgrep | the repository (`repository:<repo>`) | `?repo=` given, some file scanned, no analysis errors, no PR context |
  | AWS connector | IAM: the account; network: the account and region | the feed was read without error and the account is known |
  | anything else | the scope you name with `?snapshot=<scope>` | you sent the whole scope |

  Six safeguards, because this is the one part of the engine that deletes:

  - A pull request's scan never retracts: it describes a change that may never run.
  - Nothing is retracted until the *whole* ingest has reached the graph, and exactly
    one replica applies it. A batch that never completes - a message dead-lettered -
    retracts nothing.
  - A dump sent as a whole cluster (`cluster:<name>`) that lacks a kind every cluster has, pods
    for example, retracts nothing, and the answer to the ingest says so. An empty one is refused.
  - An older snapshot that lands after a newer one retracts nothing the newer one said.
  - An edge another source still asserts, joined to a node that was removed, is parked
    rather than lost, and lands again if the node comes back.
  - Elements already in the graph when you upgrade to 1.23 were never attributed to a
    source, so no snapshot takes them. `GRAPH_TTL` still can, as it can anything.

  A scan filtered by severity is complete only for its filter: if two pipelines feed
  the same image differently, send the filtered one with `?snapshot=none`. A repository
  scanned in parts needs a scope for each part, `?repo=shop&snapshot=repository:shop/services/a`:
  with `?repo=` alone, each part withdraws what the others found. Visibility:
  a log line per snapshot that removed something, and
  `perspectivegraph_graph_swept_total{kind="node|edge|parked|claim"}` and
  `perspectivegraph_graph_sweeps_total{source,result}`. `GRAPH_SWEEP=false` (Helm
  `graph.sweep: false`) keeps everything until `GRAPH_TTL`, as before 1.23.

  A read that fails in part is not a snapshot: a connector's pass in which one call failed,
  or a Semgrep scan with analysis errors. It adds what it read and retracts nothing. What it
  listed is retracted by the next complete read of the same scope that does not list it.

  What a source says of an asset that stays - open to the internet, an administrator - it
  takes back with its next report that says otherwise, and with its next complete snapshot
  that names the asset and does not say it. So a report has to repeat all that its source says
  of an asset. What another source says holds. A sensitivity tag is the exception: its mark
  stays when the tag is removed, so nobody takes an asset off the board that way
  ([threat model](../THREAT-MODEL.md#threats-and-mitigations)).

  What a pull request's report says of an asset is kept beside that, by the repository and the
  number of the pull request. So send both with the commit: `&slug=` and `&pr=` on a report,
  `repo_slug` and `pr_number` on an event of your own. It holds until the next push says
  otherwise. It is not kept where it adds nothing: when a report of what runs says the same, that
  one decides, and so does a report of the main branch, which has a commit and no number. The
  pull requests of one repository that send no number share one answer: the last one counts.

  Nobody takes the word of a pull request back when it is closed without a merge, when its next
  push takes the asset out of the files altogether, or when another pull request undid it and
  both were merged before the main branch or the cluster was read in between. The asset then
  stays as the pull request had it. Send an event with the same `source`, `repo_slug` and
  `pr_number`, and the flag `false`. For `crown_jewel`, send the `crown_jewel_basis` of the asset
  too (`crownJewelBasis` in the API): it says whose word it is that you take back.

  A report that had to wait, for example because the database was away, is not written over
  what the same source said later of the same asset.

- **Staleness pruning (`GRAPH_TTL`).** Every node and edge is stamped with a
  `last_seen` time on each observation. When `GRAPH_TTL` is set, the analyzer
  (on the replica holding the tenant, on a derived cadence ≈ TTL/6) removes anything not re-observed
  within the window, so a **departed asset stops generating phantom paths**. What a source
  said of an asset that others still report ends the same way, for example after you switch
  that source off.
  Pruning a node detaches its edges; elements that predate the stamp are
  *grandfathered* (never pruned) so turning the feature on can't wipe legacy
  data. It's off by default (the one-shot demo would prune itself); set it to a
  few feed-cycles in production. With seven days, what nothing has reported for a week goes:

  ```bash
  GRAPH_TTL=168h make run-backend
  ```

  Visibility: the dashboard's status line, at the top, shows *“pruned N stale”*, the GraphQL
  `status { prunedNodes prunedEdges lastPrunedAt }` exposes the totals, and
  Prometheus has `perspectivegraph_graph_pruned_{nodes,edges}_total`.

- **The graph is *derived* state; what people decided is not.** Everything in the graph
  can be rebuilt by ingesting the source feeds again. The suppressions, the tickets, the
  red-team verdicts, the history behind MTTR and the audit log cannot: no feed holds them,
  and they are what your backup is for. With `GOVERNANCE_BACKEND=postgres` they are in the
  database, beside the graph. With `file`, the default, each is in the file its `*_PATH`
  setting names. Without a path the audit log is off, and the others are lost at a restart.
  [Backup and restore](../OPERATIONS.md#4-backup--restore-the-graph-is-sensitive-data) has
  the steps.

  For high availability, run PostgreSQL as a managed or replicated service (the chart can
  point at an external one) and set `GOVERNANCE_BACKEND=postgres`: the backend then runs as
  several replicas ([the runbook](../OPERATIONS.md#7-high-availability) has the rest). Each
  tenant is analysed by one of them, which publishes its passes for the others to serve and
  fires its side effects; with several tenants the replicas share the analysis out
  ([SCALE.md](../SCALE.md#scaling-out-replicas)).

### Scaling the analyzer

A pass is pathfinding plus a Monte Carlo simulation of the risk, and the simulation is
most of it: on eight cores, 1.9 s of a 2.1 s pass on a 10k-node graph, and 21.6 s of
22.4 s at 100k nodes ([SCALE.md](../SCALE.md#how-the-cost-grows) has the table and the sizing). The
pass hands its paths to the merge gate before it simulates, so the gate and the alerts
never wait for the simulation; the dashboard moves to the pass when it is complete, paths
and risk together. Two layers keep a pass short:

- **Change-detection (always on).** A pass is skipped entirely when nothing was
  written since the last one and the same listed paths are suppressed or refuted -
  a steady graph costs almost nothing.
- **Parallel passes (on by default).** Each internet-exposed entry point gets an
  independent shortest-path search, and the simulation's trials are split into
  runs, both fanned out across `ANALYZER_WORKERS` goroutines (default = number of
  CPUs). The result is identical regardless of worker count, so it's a pure
  speedup - about five times on the simulation at 8 workers on a 10k-node graph
  (`make bench`).

  ```bash
  ANALYZER_WORKERS=8 make run-backend
  ```

  Scale visibility on `/metrics`: graph size (`perspectivegraph_analyzer_graph_{nodes,edges}`),
  the time to read it (`..._snapshot_seconds`), pathfinding latency
  (`..._pathfind_seconds`) and the simulation's (`..._risk_seconds`), and how many API
  requests shared one read of the graph (`perspectivegraph_api_snapshot_reads_total{result="read|shared"}`).
  To load-test end-to-end, post a large synthetic attack
  surface with `make seed-load` (or `perspectivegraph genload --seeds 64 --width 1000 …`).

> **On Apache AGE (an honest caveat).** AGE is a younger, less battle-tested
> extension than core Postgres, and it is deprecated: since 1.44.0 a new install
> keeps its graph in plain tables, and 2.0.0 removes AGE
> ([Upgrading](../UPGRADING.md#plain-tables-are-the-default-and-apache-age-is-deprecated)
> has the move). While an install stays on it, PerspectiveGraph de-risks leaning on
> it: node and edge analysis runs over an in-process snapshot by default (the DB is
> storage, not the query engine, unless you opt into `ANALYZER_DB_PATHS`), the
> in-memory, plain-table and AGE stores are held to one shared contract-test suite,
> and `GRAPH_STRICT` makes a misconfigured DB fail loudly. Because the graph is
> rebuildable, an AGE issue is an availability concern, not a correctness or
> data-durability one.

## Tracing

Set `OTEL_EXPORTER_OTLP_ENDPOINT` (Helm `tracing.endpoint`) to a collector's OTLP/HTTP
address, and the backend sends it spans; [the configuration reference](configuration.md#tracing)
has the other settings. What a trace holds:

- **A report, end to end.** The ingest request is a server span, `POST /ingest/{source}`.
  Publishing it is a producer span, `publish <subject>`, and every message carries the
  trace in its headers (W3C `traceparent`), so its handling joins the same trace in
  whichever replica takes the message: a consumer span, `process <subject>`, with the graph
  write under it, `graph.apply`. A redelivery is another consumer span with a higher
  `messaging.delivery.attempt`, and a write whose edges wait for an endpoint is marked
  `perspectivegraph.edges_waiting`.
- **The caller's trace.** A request that arrives with a `traceparent` - a CI pipeline that
  traces its own steps - makes the ingest a child of the caller's span, so the scan, the
  upload and the engine's work read as one trace. Under the default sampler, the caller's
  decision to record it or not is followed.
- **An analysis pass.** Each pass that reads the graph is a trace of its own,
  `analyzer.pass`, with the tenant, the graph version it read, whether this replica holds
  the tenant (`perspectivegraph.holder`, see [Scaling out](../SCALE.md#scaling-out-replicas))
  and how many paths it found. Under it: `graph.snapshot` (the read, with its node and edge
  counts), `analyzer.pathfind` and `analyzer.simulate`. A pass skipped because nothing
  changed records nothing.
- **Every API request**, as a server span named after its route. `/healthz` and `/metrics`
  are left out: probes and scrapes would bury the rest.

A log line written inside a recorded span carries its `trace_id` and `span_id`, which is
what a log search and a trace viewer join on.

Spans leave in batches - every five seconds, or 512 at a time - from a queue of 2,048. An
export refused with a 429, 502, 503 or 504, or cut off on the way, is tried again - four
attempts within ten seconds, honouring `Retry-After`; any other refusal is not. When the queue is full a span
is dropped rather than slow anything down. `perspectivegraph_tracing_spans_total{outcome}`
counts the spans `exported`, `dropped` and `failed`, and a failing collector is logged once
a minute. On shutdown the backend exports what is still queued, waiting five seconds at
most.

The exporter speaks OTLP over HTTP with protobuf, and nothing else: point it at the
collector's OTLP/HTTP port, 4318 by default, not gRPC's 4317. It is written for this
engine, so tracing adds no dependency to the build.
