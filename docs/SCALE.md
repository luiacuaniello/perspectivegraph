# Scale & performance

How PerspectiveGraph behaves as the graph grows, the knobs that matter, and how to measure
it on your own hardware and data. The numbers that matter are the ones you get from
`make scale-test` against your target size - this document is the method, not a benchmark
claim.

## What scales

The hot loop is the **analyzer pass**: fetch the graph, run per-seed pathfinding from every
internet-exposed node to every sensitive asset, score the paths and publish them, then
simulate the risk over the whole graph and publish that. The simulation is most of a pass
([How the cost grows](#how-the-cost-grows)). One knob bounds its cost:

- **`ANALYZER_WORKERS`** - how many cores a pass spreads over: the per-seed pathfinding and
  the simulation's trials. `0` (default) = one worker per CPU. The output is **identical**
  regardless of the value; it only trades CPU for pass latency. Lower it to leave cores to
  the API while a pass runs.

A pass reads the whole graph every time. On a large Apache AGE graph that read dominates;
plain tables read it 13 to 27 times faster ([ADR 0001](adr/0001-graph-storage.md#measured)).

Secondary: `ANALYZER_INTERVAL` sets how often a pass runs, and the store choice (in-memory,
plain tables or AGE) sets the fetch cost. `ANALYZER_MAX_HOPS` does not make a pass faster: it
limits the search in the database (`ANALYZER_DB_PATHS`), not the one in process.

## Measure it

With the stack up (`make up-full`), once at the default size and once on a bigger graph:

```bash
make scale-test
SEEDS=128 WIDTH=1200 LAYERS=12 make scale-test
```

`scripts/scale-test.sh` generates a synthetic graph with `genload`, waits for the analyzer
to complete a full pass over it, and reports - measured from `/metrics` - the graph size,
the critical-path count, and the **per-pass** analyzer and pathfinding times (as a delta
over just the passes since the load, so warm-up passes do not dilute the number). It waits
ten minutes at most: `WAIT=1800` waits half an hour.

Use an engine that is there for the test. The synthetic estate goes into its graph, and only
`GRAPH_TTL` takes it out again. An engine set up like a production one needs two things more:

- **Its metrics are on an address of their own** (`METRICS_ADDR`). Name it:
  `METRICS_URL=http://localhost:9090/metrics make scale-test`.
- **Its ingest is signed** (`INGEST_HMAC_SECRET`). Have the same secret in the environment of
  the test, or `INGEST_HMAC_SECRET_FILE` with the path of the file that holds it.

To compare parallelism, run it twice with different `ANALYZER_WORKERS` on the backend and
compare `avg pass time`:

```bash
ANALYZER_WORKERS=1 docker compose --profile app up -d && make scale-test
ANALYZER_WORKERS=8 docker compose --profile app up -d && make scale-test
```

The second run finds its load in the graph already, and the engine runs no new pass over a graph
that did not change. The test then reports the passes made since the backend started, and says
so: they all read the whole graph, because the load was there when it started.

## Sample result

A reference point (one laptop with an Apple M1, the graph in the backend's memory, default
workers) to show the shape of the output - **not** a performance guarantee. The Compose stack
keeps its graph in PostgreSQL, so reading it comes on top; run it on your hardware for numbers
you can trust:

```
$ SEEDS=40 JEWELS=24 LAYERS=8 WIDTH=500 FANOUT=4 make scale-test
genload: posted 4000 nodes + 14000 edges in 8 events (1731 KiB) -> 202 Accepted

  -- scale result --------------------------------
  graph:            4000 nodes, 13959 edges
  critical paths:   920
  avg pass time:    0.76 s   (over 1 passes since the load)
  avg pathfind:     0.07 s
  ingest -> ready:  31 s wall
  knobs:            ANALYZER_WORKERS=auto
  ------------------------------------------------
```

The generator draws the end of each edge at random, so 41 of the 14,000 repeat another one, and
the graph keeps one of each. Every other edge is there: `perspectivegraph_graph_pending_edges`,
the edges that wait for a node nobody has sent, is 0.

## Writing an event

The analyzer is not the only cost that grows with the estate: every event is written to
the graph before anything can reason about it, and a large cluster or cloud account
arrives as one large event. Measured against the bundled Postgres + AGE on one laptop,
one event carrying a chain of containers (N nodes, N-1 edges), written to an empty graph
and then again unchanged - the second is what a connector pass does every fifteen
minutes:

| event | 1.18.1: first write / again | 1.19: first write / again | without `SET`: first write / again |
|---|---|---|---|
| 500 nodes, 499 edges | 2.0 s / 2.0 s | 0.95 s / 0.65 s | 0.07 s / 0.04 s |
| 2,000 nodes, 1,999 edges | 10.1 s / 11.0 s | 3.6 s / 2.6 s | 0.13 s / 0.09 s |
| 5,000 nodes, 4,999 edges | 36.4 s / 40.4 s | 9.8 s / 6.7 s | 0.30 s / 0.28 s |

The last column is the write path of [As the graph grows](#as-the-graph-grows), which does
not go through Cypher's `SET`. Its second write finds every row unchanged and writes none;
once the rows' `last_seen` is due a refresh it rewrites that alone, 0.43 s at 5,000 nodes.

Three things made the first column grow faster than the event:

- **A transaction per element.** Each node and edge paid BEGIN, the AGE setup, its
  statement and a COMMIT. An event is now one transaction.
- **An index nothing used.** Vertices were matched with `{id: …}`, which AGE turns into a
  containment test the per-label `id` index cannot serve, so every lookup scanned the
  label's table. They are matched with `WHERE n.id = …` now, which the index serves.
- **A plan chosen on stale statistics.** On a graph whose statistics predate the rows being
  written, the planner sorted the whole edge table for every edge. Writes now ask for
  nested loops over the indexes, which is always the right plan for a lookup by id.

At 36 seconds the 5,000-node event also outlasted the 30 seconds JetStream then waited
before handing it to another replica, which started writing the same nodes while the
first was still at it.

An event larger than one bus message - 1 MiB on a default NATS, about 6,000 nodes of a
typical cluster dump - is split into chunks, nodes first, and each chunk is written as
above. Chunks can land on different replicas in any order: an edge that arrives before
its endpoint is parked and lands in the write that brings it. Measured with two
replicas and a 1.5 MB report through the merge gate: two messages, 6,000 edges parked
and landed, 6,002 vertices, no duplicates, and the gate's verdict taken after the last
chunk. The images and the CVEs that a chunk's edges touch are sent again with it: what an
edge is worth, and which image it belongs to, is read from them.

### As the graph grows

The table above writes into an empty graph. Into one that already held edges, each edge
used to cost more than the one before. Every element was a Cypher statement ending in `SET`,
and AGE finds the row a `SET` changes with a sequential scan of the label's table
(`cypher_set.c` in AGE's source), whatever indexes it has: an index on the edge id changed
nothing, nor did a primary key. On the 25k-node graph below the last fifth of the edges
cost almost five times the first; extrapolated, the 450k edges of a 100k-node graph took
well over an hour to write, the last ones around 20 ms each, and a connector rewriting an
estate that size paid the same again, under the tenant's write lock - longer than the
default fifteen-minute `CONNECTOR_INTERVAL`.

Writes no longer go through `SET`. A batch goes into AGE's label tables with a few
set-based SQL statements per label, and every row is found through an index: a vertex by
its id, an edge by its two ends. The per-key merge `SET` did is done by AGE's own `||` on
the stored properties. A row that already holds what the write would put there is not
written at all, except to refresh a `last_seen` older than a quarter of `GRAPH_TTL` (an
hour at most); and a write that changes nothing an analysis reads leaves the graph's
version where it was, so an unchanged resync costs no replica an analysis pass.

`make bench-age` measures it. It writes the layered graph of
[How the cost grows](#how-the-cost-grows) into a graph of its own - nodes in batches of
1,500, edges in batches of 3,000, as the chunks of a large event arrive - reads it back
whole and as an empty delta, and writes it all again unchanged, as a connector's next run
does. On one laptop (Apple M1), against the bundled database in Docker for Mac, the rows
marked `SET` measured before the change, the others the median of three runs:

| graph | nodes/s | edges/s | per edge, first fifth → last fifth | full read | empty delta | unchanged resync |
|---|---|---|---|---|---|---|
| 10k nodes / 45k edges, `SET` | 1,230 | 667 | 0.77 → 2.4 ms | 0.56 s | 79 ms | |
| 10k nodes / 45k edges | 56,161 | 55,963 | 0.021 → 0.017 ms | 0.56 s | 76 ms | 0.63 s |
| 25k nodes / 112k edges, `SET` | 836 | 328 | 1.1 → 5.3 ms | 1.4 s | 111 ms | |
| 25k nodes / 112k edges | 64,594 | 47,418 | 0.021 → 0.021 ms | 1.2 s | 104 ms | 2.1 s |
| 25k nodes / 112k edges over 20 labels | 30,081 | 32,103 | 0.031 → 0.032 ms | 2.5 s | 295 ms | 3.3 s |
| 100k nodes / 450k edges | 54,283 | 25,228 | 0.038 → 0.042 ms | 4.7 s | 295 ms | 12.2 s |

The rates move with whatever else the machine is doing; the column to watch is the cost
per edge, which now stays level as the graph fills. The row over twenty labels spreads the
same graph's vertices over all of them, as an estate does: an edge's ends are looked up in
every label's table, which lowers the rate by about a third and leaves it level. On 100k
nodes an edge costs about twice what it does on 10k, and still as much at the end of the
load as at the start: the 450k edges take 18 s, where `SET` extrapolated to well over an
hour.

The same benchmark runs against the store on plain PostgreSQL tables too
(`GRAPH_STORE=tables`), with `make bench-storage`: [ADR 0001](adr/0001-graph-storage.md)
weighs the two stores on its numbers.

## Simulating risk

Every analyzer pass runs a Monte Carlo simulation over the whole graph, and every fix's
verification runs two. On the genload graph above (4,000 nodes, 14,000 edges):

| simulation | 1.19 | 1.20 |
|---|---|---|
| 800 iterations, complete | 9.6 s | 2.8 s |
| 800 iterations, point estimate only (a fix's verification) | 9.6 s | 0.08 s |
| analyzer pass (2,000 iterations) | 10.4 s | 3.0 s |

A simulation "of 800 iterations" runs about 29,200 trials: the 800 asked for, 26,000 for
the credible band (64 × 400, plus a 400-trial control run at the point probabilities) and
2,400 for the attacker-profile mixture. A verification reads only the point estimate, so
it skips the other two. The trials run on integer indices, and every random draw is a
hash of the seed, the trial and the edge - common random numbers, so a what-if's two runs
share every surviving edge's fate. That costs nothing: on a 4,000-node graph a complete
800-iteration run takes 1.3 s and a verification's point estimate 37 ms, slightly faster
than the sequential stream it replaced (1.4 s and 42 ms). A test holds the simulation to
the exact probabilities, enumerated world by world, on graphs small enough to enumerate.

A pass spreads the trials over `ANALYZER_WORKERS`: each worker counts a contiguous run of
trial indices, the band's posterior samples and the attacker profiles are split the same
way, and the counts are added in order. Every trial is a function of its index and every
total a whole count, so the figures are the same for any number of workers - a test holds
them equal at 1, 2, 3, 7 and 16 workers. A simulation asked for through the API - a
what-if, a fix's verification, a `riskSimulation` with its own iterations - stays on one
core: the API bounds those by counting them, half the cores at a time, and one request
spread over every core would break that bound for the rest.

The pass hands its paths to the merge gate before it simulates. The gate, the commit
statuses and the drift alerts read only the paths, so they do not wait for the simulation.
The rest of the API, the dashboard included, moves to the pass when it is complete, so what
it shows - paths, violations and risk - comes from one pass; it lags the gate by the
simulation's time, `perspectivegraph_analyzer_risk_seconds` on `/metrics`.

## How the cost grows

The sample above is one point. This is the shape, measured on the synthetic layered graph
(`BenchmarkPassGrowth`: 64 seeds, 32 jewels, ten layers, five edges out of every node) on an
8-core M1 laptop, so the growth is comparable across sizes:

| graph | pathfinding | simulation, one core | simulation, 8 cores | allocated per pass |
|---|---|---|---|---|
| 10k nodes / 45k edges | 0.20 s | 9.1 s | 1.9 s | 92 MB |
| 25k nodes / 112k edges | 0.27 s | 21 s | 4.2 s | 188 MB |
| 50k nodes / 225k edges | 0.44 s | 40 s | 8.7 s | 356 MB |
| 100k nodes / 450k edges | 0.84 s | 82 s | 22 s | 690 MB |

Pathfinding is **sub-linear in nodes** - ten times the graph costs about four times the
time - because the work is per-seed Dijkstra over a sparse graph. Each route that somebody
suppressed or refuted adds a search for the next one between the same two assets, counted in
the same metric: with 500 of them, 1.2 s more on a graph of 10k nodes, on three cores. The simulation is not: it
is trials times edges, so it grows with the graph, and it is nine tenths of a pass or more.
Up to 1.42 it ran on one core: in the same benchmark, 1.42's simulation took 9.4 s at 10k
nodes and 125 s at 100k, four times the default 30 s interval. Eight workers do not
make it eight times faster - about five times at 10k nodes, four at 100k - and on this
machine they could not: an M1's eight cores are four performance and four efficiency cores.
Memory grows roughly linearly with edges. On Apache AGE the graph *fetch* comes on top
(`perspectivegraph_analyzer_snapshot_seconds`).

Reproduce with `make bench`, on a quiet machine: the parallel column is the first to move
when anything else runs - with a browser busy on the same laptop, the 10k-node simulation
took 6.4 s instead of 1.9. The one-core column is
`go test ./internal/analyzer -run '^$' -bench PassGrowth -benchtime 1x -cpu 1`, from
`backend/`.

## Sizing the backend

Requests and limits derived from the table above, not guessed.

The **CPU** request comes from a pass's CPU time - the one-core column plus pathfinding,
about 10 s at 10k nodes, 42 s at 50k and 85 s at 100k - divided by `ANALYZER_INTERVAL`, with
half as much again for the API and ingest. That much keeps a pass inside its interval when
the node is busy and the pod gets its request and no more; on a quiet node it takes more,
and a pass ends sooner. The times are a laptop core's, and a cloud vCPU is often slower, so
treat them as a floor. A longer interval lowers the request in proportion: at
`ANALYZER_INTERVAL=2m`, a quarter. Up to 1.42 this table sized the CPU from pathfinding
alone, a tenth of a pass or less - if you sized from it, raise the request.

The **memory** figure is per pass and transient, so the request is roughly "resident graph
plus one pass" and the limit leaves room for a pass that arrives while the previous one is
still being collected:

| graph | requests (30 s interval) | limits |
|---|---|---|
| up to 10k nodes | `cpu: 500m`, `memory: 512Mi` | `memory: 1Gi` |
| up to 50k nodes | `cpu: 2`, `memory: 1Gi` | `memory: 2Gi` |
| up to 100k nodes | `cpu: 4`, `memory: 2Gi` | `memory: 4Gi` |

Two notes that matter more than the numbers:

- **Set something.** The chart default is `resources: {}`, which is BestEffort QoS: the
  kubelet evicts that pod first under node pressure, and an analyzer pass over a large
  graph is exactly the memory spike that creates the pressure. `values-production.yaml`
  sets the 10k row; raise it from there.
- **No CPU limit.** Throttling an analyzer pass only makes it longer, and a pass that
  overruns `ANALYZER_INTERVAL` is the failure this table exists to avoid. Request CPU so
  the scheduler reserves it; do not cap it.

These are a starting point measured on a synthetic layered graph. Run `make scale-test`
against your own size and shape before treating them as more than that.

## Scaling out (replicas)

Replicas buy availability and read capacity, and analysis throughput once there is more
than one tenant. What that means in practice:

- **The analysis is shared out by tenant.** Each tenant is analysed by one replica at a
  time, the holder of its **lease** (`internal/leader`): a PostgreSQL *session-scoped*
  advisory lock per tenant, a replica's all on one connection. The replicas count
  themselves through the same locks, and each holds its share - the tenants over the
  replicas, rounded up - so one that joins gets its share at the next tick of the others,
  and when one dies its connection drops, its leases are released and the rest take its
  tenants at their next tick. With one tenant, one replica analyses it and the others serve
  it and stand by; with ten tenants and three replicas, each analyses three or four. No
  external coordinator. This is active when the graph is in PostgreSQL - in plain tables
  or in AGE - and `GOVERNANCE_BACKEND=postgres`; without a governance database there is
  nowhere to share a pass, and every replica analyses every tenant, as before.
- **Every replica serves the holder's passes.** The holder publishes each pass in the
  governance database (`analysis_passes`) in the two steps it is published in: its paths as
  soon as they are known - what the merge gate reads - then the rest once its risk is. The
  other replicas look every two seconds and serve what they load, without computing it: the
  same paths, risk and commits, the same `status { fingerprint }`, so a dashboard behind a
  load balancer refetches when the pass changes, not whenever it reaches another replica. It
  also moves with a suppression, a ticket or a test result: every replica reads those in the
  governance database. A replica that starts serves the passes already published at once,
  rather than nothing until its first pass, minutes on a large graph. Size each replica for the largest tenant
  it may come to hold - after a failure, any replica can take any tenant - but a replica
  serving a tenant holds its paths, not its graph.
- **The holder acts for its tenants, once.** Commit statuses and PR/MR comments, drift
  alerts, the posture history, the pruning and the KEV holdout come from the replica
  holding the tenant and no other. It saves the merge gate's impact ledger before it publishes a pass, and the other
  replicas load the ledger with the pass, so a replica that takes the tenant over carries on
  from the last holder, drift and count of passes included. Connector collection and the
  audit log's retention and anchors, done once per deployment, stay behind a **leader election**: one advisory lock,
  which one replica holds. Without a governance database that leader acts for every tenant, and
  when the lead passes to another replica, an alert on what changes at that moment can be lost, or
  come twice. The one that led keeps what it could not tell for some minutes: five, or ten ticks if
  that is longer, and a round over the tenants. Until then its own history lacks it. If it leads
  again in that time it tells it, and the other may have told it too.
  Both locks are session-scoped, so they need a connection in session
  mode - not a PgBouncer in transaction mode - and both sessions ask the server to probe
  their connection: a replica that vanishes without closing it, its node lost, releases its
  locks within about half a minute, rather than the two hours of the Linux default.
- **The holder sees every write at its next pass.** A pass is skipped while the graph's
  version has not moved since the last one, and in PostgreSQL, in plain tables or in AGE,
  that version lives in the graph itself: one row, moved by the transaction that changed
  what an analysis reads - a write, a prune, a sweep - whichever replica ran it. A write that changes nothing, such as a
  connector's unchanged resync, does not move it, so a steady estate costs a version read
  per interval. The forced re-read of the whole graph stays as a safety net against a
  change made behind the engine's back, once an hour at the default 30 s.
  `perspectivegraph_analyzer_checks_total{tenant}` counts the ticks at which the holder
  found a tenant current, a pass or an unchanged graph: summed over the replicas, a tenant
  whose count stops is analysed by no one. (On the in-memory store there is one process
  and the version is its own.)
- **A merge gate's report does not queue behind a resync.** An ingest that names a commit
  (`?sha=`) - a CI job waiting on the gate's verdict - is published on a lane of its own,
  `<NATS_SUBJECT base>.gate.<source>`, drained by a second durable consumer,
  `normalizer-gate`, beside the `normalizer` that drains the rest. With one consumer a
  gate's scan of one image waited behind whatever had arrived before it, and a connector
  resyncing a large account is thousands of messages: the build waited for all of them, or
  the gate gave up and said UNKNOWN. Every replica consumes both lanes side by side, so a
  gate's event now waits at most for the one bulk event being written.
- **Graph writes converge.** Replicas share the same two consumers, so two events that name the
  same asset are written at the same time. AGE has no unique constraint: before this was
  locked, eight concurrent writers of the same fifty nodes left between ten and
  twenty-four duplicate vertices, and the first write of a new label failed when two
  replicas raced to create its table. Each write now holds a transaction-scoped advisory
  lock on its tenant's graph - transaction-scoped, so it works through a PgBouncer in
  transaction mode, unlike the leases and the leader election above. Readers never take it.
- **The governance stores can live in the database.** `GOVERNANCE_BACKEND=postgres`
  moves **suppressions, tickets, posture history, red-team validations, the KEV
  holdout and the merge gate's impact ledger** into PostgreSQL, where every replica reads
  the same rows. The schema is
  created and upgraded on startup under an advisory lock, so replicas starting together
  during a rolling update cannot collide, and a release rolled back onto a database a
  newer one migrated refuses to start rather than writing a schema it does not
  understand.
- **The audit log follows them.** It is a tamper-evident hash chain, so it could not be
  moved by repeating the same port: two replicas reading the same tail would both claim
  it as `prev_hash` and fork the chain, after which `Verify` reports tampering on a log
  nobody touched. Under `GOVERNANCE_BACKEND=postgres` the log is a chain per tenant, and
  one for the system; each append takes a transaction-scoped advisory lock on its chain,
  reads the chain's tail and writes inside that transaction, so every replica extends the
  **same** chains, and one tenant's appends never wait for another's. A read repeated
  within `AUDIT_READS_WINDOW` is one record per window, so the volume follows the
  principals and what they look at, not how often a dashboard polls. The file backend is
  the single-writer one: with `AUDIT_LOG_PATH` and no governance database, keep
  `backend.replicas: 1`.

In practice: with `GOVERNANCE_BACKEND=postgres`, run N replicas against a shared
PostgreSQL - every replica reads the same governance rows and the same passes and appends
to the same audit chains, the leases give each tenant's analysis and side effects to one replica, and
the leader election the connectors and the audit log's retention and anchors. On the file
backend, stay at one replica.

`values-ha.yaml` is that shape ready to apply, as an overlay on the production profile:
it sets both, raises the replicas, spreads them across nodes and adds a disruption budget
(see [OPERATIONS §7](OPERATIONS.md#7-high-availability)).

The chart holds that line for you. `persistence.enabled` with more than one replica
**fails to render**, and the message names the reason it is refusing: on the file backend
the stores would split-brain, and on the Postgres backend the PVC holds nothing yet its
ReadWriteOnce mode still pins every pod to one node. So the Kubernetes recipe for
replicas is `governanceBackend: postgres` **and** `persistence.enabled: false` - and
nothing is given up, because the chain moved into the database rather than being dropped.

## Interpreting it

- **`avg pass time` approaching `ANALYZER_INTERVAL`**: passes are starting to run back to
  back. Give the backend more cores - the CPU request, and `ANALYZER_WORKERS` if you set it
  lower - or lengthen the interval if near-real-time is not required.
- **Simulation-dominated (`perspectivegraph_analyzer_risk_seconds` close to the pass
  time)**: the usual case on a large graph. More cores, as above. The gate gets the paths
  before the simulation runs, so a long one delays the dashboard's refresh, not the merge
  gate or the alerts.
- **Fetch-dominated on AGE (`perspectivegraph_analyzer_snapshot_seconds` close to the pass
  time)**: copy the graph into plain tables ([how](UPGRADING.md#the-graph-in-plain-tables)),
  which are read 13 to 27 times faster.
- **Pathfind-dominated (deep/wide graph)**: more cores, as above.
- **Database**: for a production-size graph use an external, resourced PostgreSQL - a
  managed one, with the graph in plain tables, or one you run with AGE
  ([OPERATIONS.md §3](OPERATIONS.md#3-the-database-postgresql--apache-age) has the
  matrix). Plain tables read a snapshot 13 to 27 times faster
  ([ADR 0001](adr/0001-graph-storage.md#measured)). The bundled demo database is not sized
  for scale.

The `PerspectiveGraphAnalyzerPassSlow` alert (see
[deploy/observability](../deploy/observability)) fires when p95 pass time crosses the
threshold, so this stays visible in production without re-running the harness.
