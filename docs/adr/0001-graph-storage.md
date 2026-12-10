# ADR 0001: where the graph is stored

**Status:** accepted, 2026-12-05: option C. Amended 2026-12-09: plain tables are the default
from 1.44.0, Apache AGE is deprecated, and 2.0.0 removes it. **Decided by:** the maintainer.

Every tenant's graph lived in PostgreSQL, in the Apache AGE extension. This record weighs
keeping AGE against storing the graph in plain PostgreSQL tables. It was written with a
working store on plain tables in hand, held to the same tests as the AGE store and measured
by the same benchmark, so the choice could be made on numbers. Option C was chosen; what
was built, and what is left, is at the end.

## Why the question comes up

AGE was chosen so that the graph could be queried in Cypher and, in time, searched for paths
in the database. Neither is how the engine uses it today:

- Paths are found in the engine's own process, over a snapshot of the graph. The Cypher path
  finder, `ANALYZER_DB_PATHS`, is off by default and meant for small graphs only: AGE has no
  weighted shortest path, so it enumerates every path.
- Writes no longer go through Cypher. Its `SET` scanned a label's whole table for every row
  it changed, so a batch now goes into AGE's tables with a few SQL statements
  ([SCALE](../SCALE.md#as-the-graph-grows)).
- What still goes through Cypher is reading the graph back, whole or as a delta.

So AGE now serves mostly as a set of tables, and it charges for that:

- **Where it runs.** No managed PostgreSQL on AWS (RDS, Aurora) or Google Cloud (Cloud SQL,
  AlloyDB) offers it. Azure does, on PostgreSQL 16 to 18
  ([OPERATIONS §3](../OPERATIONS.md#3-the-database-postgresql--apache-age)). On AWS and Google
  Cloud a customer runs PostgreSQL themselves, and that is among the first questions a buyer
  on those clouds asks.
- **An image of its own.** The project builds its PostgreSQL image (`deploy/postgres`),
  because the `apache/age` image's Debian base carries critical findings that have no fix.
  Under CloudNativePG that image needs an image catalog, since the operator reads the
  PostgreSQL major from the image tag.
- **Upgrades wait on it.** Each PostgreSQL major needs its own AGE release (1.7.0 for 17,
  1.8.0 for 18), and Azure's in-place major-version upgrade does not support AGE on every
  version.
- **Privileges.** `LOAD 'age'` is for superusers only, so a managed server has to preload the
  library, and the backend has to work out which of the two it is talking to.
- **Restores.** A `pg_dump` restores into a database where every graph query fails until
  AGE's catalog is pointed at the new schema's OID - a step that needs a superuser, or a role
  granted `session_replication_role`
  ([OPERATIONS §4](../OPERATIONS.md#4-backup--restore-the-graph-is-sensitive-data)).
- **What the code works around.** A table per label, so an edge's two ends are looked up in
  every label's table, and a node written under a second label becomes a second vertex. No
  unique constraint, so only the write lock keeps a node from being created twice. Values AGE
  will not take as parameters - labels, edge types, property names - kept in the statement
  text and bounded by allowlists. Lists and maps stored as JSON text.

## What was tried

[`internal/graph/relational`](../../backend/internal/graph/relational) is a graph store on
plain tables. A graph is a schema, with five tables: nodes, edges, the edges parked until
their other end arrives, provenance (who asserted each element; the same columns as the AGE
store's, so it copies over), and the graph's version. It takes the same advisory lock per
graph as the AGE store's writes, reads a snapshot in one `REPEATABLE READ` transaction, finds
every row by its primary key, and needs no extension, no image of its own and no superuser.

It does everything the AGE store does except find paths in the database. It is held to the
same contract tests as the AGE and in-memory stores, which run in CI against the same
database; of 28 faults planted in it on purpose, the tests caught 27, and the one they missed
only changes which lock class it shares with the AGE store. It is about 1,000 lines of code;
the AGE store is 2,100.

Two things the AGE store needed, it needs too, and the spike found them the same way:

- **Nested loops, asked for.** A write looks up a few thousand keys in a large table, and
  the planner prefers to read the whole table through another index - on the 100k-node
  graph, 75 ms for each batch of 3,000 edges, so the cost of an edge grew with the graph,
  from 0.022 to 0.056 ms. Its writes turn merge and hash joins off, as the AGE store's do,
  and the cost stays level.
- **No foreign keys.** An edge's two ends as foreign keys halved the edge write rate
  (25,000 edges a second against 58,000 on the 25k-node graph): each check locks the node it
  points at. The write lock already guarantees what they would, and a test checks instead,
  on both stores, that no edge row outlives a node it joins.

## Measured

`make bench-storage` runs one benchmark (`internal/graph/storebench`) against both stores in
the same database. It writes a layered graph into an empty graph - nodes in batches of 1,500,
edges in batches of 3,000, as the chunks of a large event arrive - reads it back whole and as
an empty delta, writes it all again unchanged, as a connector's next run does, and then
writes 50 small events that each change 20 nodes and 40 edges, as a CI gate's ingest does.

On one laptop (Apple M1, Docker for Mac, PostgreSQL 17 + AGE 1.7.0, other work running: a
load average of 3 to 4), one store after the other, the median of three runs:

| graph | store | edges/s | per edge, first fifth → last | unchanged resync | small event | full read | empty delta | on disk |
|---|---|---|---|---|---|---|---|---|
| 10k nodes / 45k edges | AGE | 55,963 | 0.021 → 0.017 ms | 0.63 s | 7.3 ms | 0.56 s | 76 ms | 8.6 MB |
| | tables | 64,122 | 0.016 → 0.015 ms | 0.67 s | 6.8 ms | 0.033 s | 1.5 ms | 9.1 MB |
| 25k nodes / 112k edges | AGE | 47,418 | 0.021 → 0.021 ms | 2.1 s | 7.7 ms | 1.2 s | 104 ms | 21 MB |
| | tables | 58,205 | 0.016 → 0.017 ms | 1.7 s | 6.3 ms | 0.079 s | 1.9 ms | 23 MB |
| 25k nodes / 112k edges, over 20 labels | AGE | 32,103 | 0.031 → 0.032 ms | 3.3 s | 29.9 ms | 2.5 s | 295 ms | 25 MB |
| | tables | 58,915 | 0.016 → 0.017 ms | 1.8 s | 6.7 ms | 0.094 s | 1.8 ms | 23 MB |
| 100k nodes / 450k edges | AGE | 25,228 | 0.038 → 0.042 ms | 12.2 s | 7.6 ms | 4.7 s | 295 ms | 85 MB |
| | tables | 51,205 | 0.019 → 0.020 ms | 8.2 s | 6.5 ms | 0.35 s | 1.8 ms | 92 MB |

Nodes are written at about the same rate by both, 50,000 to 65,000 a second, except over
twenty labels, where AGE writes 30,000. The rates move with whatever else the machine is
doing - AGE's resync of the 100k-node graph took 6.8, 12.2 and 18.1 s in the three runs,
the tables' 8.1 to 8.4 s - so read the ratios, not the absolutes:

- **Reads.** A full read is 13 to 27 times faster on tables, and an empty delta 50 to 165
  times. A snapshot is what every analysis pass without `ANALYZER_INCREMENTAL` begins with,
  and an empty delta what every incremental one does.
- **Writes.** Edges are written 1.15 to 2 times faster on tables. Within one load the cost
  of an edge stays level on both, but on AGE it starts higher on a larger graph. Over twenty
  labels - an estate's shape - AGE looks an edge's ends up in every label's table, and a
  small event costs it four times as much.
- **Resync and disk.** An unchanged resync costs about the same on one label, and half as
  much on tables over twenty. The disk is about the same: AGE stores less on one label, more
  on twenty.

## The options

**A. Keep AGE.** Nothing to migrate and nothing new to trust. Every cost listed above stays,
and on AWS and Google Cloud the answer to "can it use our managed database" stays no.

**B. Move every graph to plain tables.** Any PostgreSQL will do - RDS, Aurora, Cloud SQL,
AlloyDB, Azure, or CloudNativePG with the operator's own image - and backups are a plain
`pg_dump`. The project stops building a database image, and the AGE store's code goes. Every
existing install has to migrate, and the Cypher path finder goes with AGE.

**C. Both, for a while.** The store becomes a setting. New installs get plain tables; an
existing one moves when its operator chooses, by a command that copies its graphs over; AGE
stays supported for a stated period and then goes, which is B with a way back.

## Recommendation

**C, as the road to B.** The numbers settle the performance question: plain tables write as
fast or faster, read many times faster, and barely slow down where AGE does - over twenty
labels, and on a larger graph. What decides it is the rest: a managed database on AWS and
Google Cloud too, a stock image, restores without a repair step, and about a thousand fewer
lines to keep correct. The risk is the one the numbers cannot measure: the AGE store has
months of use behind it, and the new one has none. C keeps that risk optional - nobody is
moved until they choose to be, and the copy leaves the AGE graph untouched, so going back is
a setting.

## What a user would notice

- A node written under another label changes label, as on the in-memory store, instead of
  becoming a second vertex.
- A list or map property reads back as a list or a map, not as JSON text.
- `ANALYZER_DB_PATHS` has nothing to run on. It is off by default, and the in-process search
  it would replace is the one every install uses.
- The graph is queried in SQL, not Cypher. Checks that were Cypher queries, such as looking
  for duplicate vertices ([UPGRADING](../UPGRADING.md)), have nothing to find: a node is a
  primary key.

## What was built

1. **A setting picks the store** (1.43.0). `GRAPH_STORE` is `age`, `tables`, or `auto`, which
   was AGE where the extension is installed and plain tables where it is not. That kept
   every existing install on AGE - a database holding an AGE graph has the extension - and
   put the graph in plain tables wherever AGE cannot run, RDS, Aurora, Cloud SQL and AlloyDB
   among them, where the backend used to fall back to memory. A graph's tables go in a
   schema of their own, `tables_<graph>`: AGE already names a schema after each graph. The
   backend refuses to open a tenant's graph in one store while the other holds it, and
   under `auto` one both hold.
2. **A command copies the graphs** (1.43.0). `perspectivegraph copy-graph` reads a tenant's
   AGE graph whole under its write lock - nodes, edges, the parked edges and the provenance -
   and writes it into an empty schema in one transaction, carrying the version and the
   removal epoch past AGE's so no replica mistakes the copy for an unchanged graph. Before
   the transaction commits it reads the copy back and compares it with what it read; it
   never writes to the AGE graph. The vertices AGE kept for a node under a second label
   become one node, merged as the store merges writes.
   [UPGRADING](../UPGRADING.md#the-graph-in-plain-tables) has the procedure.
3. **New installs on plain tables** (1.44.0). This waited for the new store to have a
   release of use behind it, the risk the numbers cannot measure, and for a trial on
   2026-12-09: the same estate on both stores gave the same attack paths, posture and
   pull-request verdicts, and `copy-graph` carried its graph across and back. `auto` now
   goes by where an install's graphs are: in AGE while AGE holds any of them and the plain
   tables none, in plain tables otherwise. A new install on the bundled image or
   CloudNativePG starts on plain tables; one whose graph is in AGE stays there, with nothing
   to do at the upgrade, and is told at every start, on `/metrics` and by an alert that AGE
   is deprecated
   ([UPGRADING](../UPGRADING.md#plain-tables-are-the-default-and-apache-age-is-deprecated)).
   `auto` decides for the whole install, not tenant by tenant, and refuses to start when
   both stores hold graphs of it. The chart and the single-VM recipe still run the image
   with AGE, which the graphs kept there need.

One step of option C is left:

4. **An end to AGE, in 2.0.0.** It stays supported through 1.x, with the copy command; 2.0.0
   removes it, and OPERATIONS §3 and §4 lose their AGE-only steps.

The graph is derived state: every element is re-ingested from the feeds within a connector
run, so a copy that went wrong costs a re-seed, not data. The copy is still the way in,
because a re-seed loses who asserted what, which the sweeps rely on, and the edges still
waiting for their other end.
