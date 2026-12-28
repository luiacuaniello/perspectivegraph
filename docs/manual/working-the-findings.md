# Working the findings

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Remediation and detection-as-code, the choke-point optimizer, triage and suppression, and trends over time.

## Closing the loop: drift, detection-as-code, SIEM export

Analysis without action is a report. PerspectiveGraph pushes its findings into
the daily workflow:

- **Drift alerting** - the analyzer diffs each pass and fires a webhook
  (Slack-format or generic JSON for SOAR) when a **new** attack path appears:
  *":rotating_light: 3 new critical attack paths: internet → … → cluster-admin (52%)"*.
  The sticky feature - you hear about a regression the moment a deploy introduces it.
- **Detection-as-code** - every path generates **Falco + Sigma** rules that
  *detect* exploitation of its exposed workload (scoped by container/namespace,
  referencing the path's CVE and sensitive asset). Remediation cuts the path;
  detection watches it - closing the offense→defense loop.
- **SIEM enrichment export** - `GET /export/ndjson` streams one record per asset
  on a critical path (`on_critical_path`, `max_path_score`, `kev`,
  `runtime_confirmed`, …) in the NDJSON shape Splunk/Elastic/Sentinel ingest, so
  your SIEM can prioritize alerts about hosts that sit on a reachable path.
- **Verified remediation** - every generated fix records the exact edge it cuts,
  so the API can *check* that it works: it simulates the cut (what-if, on the same
  trials before and after) and answers how many paths it removes and how much risk.
  `verified` is true when the cut removes a path or lowers the expected number of
  sensitive assets compromised, and false for a scaffold that protects nothing. Ask
  for it in GraphQL, as `verification` on a fix; the dashboard does not show it.
- **Owned tickets** - raise a tracked, **owned** remediation ticket for a path
  (one open ticket per path, with status), recorded locally and optionally
  dispatched to an external tracker (`TICKET_WEBHOOK_URL` → Jira/GitHub/SOAR;
  dry-run when unset). The dashboard shows **"Ticketed · owner"** and closes it
  when done - the finding→fix→done loop, with accountability.

Drift alerts go to Slack once the backend runs with its webhook, here from a checkout:

```bash
ALERT_WEBHOOK_URL=https://hooks.slack.com/services/… make run-backend
```

The enrichment feed comes from the API:

```bash
curl -s http://localhost:8080/export/ndjson | head
```

## Choke-point remediation optimizer

Most critical paths share a handful of edges, so the question that matters isn't
"what are the 50 paths" but "what is the *smallest set of fixes* that removes the
most risk". A weighted greedy set-cover over the generated artifacts answers it: it
ranks them so the top entries are the few fixes that neutralize the most
critical-path risk.

**Today** shows the first three, each with the routes it cuts and its share of the
risk, and says how many more cover the rest. The whole list is in GraphQL, each fix
with its ready-to-apply Terraform/NetworkPolicy, its share and the routes it cuts:

```graphql
{ remediationPlan { title kind coveragePct pathCount filename content } }
```

The shares add up to 100% when every route has a generated fix; what is missing is for
you to look at by hand. To check a fix, name it: each check simulates the whole graph,
and one request may run at most 20 of them.

```graphql
{ remediationPlan(title: "…") { verification { verified pathsEliminated riskReductionPct } } }
```

In the dashboard, a route's own fixes are on its page, under *Fix*. The artifact catalog covers
the full ontology, including the newer edge types: an **IAM privilege-escalation**
path (`CAN_ESCALATE_TO`) yields a deny-the-primitive policy, and a **cloud
lateral-movement** edge (`CONNECTS_TO`) yields a security-group segmentation rule.

## Triage & suppression (close the false-positive loop)

A finding nobody can dismiss is a finding nobody trusts. PerspectiveGraph has a
first-class **triage loop**: from any attack path, record a decision that takes
it off the active board - **accept-risk**, **false-positive**,
**mitigating-control** or **duplicate** - with an **accountable owner**, an
optional note, and an optional **expiry** after which the path automatically
returns to the board (so *"accept for 30 days"* can't silently become *"accept
forever"*). **Today** then counts only the **active** paths, and *Attack paths* leaves
the suppressed ones out until you tick *Show suppressed*: they come back dimmed.
`posture { suppressedPaths }` in GraphQL counts them. `GET /suppressions` lists every
decision on the tool's *own* findings - who decided what, and why.

A decision is about one path. The list shows the likeliest path from an entry to a
sensitive asset. When you suppress it, or a test refutes it, the list shows the next
likeliest between the two as well, so a decision does not hide another open path. (After 32
such paths between the same two, the engine stops looking and logs a warning.)

A decision lasts as long as the path goes through the same assets. A pod counts as the
workload that runs it (its Deployment, StatefulSet, DaemonSet or CronJob), and an EC2
instance of an Auto Scaling group counts as the group. A rollout, a restart, a node drain
or a change of scale does not end a decision.

Over HTTP, suppressing a path, for `ttlDays` days here, needs `admin` when auth is on. The second
command lists the decisions, the expired ones included; the third takes one back:

```bash
export API_URL=http://localhost:8080
curl -s -X POST "$API_URL/suppressions" -H 'Content-Type: application/json' -d '{
  "pathId": "ap-1a2b-3c4d", "reason": "mitigating-control",
  "owner": "secops@acme", "note": "WAF rule blocks this", "ttlDays": 30 }'
curl -s "$API_URL/suppressions"
curl -s -X DELETE "$API_URL/suppressions/ap-1a2b-3c4d"
```

Set `SUPPRESSIONS_PATH` to persist decisions across restarts (else they live in
memory only). Each `attackPath` in GraphQL now carries `suppressed` and a
`suppression { reason owner note createdAt expiresAt }`.

## Trends, MTTR & regressions (the temporal layer)

A scanner tells you what's wrong *now*; security is managed on *trends*. The
analyzer folds every pass into a history, so PerspectiveGraph answers the
questions a point-in-time tool can't:

- **"How long has this path been open?"** Every attack path carries a
  `firstSeen`/`openForSeconds`, surfaced as an **"open 5d"** badge - persistence,
  not just existence, is what you triage on.
- **MTTR.** When a path is closed (fixed, or its asset went away) it's
  marked resolved; *resolved − first_seen* is its time-to-remediate, and
  `mttrSeconds` is the mean of them - the accountability metric management
  actually asks for. Every repair counts, and `resolvedPaths` says how many there
  were: a path that came back and was fixed again counts twice, each time with the time
  it had been open. A path that leaves the list only because a likelier one opened
  between the same entry and asset is still open: it keeps its age, and no alert
  calls it resolved.
- **Regressions.** A path that resolved and came back is flagged **"⟳ reopened
  N×"** - the deploy-introduced-it-again signal, distinct from a brand-new path.
  To tell the two apart, the history keeps the 10,000 paths of each tenant that were
  resolved last. An older one that comes back counts as new; its repair stays in the MTTR.
- **Exposure trend.** `trend` is a series of samples, each with the number of critical
  paths and the account-compromise %: a rising line is a regression to chase, a
  falling one is progress. It holds the last 2,000 samples, at most one a minute:
  about 33 hours. For a longer view, let Prometheus keep
  `perspectivegraph_analyzer_critical_paths`.

The dashboard shows the two badges on a route's page. The MTTR and the trend are in
GraphQL only, and each path there has its `firstSeen`, `openForSeconds` and `reopens`:

```graphql
{ history { mttrSeconds openPaths resolvedPaths oldestOpenSince trend { at criticalPaths riskPct } } }
```

Set `HISTORY_PATH` so "open for 5 days" survives a restart (else it's in-memory). With
`GOVERNANCE_BACKEND=postgres` every replica reads one shared history, and only the
replica analysing the tenant writes it: two replicas a write apart would otherwise close and
reopen each other's paths on every pass, and the reopen counts and the MTTR would describe
that instead of your estate.

Without a database the graph is in memory ([`GRAPH_STRICT`](configuration.md#database-postgresql--apache-age)):
it is empty after a restart, and its paths come back as each source reports again. With
`HISTORY_PATH` set, a path that was open before the restart stays open while it is missing, and
keeps its age. It is resolved if it is not back a day after the start, or if it was last listed
more than a week ago.
