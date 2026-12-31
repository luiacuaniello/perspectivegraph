# Working the findings

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Remediation and detection-as-code, the choke-point optimizer, triage and suppression, and trends over time.

## Closing the loop: drift, detection-as-code, SIEM export

Analysis without action is a report. PerspectiveGraph pushes its findings into
the daily workflow:

- **Drift alerting** - the analyzer compares each analysis with the one before, and fires a webhook
  (Slack-format or generic JSON for SOAR) when a **new** attack path appears:
  *":rotating_light: 3 new critical attack paths: internet → … → cluster-admin (52%)"*.
  The sticky feature - you hear about a regression the moment a deploy introduces it. See
  [what an alert tells, and when](#what-an-alert-tells-and-when).
- **Detection-as-code** - every path generates **Falco + Sigma** rules that
  *detect* exploitation of its exposed workload (scoped by container/namespace,
  referencing the path's CVE and sensitive asset). Remediation cuts the path;
  detection watches it - closing the offense→defense loop.
- **SIEM enrichment export** - `GET /export/ndjson` streams one record per asset
  on a critical path (`on_critical_path`, `max_path_score`, `kev_on_path`,
  `runtime_confirmed`, …). `kev_on_path` is true when a known-exploited weakness is on
  one of the asset's paths, and `kev` when the asset is that weakness. `entries` says how
  an attack gets in on those paths: `internet`, `public` (open to anyone) or `credential`
  (credentials have to leak first). `suppressed` is true when every path through the asset
  is suppressed, and `suppressions` has the reason, the owner and the expiry of each
  decision. The records have the NDJSON shape Splunk/Elastic/Sentinel ingest, so
  your SIEM can prioritize alerts about hosts that sit on a reachable path.
- **Verified remediation** - every generated fix records the edges it cuts, so the
  API can *check* what the cut does: it simulates the graph without them (what-if, on
  the same trials before and after) and answers how many paths are left and how much
  risk goes. `verified` is true when fewer paths are left. It is false for a fix that
  protects nothing, and when another path takes the place of the one that is closed:
  `expectedReduction` then says how much risk goes all the same. It is about the graph,
  not about the generated file. Ask for it in GraphQL, as `verification` on a fix; the
  dashboard does not show it.
- **Owned tickets** - raise a tracked, **owned** remediation ticket for a path, and
  the dashboard shows **"Ticketed · owner"** on it. See
  [what becomes of a ticket](#what-becomes-of-a-ticket).

Drift alerts go to Slack once the backend runs with its webhook, here from a checkout:

```bash
ALERT_WEBHOOK_URL=https://hooks.slack.com/services/… make run-backend
```

The enrichment feed comes from the API:

```bash
curl -s http://localhost:8080/export/ndjson | head
```

### What an alert tells, and when

**Which paths.** Those on the list: the likeliest from an entry to a sensitive asset and, behind
one that is suppressed or refuted, the next. So a path that opens behind a likelier one is told
when it takes its place. In Slack's format an alert names the first 20 new paths and counts the
rest. Three kinds are left out:

- What the very first analysis finds.
- A path that is suppressed at that moment.
- A path that a decision on the one in front of it brings into the list, since it was open before.
  If it opened between the last analysis before the decision and the first one after it, which can
  be long if the engine was stopped, nobody is told of it either: nothing says which came first.

**After a restart.** The first analysis tells what opened and closed while the engine was down, if
the engine keeps a history (`HISTORY_PATH`, or `GOVERNANCE_BACKEND=postgres`). A graph in memory has
to fill again with the next reports: a path that is still missing a day after the start is then told
as closed.

**When the receiver does not take it.** An alert that is refused, or not answered, is sent again
after a pause, together with what has changed since. It waits in memory, so a restart before then
loses it; the paths are on the board all the same. One that is refused for its text, because of a
name in it or its length, is sent once more with the numbers alone. If the receiver refuses that
too, the alert is dropped and the log says so. A redirect to another page (301, 302 or 303) is a
failure: the alert did not arrive there.

**When the history does not take it.** An alert goes out once the change is recorded. While the
database cannot take it, the log says so, and the analysis tries again, less often each time.

### What becomes of a ticket

A path has one open ticket at a time: to give the path to somebody else, close its ticket and open
another. Nothing closes a ticket by itself. A path leaves the attack paths as soon as its fix works,
so **Today** has the list **Open tickets**: first those whose path is gone, each with its **Close**
button. An administrator who is limited to some applications has there the tickets on their own
paths, also after the path is gone.

With `TICKET_WEBHOOK_URL` set, each new ticket also goes to that address, as the engine's own JSON:
`id`, `path_id`, `title`, `route`, `owner` and the rest of what `GET /tickets` lists. A SOAR or an
automation hook can take that. The APIs of Jira and GitHub want another form, so they need a small
relay in between.

An answer with a 2xx status means that the tracker has the ticket. When the answer also gives the
address of the ticket's page there, the dashboard links to it: `html_url`, `url` or `self` in a JSON
answer, or a `Location` header. When the tracker does not take the ticket, the path's page says so
and why, and **Send again** tries once more. A redirect to another page is a failure here too, and
the reason names the host that it leads to.

## Choke-point remediation optimizer

Most critical paths share a handful of edges, so the question that matters isn't
"what are the 50 paths" but "what is the *smallest set of fixes* that touches the
most risk". A weighted greedy set-cover over the generated artifacts answers it: the
first fix is the one on the paths with the most risk, the next is the one on the most of
what is left. A path you have suppressed has no fix here.

**Today** shows the first three, each with the routes it cuts and its share of the
risk, and says how many routes are left open after them. The whole list is in GraphQL, each fix
with its file, its share, the routes it cuts and how many are left open after it:

```graphql
{ posture { activePaths } remediationPlan { title kind coveragePct pathCount openAfter complete toFill filename content } }
```

The shares add up to 100% when every route has a generated fix; what is missing is for
you to look at by hand.

To see one application only, choose it in the menu at the top of the dashboard. The routes, the
plan and the numbers beside them are then of the routes that go through it. A number of the whole
environment stays on **Today** only where the line or the card says *whole environment*.
The figures on **Accuracy** are always the whole environment's, and say so when you choose an
application. If your access is limited to some applications, the list of outcomes under them has only
those on the routes that you can see, and no missed route.

`pathCount` and the share count the *listed* routes. For each entry and sensitive asset the
list has the likeliest one, so where a second route joins the same two, a fix closes the
first and the second is listed in its place. `openAfter` counts what is left: the engine
searches the graph again, without what the fix and every fix above it in the plan cut.
Compare it with `activePaths`, the routes that are open now. It is counted for the first ten
fixes, and is null for the others and when there was no time to count.

To check a fix, name it: each check simulates the whole graph, and one request may run at
most 20 of them.

```graphql
{ remediationPlan(title: "…") { verification { verified pathsEliminated riskReductionPct } } }
```

In the dashboard, a route's own fixes are on its page, under *Fix*. One marked **complete** does
what its title says as it stands. One marked **draft** closes nothing until you fill in what it
misses: the card lists that, the first line of the file does, and so does the pull request
(`complete` and `toFill` in GraphQL). Read a complete one too before you apply it. It can take away
access that something needs: its first lines say what to check. And it is only as right as the report
that it comes from.

| The route goes by | The file | Complete |
|---|---|---|
| a pod behind a Service or an Ingress | a NetworkPolicy that allows no ingress to the pods of the workload | when the cluster dump has the pod's labels. For a pod that uses the network of its node (`hostNetwork: true`), or one in `kube-system`, a draft |
| a role of a Kubernetes cluster | a script that takes the account out of the binding, or the EKS access policy from the IAM role or user | when the dump has the binding. An entry in the ConfigMap `aws-auth` is a draft: the rest of that text has to stay |
| IAM actions that make a role or a user an administrator | Terraform: a Deny of those actions for that role or user | when the report says which actions. Else a draft: it can be an administrator already, and a Deny does not hold one |
| a role or a user that is an administrator already | commands that take the broad policy away | a draft: only its owner knows what it needs instead |
| a role of IAM Identity Center (`AWSReservedSSO_...`) | what to change in its permission set, because AWS refuses every change of the role itself | a draft |
| access to an S3 bucket | Terraform: a Deny on that bucket for the role or the user | yes. For one of another account, or a role of IAM Identity Center, a draft that takes it out of the bucket's policy |
| an S3 bucket that is open to anyone | Terraform: Block Public Access | yes |
| a rule of a security group | the commands that find the rule and take it away | a draft: the graph does not keep the ids of rules |
| a public Lambda function, or a role that any GitHub repository can assume | what to change in the resource you have | a draft |

- A NetworkPolicy selects the pods by the labels they have in the dump, without those that change
  with each roll-out, release or replica.
- Network policies add up. The generated one blocks every sender that no other policy lets in: what
  another one allows stays open. `kubectl get networkpolicy -n <namespace>` lists them. Apply the
  file, and check from outside that the route is closed. Only then
  [suppress the route](#triage--suppression-close-the-false-positive-loop) with the reason
  **mitigating-control**.
- Most network plugins do not apply a NetworkPolicy to a pod that uses the network of its node. The
  file for such a pod has no policy yet, and says what to change first.
- The pods in `kube-system` are a part of the cluster itself: when nobody can reach its DNS, no pod
  finds another by its name. The file for such a pod waits until you name who needs it.
- Where a binding names a group, every account in the group loses the role. The script says so.
- The script for a binding first tests that the binding still gives the same role to the same account.
  Where it does not, the cluster refuses the change and nothing is lost. This can also happen to the
  second of two fixes for one binding. Send the dump again, and take the new file.
- An IAM role or user can come into an EKS cluster by an access policy, by `aws-auth`, or by both. The
  file takes away what the graph has, and shows the command that looks for the other way in.
- A role that an AWS service made for its own use has no fix: only the service can change it.
- A name that AWS or Kubernetes would not take for such an asset is not written into a command. The
  file is then a draft, and says which name is missing.
- The title says where the asset is - the namespace, the cluster, the account - because two can have
  one name.
- A file of the kind `shell` is a script of `aws` or `kubectl` commands. Run it with the profile of
  that account, or the context of that cluster: to merge it changes nothing.

## Triage & suppression (close the false-positive loop)

A finding nobody can dismiss is a finding nobody trusts. PerspectiveGraph has a
first-class **triage loop**: from any attack path, record a decision that takes
it off the active board - **accept-risk**, **false-positive**,
**mitigating-control** or **duplicate** - with an **accountable owner**, an
optional note, and an optional **expiry** after which the path automatically
returns to the board (so *"accept for 30 days"* can't silently become *"accept
forever"*). **Today** then counts only the **active** paths, and *Attack paths* leaves
the suppressed ones out until you tick *Show suppressed*: they come back dimmed. When a runtime
alert fires on a suppressed path, **Today** says so, with the reason and the owner of the decision.
`posture { suppressedPaths }` in GraphQL counts them. `GET /suppressions` lists every
decision on the tool's *own* findings - who decided what, and why.

**Triage** on a line of the list records a decision for 30 days. The page of the route offers
other times, and a note. The browser remembers the name you typed, apart from the name you
assign tickets to, and always shows it before you decide: change it there when somebody else
sits at the keyboard.

A decision is about one path. The list shows the likeliest path from an entry to a
sensitive asset. When you suppress it, or a test refutes it, the list shows the next
likeliest between the two as well, so a decision does not hide another open path. (After 32
such paths between the same two, the engine stops looking and logs a warning.)

A suppressed path leaves the list and the active count, the fix plan, the drift alerts and
what the AI assistant is told. The [OSCAL and SIEM exports](scoring.md#quantified-risk-what-if--compliance-export)
keep it, marked with the reason, the owner and the expiry. The merge gate, the commit status
and the verdict on a commit count it as before: a check that is red stays red. Otherwise
whoever may suppress a path could get a change past the gate. The risk simulation does not
change either.

A decision lasts as long as the path goes through the same assets. A pod counts as the
workload that runs it (its Deployment, StatefulSet, DaemonSet or CronJob), and an EC2
instance of an Auto Scaling group counts as the group. A rollout, a restart, a node drain
or a change of scale does not end a decision.

When its time runs out, the path is on the list again as **Back**. Its line says what was decided,
by whom and until when, and its page has the note. A path whose ticket was closed while the path
is open says that in the same way.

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

Without `ttlDays`, or `expiresAt` with a date, a decision does not end. What cannot be meant is
refused, and the answer says what is accepted: a negative `ttlDays`, a date in the past, a field that
the request does not have. A decision on an id that no attack path has now is recorded, because you
can write one ahead. Its answer has a `warning`: check that the id is right. In the list,
`route_names` has the names on the path as they were at the time of the decision, so you can still
read it when the path is closed.

Set `SUPPRESSIONS_PATH` to persist decisions across restarts (else they live in
memory only). Each `attackPath` in GraphQL now carries `suppressed` and a
`suppression { reason owner note createdAt expiresAt }`. A decision whose time has run out is in
`lapsedSuppression`, and the last ticket, once it is closed, in `closedTicket { owner closedAt }`.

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
{ history { mttrSeconds openPaths activePaths resolvedPaths oldestOpenSince trend { at criticalPaths riskPct } } }
```

`openPaths`, the trend and the Prometheus gauge count the suppressed paths too. `activePaths`
leaves out those that are suppressed now.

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
