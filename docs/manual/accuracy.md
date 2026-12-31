# Accuracy: calibration and validation

*Part of the [PerspectiveGraph manual](../MANUAL.md).* How the engine grades its own scores against real outcomes, and what it does with the result.

## Closing the loop: calibration against observed outcomes

The product, the bounds and the Monte Carlo are all *models*. What turns a model into a
production risk tool is checking it against reality. Each red-team/BAS verdict is recorded with the
path's **predicted score `S(P)` at test time** (captured server-side from the live analysis), so the
verdict log doubles as a calibration dataset: predicted probability paired with observed outcome
(confirmed→1, refuted→0, partial→0.5). From it `internal/validation` computes the standard scoring
rules - **Brier score**, **log loss**, **ECE** (expected calibration error) - plus a **reliability
diagram** (predicted vs observed per bucket) and a verdict (well-calibrated / calibrated-on-average /
over- / under-confident).
It also surfaces an *advisory* rescale (`observed/predicted`) rather than silently rewriting scores:
on a thin sample that would fit noise, and on a demo's synthetic outcomes it would be circular. This
is the demo→production boundary - the evidence that lets you defend a "55%" as a probability. Exposed
as the GraphQL `calibration` query and in the `GET /validations` response.

Knowing you're miscalibrated isn't enough; the report ([`diagnostics.go`](../../backend/internal/validation/diagnostics.go))
adds three lenses and folds them into one **diagnosis** so the gate is self-directing. (1) **Recalibration**:
an isotonic (pool-adjacent-violators) fit yields `brierRecalibrated` - the Brier a monotone rescale can
reach - plus the `recalibrationMap` (raw → calibrated) a consumer applies out-of-band; a residual that
stays high means the model lacks *resolution*, which no rescale fixes. (2) **Segments**: calibration split
by path structure (correlated/independent hops, long/short paths, captured on the verdict at test time);
error concentrated on correlated/long paths is structural → a correlation-aware model (**#6**). (3)
**Detection**: an operator can mark a confirmed verdict `detected`; a high catch rate on high-score paths
means the score over-predicts *undetected* compromise → a detection axis (**#7**). `diagnose()` returns
`recalibrate-first | structural (#6) | detection-axis (#7) | per-basis (P1) | low-resolution | inverted-order` -
so you build #6/#7 only when real verdicts prove the simpler fixes won't do.

Those real verdicts have to come from an authority *independent of the engine* - otherwise the loop is
circular and the calibration only measures how well the engine agrees with itself. That authority is AWS.

The red-team oracle ([`internal/redteam`](../../backend/internal/redteam)) turns each hop into an
independently-checkable claim and asks AWS's own policy evaluator, `iam:SimulatePrincipalPolicy`, to settle
it. That call is a **dry run**: it answers "would this be allowed" without performing anything, costs
nothing, and needs no vulnerable infrastructure to point at. And it applies what the engine's own
policy reader deliberately skips - **service control policies**. So a principal the
engine reports as able to escalate, but that a service control policy stops, comes back **denied**: a real
false positive, found without exploiting anything. Where a condition in the principal's own policies
decides, and turns on who asks, such as MFA or a source address, it comes back **unsettled**, with the name
of the key. AWS does not report the conditions of a service control policy. One that only refuses other
regions, or a session without MFA, refuses this question as well. So a refusal by the organisation is
marked as such, and does not count against the engine: read the policy to know which it is.

These ask about the account's roles, the first 200 of them; about all of them; about one principal;
and, last, whether the engine agrees with AWS:

```bash
make redteam-aws
make redteam-aws LIMIT=0
make redteam-aws PRINCIPAL=arn:aws:iam::123456789012:role/app
make redteam-aws COMPARE=1
```

They use the AWS credentials of your shell, or those of `PROFILE=<name>`. The region is `REGION=<region>`,
or your shell's `AWS_REGION`, or `eu-north-1`. The labs below that build something on a real account take
`PROFILE` and `REGION` too. They need a profile by name, `PROFILE` or the `AWS_PROFILE` of your shell; with
neither, they look for one called `pg-admin`. They build in `eu-north-1` unless `REGION` names another
region. Check which account the profile is for: a lab creates things in it, and deletes them at the end.

`COMPARE=1` is the closed loop: it also runs the **engine** over the same account and prints the two
verdicts side by side, failing on any disagreement. A disagreement is a finding in either direction - the
engine over-reporting (a false positive) or missing a real escalation - so it is a check something can
fail, not a number to read.

A run that could not check fails as well: AWS refused a question or did not answer it, the engine could
not read the account's IAM, no answer settled anything, or, with `COMPARE=1`, the account has more roles
than were asked about. Below its totals the command lists what the answers leave out.

Verified live on a real account: an administrator user comes back holding **all 20** escalation primitives
(each named), and a `SecurityAudit` read-only role comes back holding **none**. Both answers, for free,
with nothing created.

### The engine's first demonstrated false positive - found, then closed

`make boundary-lab-aws` settles the question the fixtures cannot: does the oracle catch a mistake the
engine genuinely makes? The lab is one variable wide - two roles with a **byte-identical** inline policy
granting `iam:AttachUserPolicy`, `iam:PutUserPolicy` and `iam:CreateAccessKey` on `*`, differing only in
whether a permissions boundary is attached. The boundary allows just `s3:Get*` and `ec2:Describe*`, so the
intersection strips the privesc grant - no explicit `Deny` needed, which is how boundaries are actually
used and precisely the case a policy reader that ignores them gets wrong.

Measured on a real account, it caught one:

| | engine, before the fix | AWS (`redteam`) | |
|---|---|---|---|
| `…-unbounded` (control) | `CAN_ESCALATE_TO account-admin` | **ESCALATES** - 3 primitives named | agree |
| `…-bounded` | `CAN_ESCALATE_TO account-admin` | **no privesc** | **refuted** |

The engine emitted the escalation edge for *both*, because
[`GetAccountAuthorizationDetails`](../../backend/internal/connector/aws/sdk.go) returns the boundary and the
connector's `iamRole`/`iamUser` structs dropped it before ingestion ever saw it. The control matters as
much as the finding: without a role the oracle *allows*, an oracle that simply always answered "denied"
would look equally convincing.

**That false positive is now closed**, in the two places the data was lost and then unused:

1. **Carried through.** The connector maps `PermissionsBoundary` onto users and roles. A boundary is named
   by ARN and its document travels separately, so the transport also fetches any boundary policy the
   bundle did not include (`iam:GetPolicy` + `iam:GetPolicyVersion`, both read-only and both inside the
   same `SecurityAudit` grant). Failing to read one is not fatal - an unreadable policy must not sink the
   whole IAM feed.
2. **Applied.** [`actionSet`](../../backend/internal/ingestion/iam/privesc.go) now carries the boundary and
   intersects it: `Allows` and `BroadlyAllows` require *both* sides, and `IsAdmin` is false whenever the
   boundary is not itself admin-equivalent. A boundary **never grants** - it only subtracts - so a
   permissive boundary over an empty identity policy still yields nothing.

Two behaviours are worth stating because they are the honest, non-obvious half:

- A boundary of `AdministratorAccess` is a common **no-op**, so "has a boundary" is not "is safe". The
  intersection is computed; the escalation survives it, and the edge records `boundary_evaluated` so
  "checked and still escalates" is distinguishable from "never checked".
- A boundary whose document is **not in the input** (an uploaded dump that names it by ARN only) leaves
  the cap uncomputable. The edge is kept - dropping it would turn this false positive into a *miss* on
  every no-op boundary - but marked `permissions_boundary_unresolved` and scored down to `0.5`, so an
  unverified claim cannot be quoted as an established one. The path's page says *Unverified* on that
  hop, with the reason, and so does the OSCAL export. In GraphQL a step has `unverified`, and `reason`
  for what gives the hop.

The lab is now the **regression test**. It runs the engine over the account for real (`redteam -compare`
drives the live connector) alongside `SimulatePrincipalPolicy`, prints the two verdicts side by side, and
passes only when both say that the control escalates and the bounded role does not. A disagreement fails
it in either direction, since a miss is as much a finding as an over-report, and so does an answer that is
missing. The unit test in
[`boundary_test.go`](../../backend/internal/ingestion/iam/boundary_test.go) pins the same fixture under
`make test`, so the regression is caught without an AWS account at all.

**What the oracle could not see in its own lab.** Two of the three permissions the lab grants,
`iam:AttachUserPolicy` and `iam:PutUserPolicy`, act on the caller's own *user*. A role is no user and
belongs to no group, so they let a role grant power to users it cannot act as - not escalate. The engine
credited roles with them anyway, and with `iam:AddUserToGroup`, `iam:AttachGroupPolicy` and
`iam:PutGroupPolicy`, at 0.9; the oracle agreed, because it asks whether each action is allowed, and it
is. Found by re-reading this lab, not by any check. Both sides now skip those five techniques for a role,
from the same table, so they cannot drift apart. The lab's verdicts stand - the control still escalates
through `iam:CreateAccessKey`, which lets a role mint an administrator user's keys - but it now names one
primitive, not three. An outside check covers only the question asked of it.

All of it at zero cost, with nothing exploitable standing up anywhere. The lab creates only IAM entities -
free on every account, not merely free-tier - and an `EXIT` trap tears it down even if the script dies.
Then it asks AWS whether they are gone. When they are not, or AWS does not say, the last lines name them
with the command that tears the lab down again, and the exit code is 1. The other labs that build
something on an account do the same.

**What this can and cannot calibrate** - the distinction matters more than the feature:

- **It cannot rescale `S(P)`.** Most internet-origin paths contain a hop no API can settle: whether an
  attacker obtains code execution on the exposed host. Such a path can be *refuted* but never *confirmed*,
  so a calibration set built from these verdicts is **censored** - it can only ever contain the outcome 0,
  the observed rate collapses toward zero, and rescaling on it would drive every score to the floor. That
  is an artefact of what the instrument can see, not a measurement. Worse, the verdict store scores a
  `partial` as the label **0.5**, so admitting the unsettleable paths would enter *the oracle's inability
  to ask* as a half-true observation and manufacture an "overconfident" reading out of ignorance.
  So no command records the oracle's answers as verdicts. A test measures what admitting them would have
  cost.
- **It can check the escalations the engine claims.** "This principal holds a privilege-escalation
  primitive" is a claim AWS answers *both* ways, on demand, for free, so the sample is uncensored.
  `redteam -compare` prints how many principals agree, disagree and stay unsettled. Read the three
  together: agreement over 5% of the principals says almost nothing.

One implementation note worth knowing, because getting it wrong silently corrupts the dataset: the oracle
never asks AWS about `iam:*`. AWS reads that as "may perform *every* IAM action", so a principal holding
one genuine privesc permission would come back denied - a false refutation. Instead the claim carries an
internal sentinel that the oracle expands into the concrete actions of every primitive in
[the shared detection table](../../backend/internal/ingestion/iam/privesc.go), and the claim holds when any
single primitive has **all** of its actions allowed - the same all-of rule the detector applies, from the
same list, so the grader cannot drift from what is being graded.

Full path-score calibration still needs real exploitation attempts against a **disposable lab account**,
because the hop it turns on - did the attacker obtain code execution on the exposed host - is the one no
API answers. [`deploy/redteam-lab`](../../deploy/redteam-lab) specifies that environment; it is a written
specification, not runnable Terraform. That remains the one piece of engineering that can move the scores
from *directionally honest* to *empirically grounded*, and it needs real exploits, not more model code.

### Entry points, refereed by AWS

`make entrypoints-lab-aws` does for exposure what the boundary lab does for escalation. It builds
resources on both sides of each 1.29.0 rule, has the engine read them through the live connector as a
`SecurityAudit`-only role, and takes the verdict from AWS wherever AWS gives one: ten bucket policies
judged by `GetBucketPolicyStatus`, three function URLs judged by an unauthenticated request - 403 is
closed, anything else got past authorization - two load balancers, an internet-facing one and an
internal one, judged by a plain HTTP request to each DNS name, and three APIs, judged by an
unauthenticated request to each route. Nothing runs and nothing behind them is
reachable: the functions have reserved concurrency 0, the buckets are empty and behind
`RestrictPublicBuckets`, the ECS services have no tasks. The load balancers bill by the hour, so a run
costs a few cents; it tears itself down.

Its first run on a real account caught four errors, all now fixed:

| | AWS | engine, before the fix |
|---|---|---|
| bucket open to `*` on condition of an `aws:Referer` | public | private |
| bucket open to `*` from `aws:SourceVpc` `vpc-*` | public | private |
| bucket open to `*` from `aws:SourceIp` `0.0.0.0/1` | public | private |
| function URL without authentication, created now, granted `lambda:InvokeFunctionUrl` only | 403 | open |

The three buckets share one cause. The reader treated every condition as narrowing who may call, except
TLS; AWS starts from the other end - public, unless a condition confines the statement to fixed values
of a short list of keys - and the reader now does too. The function is a rule Lambda added in October
2025: a new URL needs `lambda:InvokeFunction` as well. Twenty-three other checks agreed from the first
run, among them the ECS services (exposed only with a public address, a route and an open port, on the
ports the network ACL lets through), the retraction of a function whose URL is deleted, and a GitHub OIDC
trust pinned to one repository. AWS refused to create a trust open to every repository, as documented, so
that case stays a unit test.

Load balancers joined the lab when 1.30.0 taught the network feed to read them. The internet-facing one
answered the request (503: no task behind it) and the engine called it the entry point on `tcp/80`; the
internal one never answered and the engine called it no way in. The engine drew the route from the public
one to an ECS service in a private subnet - through the service's target group, with no task running - and
to a Lambda function, and kept the service itself unexposed. All agreed on the first run.

API Gateway joined in 1.31.0: an HTTP API with an open route and one behind a JWT authorizer, a REST
API with an open method, and a REST API whose policy lets everyone in, then denies everyone outside a
documentation range. AWS answered the open routes (503 and 500: the function behind them never runs),
refused the JWT route (401) and the confined API (403). The first run caught one error in the new code
before it shipped: API Gateway hands a REST API's policy back escaped, slashes included, the reader
could not decode it, and erring toward reporting it called the confined API open. With that fixed, the
engine agreed on all of it - the open routes, the route into each function, and no route through the
authorizer.

Block Public Access set on the whole account has a lab of its own, `make public-access-lab-aws`, free
because it builds two empty buckets and nothing else. Each carries a policy that lets anyone list and
read it; one is closed by its own `RestrictPublicBuckets`, the other only by the account's. AWS
referees twice: `GetBucketPolicyStatus` calls both policies public, and an anonymous request to each
gets `403 AccessDenied`. The engine agreed on both. Told nothing of the account's setting - what every
version before 1.32.0 saw, since none read it - it calls the second bucket open: a false positive on
every account that blocks public access account-wide. No stranger gets in at any point: each policy is
put only once a setting already closes it, and the lab runs only where AWS says that the account has
no setting of its own, so it never loosens one. The setting it makes closes every other public bucket of
the account too, for the few minutes until the lab deletes it.

`make reachability-lab-aws` asks one question of the network. It starts two small instances behind one
security group open to the internet, both with a public address, in two subnets that differ only in
their route table: one has a route to the internet gateway, the other has none. The engine reads the
account, and must call the first exposed and the second not, for want of that route. The referee here is
AWS's documented routing, not an answer from AWS, so the lab writes no record. Nothing listens on the
open port, the instances live for a few minutes, and the lab tears itself down.

### Terraform plans, refereed after apply

The merge gate judges a Terraform plan before it is applied; `make terraform-lab-aws` applies it
afterwards and asks AWS what happened. It applies one stack - a t3.micro with a public address in a
subnet routed to an internet gateway, behind a network ACL, serving an empty directory on port 8080,
its role allowed to attach a policy to itself - and then five plans against it, each judged by the
gate twice, alone and with the account read as a `SecurityAudit`-only role, before it is applied. The
referee is a TCP connection from the internet to port 8080 once the plan is in, and IAM's policy
simulator for the role the routes end at.

On the first run, on the code that became 1.35.0, all six checks agreed. Opening 8080 in the instance's
group was blocked, and the internet then reached it. A network ACL denying 8080, the group still open,
passed, and the internet did not. A plan deleting that deny was blocked, and reached - the case that,
in a configuration that writes its ACL entries as rule resources, the ACL's own attribute in the plan
still shows the deny for; found while the lab was being built, and fixed before it ran. A plan that
changed nothing passed. And a rule a second configuration added to a group the instance shares - a
plan with no instance in it at all - was `unknown` alone, as it should be, blocked with the account
read, and the internet reached the instance. The lab costs a few cents: the instance and its address
for the ten or so minutes it is up. Terraform's state is kept outside the repository, so
`--teardown` destroys a lab left up.

### Kubernetes attacks, refereed by KubeHound's test cluster

`make kubehound-lab` puts the Kubernetes collector to a benchmark someone else built: the
test cluster [KubeHound](https://github.com/DataDog/KubeHound) checks its own attack graph
against. Its 24 attack manifests - container escapes, host mounts, RBAC escalation, role
binding, including cases built to fail - go onto a `kind` cluster whose node is cordoned
first, so no attack pod ever runs: the collector reads specs, not processes. The dump is
compacted into `backend/testdata/kubehound/cluster.json`, and
`internal/ingestion/k8s/kubehound_test.go` grades it case by case against KubeHound's own
answer, in CI on every change. Free, local, about a minute.

Its first run found four misses and five false alarms. `create` on `pods/exec` and `patch`
on pods were not counted as escalation, and are now. `bind` was counted on its own, so every
one of KubeHound's role-binding cases built to fail was reported as an escalation: a Role
granting `create` on clusterrolebindings, which a Role cannot grant, or a ClusterRoleBinding
pointed at a Role, which it cannot name. `bind` now counts only beside a binding its holder
can create that names a role it may bind, at a scope where both hold. What stays wrong is
recorded, not hidden: the engine draws a pod as one node, so containers sharing a process
namespace cannot reach each other in the graph (two of KubeHound's cases).

### The labs' record, on the Accuracy page

Five of these labs - boundary, entry points, public access, Terraform and KubeHound - end by writing
what they found: every question put to the referee, where the answer came from, what the referee
said, what the engine said, and whether they agree - with the date, the place it ran and the engine
version (`git describe`) of the run. `make redteam-aws` and the reachability lab print their answers
and keep no record. The records live in
`backend/internal/labrecord/records/`, one per lab, written by `scripts/lab-record.py`, and are built
into the binary: the dashboard's Accuracy page shows them under *Checked against AWS*, or under the
benchmark that settled them (*Checked against KubeHound*), and the GraphQL field `labRuns` returns
them, each with its `authority`. So every instance shows how its engine's rules were checked,
disagreements included - a record with one is still a record. Every instance shows the same records:
they come from the project's own lab account, not from yours, and each names the engine version it
was run with, which can be older than the instance's own. A lab that is run on code with uncommitted
changes prints its answers and writes no record, because nobody else could build that engine.

Only the checks AWS answered go into a record: S3's judgement of a policy, the answer a stranger's
request gets, IAM's policy simulator. The checks the entry-points lab makes against its own
construction - which ports a service exposes, which route a load balancer draws - stay in its output
and out of the record. Nor does a record say anything about a route as a whole: it settles the facts
a route's steps rest on, and whether a whole route can be walked is the calibration's question, above.
A record never carries an account ID: the script replaces any twelve-digit number, and the binary
refuses to load a record that still holds one.

The engine treats an `Allow` as unconditional - `Condition` is documented as deliberately out of scope, so
detection errs toward over-reporting. That means it claims escalations that in reality only apply under
`aws:SourceIp`, or with MFA present.

A `Deny` under a condition is the mirror case, and until 1.28.3 the engine got it wrong: it applied the
`Deny` as if it always held, and so missed an escalation that is real whenever the condition is not met.
It now does not apply it, and reports what it might block at `0.5`, marked `deny_condition_unevaluated` -
unverified, the same way an unreadable permissions boundary is. `redteam -compare` grades such a claim
`unsettled (conditional)` when AWS refuses it, because AWS answered for one request context: with a
`BoolIfExists` condition and no MFA key supplied, the `Deny` applies, which is the case the engine already
named. (In the same release an `Allow` written with `NotAction` - "everything except…" - started being
read at all; before, it granted nothing, and every escalation in it was missed.)

An escalation that the policy allows on some resources only is reported at `0.5`, and *Unverified* too:
nothing in the policy says whether one of those resources is privileged.

Asking AWS about one is subtler than it looks, and getting it wrong quietly corrupts the calibration set.
Measured against the real API, a grant carrying an unevaluated `Condition` comes back as:

```
decision: implicitDeny        MissingContextValues: ["aws:MultiFactorAuthPresent"]
```

Read the decision alone and that is a refutation. It is not: AWS is saying *"a Condition applies and you
gave me no value for it"*. Whether the claim is actually refuted depends on the attacker - an
`aws:SourceIp` restriction the attacker matches from inside the VPC leaves the escalation entirely real,
while MFA on a machine identity never holds. The oracle cannot know which, so it reports these
**unsettled** and names the keys, and they stay out of the dataset.

One key asks nothing of the attacker. `iam:PassedToService` says which service a role is passed to, and
AWS's own policies grant `iam:PassRole` under it (`AWSLambda_FullAccess`, for one). The technique decides
its value: `iam:PassRole` with `lambda:CreateFunction` passes the role to Lambda. So where this key is
missing, the oracle asks again about each technique that has everything else it needs, with the service it
uses, and the answer is a yes or a no. In the China regions the services have other names, and there it
stays unsettled.

Two further details, both established by probing the live API rather than assumed:

- **The keys cannot be attributed to a particular permission.** AWS reports `MissingContextValues` on
  *every* action in the simulation, including actions the policies never grant - so "not granted at all"
  and "granted under a condition" are indistinguishable from a context-free simulation. The evidence
  therefore names the keys and stops there, rather than guessing which escalation was gated.
- **A genuine permit is not lost to the caution.** An unconditional grant still comes back `allowed` with
  no missing context even when other statements on the same principal carry conditions, so a real
  escalation is still confirmed.

### Resource scope: what an unscoped question can and cannot refute

The same trap appears one layer down. A simulation that names no resource is evaluated by AWS against `*`,
so it asks an **account-wide** question. Measured on the real API, a grant confined to a single user:

```
simulated with no resource        -> implicitDeny
simulated on the granted ARN      -> allowed
simulated on a different ARN      -> implicitDeny
```

The first line is indistinguishable from holding no grant at all - and the engine *does* surface such
grants, scored down as `resource_scoped`. So a plain denial refutes the account-wide claim only; treating
it as "this principal cannot escalate" would fail the engine for a narrower question than it answered.

Three things follow, all of them in the code:

- The output says so below its totals: *"AWS's "no privesc" is about permissions held account-wide. One
  granted on named resources only … does not show"*. The command that asks about one follows.
- `perspectivegraph redteam -principal <arn> -resource <resource-arn>` settles a scoped claim by naming
  the resource the grant covers.
- `-compare` reports a principal whose engine claim is `resource_scoped` as **unsettled** rather than a
  disagreement, since the two sides are not answering the same question. To settle it, run again
  with `-resource` and without `-compare`, which takes none.

The engine's policy reader records only *whether* a grant was account-wide, not which resources it names,
so the oracle cannot discover the scoped resource on its own - you supply it. That is a deliberate line:
having the oracle parse policies to find its own answer is how a supposedly independent check quietly
becomes a second opinion from the same source.

## Validated against reality (precision & recall)

A modeled attack path is a hypothesis until something walks it. PerspectiveGraph
takes the verdict back in: a **red-team or BAS platform** (Caldera, AttackIQ,
SafeBreach, Cymulate…) - or a human - records whether a path is **confirmed**
(exploitable end-to-end), **refuted** (a false positive - tested, not
traversable), **partial**, or **missed** (a real path the engine *didn't*
surface). From those verdicts it computes the trust metric a security tool
otherwise hand-waves:

```
precision = confirmed / (confirmed + refuted)   # of surfaced+tested paths, how many were real
recall    = confirmed / (confirmed + missed)     # of real paths, how many we surfaced
```

A BAS run, or a person, posts the result (as an `admin`, when auth is on). A field that the request does
not have is refused, and the answer lists those it has. The metrics over the tested subset are at the
same address:

```bash
export API_URL=http://localhost:8080
curl -s -X POST "$API_URL/validations" -H 'Content-Type: application/json' -d '{
  "pathId":"ap-1a2b-3c4d","outcome":"confirmed","source":"caldera","evidence":"atomic T1190"}'
curl -s "$API_URL/validations" | jq .metrics
```

What these figures count:

- **Each route once**, with the outcome of its latest test, whoever made it: a BAS tool that runs
  every week does not make the sample larger. Earlier outcomes stay: the last one of each `source`,
  every report of a missed route, and with `GOVERNANCE_BACKEND=postgres` every run.
  `GET /validations` lists them with `"replaced": true`, and no figure counts them. When you delete a
  verdict, the newest one left on that route counts again: on PostgreSQL, delete all the runs of a
  test to take it back. A route that was walked in part is in `tested`, and in neither ratio.
- **The asset, where that is what was tested.** Send `"scope": "target"` for a test that says that
  the asset was reached, or was not, by whatever route. `pathId` then only says which asset, also when
  that route is closed by now. It is one more test in these figures, and is graded apart, as
  `calibration.target`. The route gets no verdict from it and keeps its band. When no listed route
  reaches the asset any more, the verdict is counted apart (`metrics.unlisted`). An asset counts once,
  whichever of its routes the tests name: the verdict keeps the asset's id (`asset_id`). If the route
  was closed before its first test, the id is not known, and the verdict counts by its route.
- **A missed route once** for each source and `route` text, so the same report can be imported
  again. Two missed routes need two texts. Each import leaves an entry, and the route counts until
  you delete them all (`DELETE /validations/<id>`), even when the engine lists the route later.
- **A route that was walked and closed since**, against the score that it had. Testers often report
  after the fix. A test of a closed route that does not get through says that the fix holds, and
  nothing about the engine, so a route that was walked, fixed and tested again stays proven here.
  That can make these figures a little better than they are: a wrong route that goes before its test
  comes in is not counted as wrong.
- **Not a route that the engine never listed**, such as a mistyped id. It had predicted nothing there.
  Such a verdict is counted apart, in `metrics.unlisted`, as is the test of a fix, and the answer to
  the request says so in a `warning`. Only when an engine has no other tests are its figures made of
  these (`unlisted_counted` is `true`). They then show how the report works, and say nothing about the
  engine. Verdicts recorded before 1.45.0 do not say which they are, and all count.
- **Not the [KEV forecasts](#kev-holdout-a-calibration-dataset-that-builds-itself-optional)**: they
  tested no route.

It's deliberately **not** a global precision/recall claim (that needs exhaustive
ground truth) - it's "here's the evidence on what was actually tested", which is
how trust is earned. The dashboard's **Accuracy** page leads with the verdict and what it means
for how to read a score, then lists every recorded outcome - which route, who tested it, when -
with the statistics (reliability diagram, error scores, ranking quality, diagnosis) closed
underneath; each tested path shows **Proven by** / **Refuted by** the source that tested it.
An outcome keeps the names of its route, so the list still names one that was fixed since.
Before the first outcome it gives no verdict and shows the half of every calibration point that
already exists: each open route's predicted probability with its 90% interval, on the 0-100% scale
the reliability diagram will use. It marks one route per score band, the one with the widest
interval, as **test first**. That is where an outcome moves the estimate most, and spreading the
first tests across bands keeps the sample from checking only the engine's confident predictions.
A suppressed route is in neither. With more than 100 open routes, the page looks at the first 100 of
the list, and says so. Then the low bands can be empty: their routes are further down. **Show 100
more**, at the end of the list in *Attack paths*, loads the next ones for this page too.
What the detection stack caught is on **Today**, since it is a fact about the estate rather
than about the scores. Set `VALIDATIONS_PATH` to persist. `make seed-validation` records synthetic verdicts on part of the live paths the
way a BAS run would: about 40% of them plus every one a runtime alert fired on, each confirmed
with probability equal to its score - so some likely routes fail and some unlikely ones work.
Those verdicts demonstrate the instrument; they are not evidence about the engine.

### Calibration: does the score mean anything? (the demo→production gate)

precision/recall tell you whether a *surfaced* path was real. Calibration asks the
harder, production question: does the **number** mean anything - do paths scored
~0.8 actually confirm ~80% of the time? Each verdict is captured **with the model's
predicted score at test time**, turning
the verdict log into a calibration dataset. The engine takes that score from its own analysis,
whatever the request says. Only a verdict on a route it does not list can bring a prediction with
it, and that one is [counted apart](#validated-against-reality-precision--recall). From the dataset
the engine reports the scoring
rules a forecaster is judged by:

```
Brier = mean (p - y)²                          # sharpness+calibration, lower better
ECE   = Σ (nₖ/N)·|meanPredₖ - obsRateₖ|         # binned calibration gap, lower better
```

plus a **reliability diagram** (predicted vs observed per bucket; points on the
diagonal are perfectly calibrated), an honest **verdict** (well-calibrated /
calibrated-on-average / overconfident / underconfident), and an **advisory rescale**
(`observed/predicted` - surfaced, *not* silently applied, since rescaling on a thin sample
is fitting noise).

The verdict needs **both** the mean and the bins before it says well-calibrated:

| verdict | mean gap | ECE | what it licenses |
|---|---|---|---|
| `overconfident` / `underconfident` | > 0.1 | - | the scores run hot / cold on average |
| `calibrated-on-average` | ≤ 0.1 | > 0.1 | only the average: no individual score may be read as a probability |
| `well-calibrated` | ≤ 0.1 | ≤ 0.1 | "when it says 70%, roughly 70% happens" |

The middle row exists because the mean alone cannot carry the last one. A score whose
outcomes do not depend on it at all can still predict the base rate on average - the
`low-resolution` self-test scenario has a mean gap of −0.006 and an ECE of 0.21 - and it
used to be labelled well-calibrated, which the Accuracy page (then called Trust) read aloud as "70% means
70%". It is also what too few samples per bucket honestly produce: ECE is noisy on small
data, so a per-score claim the data cannot support is withheld. The verdict describes the
pooled population; a miscalibration that differs by evidence basis can still hide inside a
well-calibrated pool, which is what the per-basis diagnosis is for.

```bash
curl -s "$API_URL/validations" | jq .calibration
```

The same in GraphQL:

```graphql
{ calibration { samples brier ece verdict bins { low meanPredicted observedRate } } }
```

This is the artifact that lets an operator stand behind "55%" as a *probability*,
not a vibe - the line between a demo and a risk tool you can put in front of an
auditor. The dashboard shows it on the **Accuracy** page, the figures under *Calibration
details*.

#### Discrimination: does the *order* mean anything?

Calibration grades the number; it says nothing about whether the dangerous paths sit
above the harmless ones - and that order is what an operator works through. A score can
be perfectly calibrated and separate nothing, or order paths sharply while every number
it prints is wrong. So each calibration track also reports **AUC**: the probability that a
confirmed path outranks a refuted one, ties counted half.

```
AUC = P( score(confirmed) > score(refuted) ) + ½·P(tie)   # 0.5 = coin, 1 = perfect, <0.5 = inverted
```

It is graded twice on the path track: for **S(P)** (`discrimination`) and for **Priority**
(`priorityDiscrimination`) - the triage order itself, which is not a probability, so
nothing above could grade it. That is why every verdict now also records the path's
Priority *at verdict time*, captured server-side exactly like the score. A verdict
recorded before this existed, or against a path that was no longer live, carries none,
and simply does not count toward the triage-order grade.

A runtime alert on the route is left out of that Priority, and of the evidence basis kept with the
verdict. A test that works can set the sensor off, and the alert puts the route into P1 before
anybody records the result: the order would then be graded on the answer. The engine cannot tell
such an alert from one that was there before the test, so it leaves out both.

- `Partial` verdicts are **excluded** - half credit is not a class to a ranking comparison.
- Each result carries an approximate **95% interval** (Hanley-McNeil). Perfect separation on
  a small sample would otherwise report zero width, so the error is evaluated at a
  half-count shrunk AUC; the published AUC is never shrunk.
- The **verdict** - `discriminates` / `indistinguishable-from-chance` / `inverted` - is
  withheld (`insufficient-data`) below **ten of each class**; the AUC is still shown.
- A modest `priorityDiscrimination` is partly by design: Priority also weighs target
  sensitivity and blast radius, so a refuted path to a crown jewel ranking high is the
  order doing its job.

```graphql
{ calibration { discrimination { auc aucLow aucHigh verdict positives negatives }
                priorityDiscrimination { auc aucLow aucHigh verdict } } }
```

`make calibration-selftest` shows the two claims coming apart on synthetic verdicts: its
`overconfident` scenario is badly miscalibrated yet orders paths better than any other,
while `low-resolution` cannot be told apart from a coin. Those verdicts are generated,
so they prove the instrument, not the engine. The dashboard shows both orders under the
reliability diagram as **Score order** and **Triage order**.

#### Calibration diagnostics: "and therefore what should we build?"

Knowing you're miscalibrated isn't enough - you need to know *why*, so you don't
build the wrong fix. The report adds three diagnostic lenses over the same verdicts
and folds them into one **diagnosis**:

- **Recalibration** - a **cross-validated** isotonic (monotone) fit gives
  `brierRecalibrated`, the Brier a pure rescale can reach *out-of-sample* (k-fold, so it
  doesn't overfit exactly when data is thin - the real-world case). If it's good, you
  just apply the published `recalibrationMap` (raw → calibrated), which gives a score one value,
  whichever of its routes was tested first; the engine never
  silently rewrites scores. A `brierRecalibrated` that stays high means the model lacks
  *resolution* (can't separate real from fake) - the line past which a rescale can't help.
- **Segments** - calibration split by path structure (`correlated-hops` vs
  `independent`, `long` vs `short`). Residual error that concentrates on correlated or
  long paths is *structural* - the independence assumption - and points at a
  correlation-aware model (**#6**, Bayesian Attack Graph).
- **Detection** - of reachable (confirmed) paths an operator can report `detected`
  (caught/blocked). A high catch rate on high-score paths means the score over-predicts
  *undetected* compromise - the signal for a detection axis (**#7**, `P(reach ∧ ¬detect)`).

So the gate is honest and self-directing: `recalibrate-first` (apply the map) /
`structural (#6)` / `detection-axis (#7)` / `per-basis (P1)` / `low-resolution` /
`inverted-order` - you build #6 or #7 only when the evidence on real verdicts says the
simpler fixes won't do. `per-basis (P1)` means that the scores are off by another amount for each
kind of evidence, so that `recalibrationByBasis` repairs what one curve cannot. It is said from 30
outcomes on, and quotes the Brier of both, each measured on outcomes it was not fitted to: with
fewer, kinds of evidence that make no difference look as if they did.

Whatever the diagnosis says about the *ranking* is read from
[discrimination](#discrimination-does-the-order-mean-anything), never inferred from the
lenses above, which measure the numbers:

| Score order verdict | What the diagnosis may say about order |
|---|---|
| `discriminates` | "the ranking is sound", with the AUC and its interval beside it - so a weak order that still beats chance is visible as one |
| `indistinguishable-from-chance` | `low-resolution`: the order cannot be told apart from chance, so no rescale can help |
| `inverted` | `inverted-order`: refuted paths outrank confirmed ones; first suspect verdicts recorded with confirmed and refuted swapped |
| `insufficient-data` | nothing: `recalibrate-first` says the rescale is indicated and the ranking is not yet graded |

A coin-flip or backwards order is settled before the structural (#6) branch - a
correlation-aware model on evidence that orders nothing is complexity without a
foundation - but after detection (#7) and per-basis, which carry their own evidence:
pooling bases that run hot and cold can flatten an order the per-basis map restores.

The sentence under the headline of the **Accuracy** page follows the same rule. It says what the
outcomes say about the order, apart from what they say about the scores, and until ten routes are
confirmed and ten refuted it says that the order has not been graded yet.

If the diagnosis ever points at #6, `make and-probe` (the `andprobe` decision tool)
answers the question that actually decides a Bayesian Attack Graph: does your
environment have real **AND semantics** (a compromise needing several distinct
prerequisites at once) or pure OR-reachability the Monte Carlo already models? It
counts the critical-path nodes whose incoming edges span multiple prerequisite
categories - an *upper-bound heuristic* (a plain graph can't tell AND from OR; that's
what a BAG adds), so it names candidates for your `refuted` verdicts to confirm. Near
zero means #6 is a no-op - fix `p(e)` instead. (`--all-nodes` inspects the whole
topology, not just attack-path nodes.)

AND-semantics is a property of **topology**, not of CVEs - so feed it *real* topology:
`make ingest-k8s` snapshots your current `kubectl` context
(`Ingress/Service/Pod/SA/RBAC → exposure + privilege-escalation + container-escape`
edges - the collector takes native `kubectl get ... -o json`) and ingests it. Point
`kubectl` at a local **kind + kubernetes-goat** cluster for a deliberately-vulnerable
one, then `make and-probe` reads the AND-signal off real cluster structure. (A
locked-down cluster - e.g. a default Docker Desktop k8s - yields zero AND candidates,
which is itself the answer: no #6 needed.)

Run as a **program, not a snapshot**: set `VALIDATIONS_PATH` so verdicts survive
restarts (the report flags an `in-memory` dataset otherwise), and watch the
`calibrationTrend` (Brier/ECE/sample-count, at most one point a minute) to see the evidence
accumulate and the scores improve over time: the Accuracy page draws its Brier score
under *Calibration details*.

```bash
curl -s "$API_URL/validations" | jq '.calibration | {verdict, brier_recalibrated, diagnosis, segments, detection}'
```

For the detection axis, record whether a confirmed attempt was caught:

```bash
curl -s -X POST "$API_URL/validations" -H 'Content-Type: application/json' -d '{
  "pathId":"ap-1a2b-3c4d","outcome":"confirmed","source":"caldera","detected":true}'
```

#### Self-test without real infrastructure

You don't need a deliberately-vulnerable environment to *exercise and test the
instrument itself*. `make calibration-selftest SCENARIO=...` (the `genverdicts -local`
subcommand) draws verdicts from a **known reality you control**, grades them with the
engine's own code and prints the diagnosis, which has to name the right cause - exactly
how you'd integration-test a calibration system. It needs no stack, and leaves a running
one alone. It validates the *instrument*, never the engine's scores against the real
world (that still needs real verdicts):

```bash
make calibration-selftest SCENARIO=overconfident
```

| `SCENARIO` | The diagnosis has to name |
|---|---|
| `overconfident`, `underconfident` | recalibrate-first |
| `correlated` | structural (#6) |
| `low-resolution` | low-resolution |
| `detection` | detection-axis (#7) |
| `per-basis` | per-basis recalibration (P1) |
| `calibrated` | calibrated, with nothing to correct |

Each scenario injects a specific flaw (reality harder than predicted, correlated
hops, no resolution, heavy detection) and the gate must name it, which proves that the
diagnostics distinguish #6 from #7.

To see a scenario on the dashboard, post it to an engine that is there for the purpose,
such as the one `make demo` starts: `perspectivegraph genverdicts -scenario correlated`
sends the verdicts to `-api` (`http://localhost:8080` unless you name another). Posted
verdicts count in that engine's report, so the command stops, and changes nothing, when it
finds verdicts there that came from anywhere else. `-reset` first deletes what earlier runs
posted; with `-count 0` it deletes only that and posts none, also beside other verdicts.
`-reset-all` first deletes every verdict of the tenant, a red team's included.
Synthetic verdicts bring their own predictions, for routes that no engine lists. So the report
they make is about themselves, and says so: in the diagnosis, and above the verdict on the
**Accuracy** page.

The same scenarios run as a deterministic **in-process CI test**
(`TestCalibrationScenarioDiagnosesEndToEnd`), so a regression in the gate logic fails
the build instead of surfacing months later on real data.

#### The on-ramp to *real* verdicts (the BAS bridge)

When you're ready to leave synthetic data, point the engine at a **deliberately
vulnerable target** (CloudGoat via the AWS connector, a local OWASP Juice Shop, a
manual pentest) - all authorized, your-own/sandbox infrastructure - and feed the
results back with zero custom integration. `make import-verdicts FILE=report.json`
(the `importverdicts` subcommand) reads a **tool-agnostic** attack report and matches
each finding to a path by its target (sensitive-asset name) and optional entry, so a
tester reports *"I confirmed a path to account-admin"* without knowing internal ids:

```jsonc
{ "source": "pacu", "findings": [
  { "target": "account-admin", "from": "public-deployer", "outcome": "confirmed",
    "detected": false, "evidence": "iam privesc via CreatePolicyVersion" },
  { "target": "cluster-admin (effective)", "from": "metrics-lb", "outcome": "refuted",
    "evidence": "SG blocks egress" },
  { "route": "s3-public -> export", "outcome": "missed", "evidence": "not modeled" } ]}
```

A part of a name is enough, in upper or lower case: `account-admin` finds `account-admin (effective)`.
Only a `refuted` finding needs more, see below. Where a name is exactly the one you give, that is the
one meant. A finding can be about a route that the engine lists, or about a closed one that the same
`source` has tested before. If a machine on the way was replaced under its old name, it is the same route.

The findings of a report are judged together, in whatever order they come. What one says of a `pathId`
goes before what others say by name. When several routes match a name:

- A `confirmed` finding goes to a listed one: to the one that this source tested before, or else to the
  one with the highest priority. A route that another finding says something else about comes last. If
  that finding gives its `pathId`, the route is left out.
- A `partial` one goes there too, but it takes no success back. If this source got to the end of one of
  them, now or before, the finding goes to one that it walked in part, or to no route. The same goes if
  the report refutes all of them.
- A `refuted` one takes the priority away from its route, so it is not filed by guess. It goes to the
  one that this source tested before, if that is closed by now, or if the last test did not get through
  either. So a report that comes every week says whether a fix holds, and the next route to the same
  asset keeps its priority. Where that leaves none, or several, the finding goes to no route.

Two more rules keep a `refuted` finding off a route that nobody tried, or that works:

- It needs the whole name of the asset, and of the entry if you give one. A part is enough only for a
  closed route that this source has tested before.
- It is not filed on a route that another finding of the same report got through on. The same goes for
  an asset (`"scope": "target"`) that the report reached, and for the route there if the engine lists
  only one. To refute that route all the same, give its `pathId`.

Give the entry (`from`) wherever you can. A `refuted` finding that names the asset alone goes to the only
route there that is listed. If you tried another one, which was closed before your first test, the engine
cannot know. The answer says so.

The command says why a finding goes to no route, and lists the routes to choose from. Add the whole
name, the entry (`from`) or the `pathId`, and import the report again: each test counts once. For every
other finding it prints where it was filed, and why.

Just after a start the engine has listed nothing yet. It then refuses verdicts on routes (503), rather
than record them as ones it had not predicted. A report is refused too while the earlier verdicts
cannot be read, and a verdict on a closed route while the history cannot. Send them again a minute
later.

That's the whole loop closed on reality: **vulnerable target → ingest (AWS connector
`fixtures`/`sdk`, or a scanner) → live paths → BAS → `import-verdicts` → calibration**.
Set `VALIDATIONS_PATH` so the verdicts persist across a real engagement, and the
diagnosis - now on real data - decides whether #6/#7 are actually warranted.

**Zero-cost, real, in ~15 minutes (Trivy → log4shell).** No cloud spend, no AWS
account - just a genuinely exploitable local target. `make ingest-real IMAGE=<img>`
(the `ingestreal` subcommand) scans a vulnerable image with **Trivy** (real CVEs,
real CVSS; real KEV/EPSS with `THREATINTEL=on`) and wires the minimal topology so the
CVE sits *on* an internet → sensitive-asset path. Here the target is vulhub's log4shell. It is made to
be broken into, so start it only on a network you trust:

```bash
git clone https://github.com/vulhub/vulhub
LAB=vulhub/log4j/CVE-2021-44228/docker-compose.yml
docker compose -f "$LAB" up -d
make ingest-real IMAGE="$(docker compose -f "$LAB" config --images)"
```

The route is `internet-lb` → the image → `log4j-core` → `CVE-2021-44228` → `secrets-vault`. Exploit the
running target for real, write what came of it in a report -
`{"target":"secrets-vault","outcome":"confirmed"}` is one finding - and record the verdict:

```bash
make import-verdicts FILE=my-report.json
```

The CVE, its severity and its KEV/EPSS are **real** (only the deployment topology is
modeled - use the `k8s` collector on a local cluster to make that real too). Now the
score rests on a CVE you can actually exploit, so the verdict calibrates the real thing.

**One command that runs the whole loop: `make validate-harness`.** It brings up a
genuinely-exploitable log4shell app, lets the engine surface the path, then *actually
exploits the live app* and takes the verdict from an **independent oracle** - did the
app make the JNDI callback? A callback ⇒ `confirmed`, none (patched / not
vulnerable) ⇒ `refuted` - so the outcome is real, not something you asserted (which is
why building your own vulnerable app is the wrong move: the verdict has to come from an
exploit that succeeds or fails on its own, and calibration needs the honest `refuted`
verdicts too). It is `refuted` only when a callback could have been heard: a connection from the
target's own network has to arrive first, and the app has to answer the request. When a firewall on
your machine stops that connection, or the app has died, the script says `nothing measured` and
records nothing. Repeatable; override `TARGET_IMAGE=…` to point at a patched build (to
harvest `refuted`) or another target. The app runs the code of whoever reaches it, so the
script publishes it on `127.0.0.1` only, and removes it at the end.
`scripts/validate-harness.sh`; needs docker + the stack up.

**Real topology, not modelled: `make validate-harness-k8s`.** The log4shell harness
models the path (hardcoded edge probabilities); this one goes further. It stands up a
`kind` cluster with two misconfigured RBAC scenarios and lets the **k8s collector
discover** the topology, so the attack-path *score* is the engine's real output, then
exploits each path and takes the verdict from the Kubernetes API server's own RBAC
decision: a ServiceAccount with cluster-wide `secrets/read` reads a secret it shouldn't
(HTTP 200 ⇒ `confirmed`), while one with `create` and `bind` on clusterrolebindings, and
no `bind` on any ClusterRole, tries to bind itself to cluster-admin and is blocked by
Kubernetes' anti-privilege-escalation (HTTP 403). That was a real **false positive** - the
collector counted the `bind` verb on its own - and it is closed: `bind` now needs a binding
its holder can create that names a role it may bind. The harness now checks it stays
closed, and records `refuted` if the engine ever reports that path again. `SUFFIX=<x>` makes distinct samples so a loop accumulates volume; `DELETE_CLUSTER=1`
tears the cluster down. `scripts/validate-harness-k8s.sh`; needs `kind`.

**First contact with a real cloud account: `make validate-aws`.** The two harnesses above
run on synthetic topology; this points the **live AWS connector** at a real read-only
account (`describe-*` only, never a write) and prints what it discovered - the
internet-exposed seeds *and* the SG-open instances the route/NACL layer **suppressed**,
each naming why (private subnet via a NAT / transit gateway / egress-only IGW, or a NACL
that denies the internet). Eyeballing "exposed should be genuinely reachable, suppressed
genuinely private" is the honest test of reachability precision on data you didn't design.
Credentials come from the standard AWS chain; `AWS_REGION=<region>` is required,
`ROLE_ARN=<arn>` assumes a cross-account read-only role first (the "customer grants you a
role" model), and `INGEST_URL=<url>` also pushes the discovered events into a running
stack for full attack-path scoring. A stack that checks signatures needs the push signed:
have its `INGEST_HMAC_SECRET`, or `INGEST_HMAC_SECRET_FILE`, in the environment. Read-only
grant: the AWS-managed **SecurityAudit**
policy (covers `ec2:Describe*`, `iam:GetAccountAuthorizationDetails`, and the
`iam:GetPolicy`/`iam:GetPolicyVersion` used to resolve permissions boundaries).
`scripts/validate-aws-readonly.sh`; the same thing standalone is
`perspectivegraph awscollect -region <r> [-role <arn>] [-json] [-ingest <url>]`. It stops after
90 seconds; `-timeout 5m` gives a large account more time. Where each tenant signs with a secret
of its own, let the `ingest` command name the tenant, with that tenant's secret in the environment:

```bash
perspectivegraph awscollect -region eu-west-1 -json |
  perspectivegraph ingest -tenant payments -url http://localhost:8081 events -
```

**Persistence is on by default in `docker compose`.** The stack mounts a
`perspective-govdata` volume (its ownership fixed by a one-shot `gov-init` so the
non-root, read-only-rootfs backend can write it) and defaults `VALIDATIONS_PATH` into it,
so a calibration program's verdicts accumulate across restarts.

## KEV holdout: a calibration dataset that builds itself (optional)

Calibration normally needs verdicts, and verdicts normally need a red team. Most
installations have neither, so the Accuracy page reads *"insufficient data"* forever. The
KEV holdout fills part of that gap from public feeds alone.

The obvious version of this idea does not work, and it is worth being precise about why.
The engine derives a CVE hop's probability *from* KEV and EPSS: a CVE in KEV is assigned
0.95 by that very formula. Grading today's score against today's KEV membership would
therefore score the formula against its own input and report an excellent Brier that
means nothing.

The holdout breaks the circle with **time**:

1. Each pass **seals** a forecast for every CVE in the graph that is *not yet* in KEV,
   recording what the engine predicted from that day's evidence.
2. One window later (30 days by default - what EPSS itself forecasts over) the forecast
   is **graded** against an event that had not happened when it was sealed: did this CVE
   enter KEV in the meantime? The day CISA added it decides, so a pass that comes late gives
   the same grade. A pass that cannot read KEV seals and grades nothing: the forecasts wait.

That is a genuine out-of-sample prediction, and it is the construction FIRST uses to
evaluate EPSS. A CVE already in KEV is never sealed - there is no forecast left to make,
and sealing it is exactly how the circularity would return.

```bash
THREATINTEL=on KEV_HOLDOUT=on KEV_HOLDOUT_PATH=/var/lib/pg/holdout.json make run-backend
```

Two things to expect, both structural:

- **Nothing appears for a window.** A forecast must be sealed before its outcome exists,
  so the dataset cannot be built retroactively. The forecasts wait in the database under
  `GOVERNANCE_BACKEND=postgres`, otherwise in `KEV_HOLDOUT_PATH`. With neither they live in
  memory and never mature at all, because a 30-day window outlives most uptimes; the
  backend warns.
- **The level will look pessimistic, and that is not the engine being wrong.** The graded
  event (CISA confirms and catalogues the CVE) is *narrower* than the modelled one (an
  attacker traverses this hop). So this track publishes **no recommended scale and no
  diagnosis** - applying its offset to the engine would be fitting a different question.
  What survives the mismatch, and what the track is for, is **discrimination**: whether
  higher-scored CVEs really do turn out exploited more often than lower-scored ones.

It appears as its own section on the Accuracy page, which opens with what the forecasts say about
that order and its AUC, and as `calibration.edge` in GraphQL,
never merged into the headline verdict - the same separation the `path` and `target`
scopes already enforce, for the same reason.

The holdout reads each tenant's graph whole once a day to list its CVEs. With replicas, that
runs on the replica that analyses the tenant ([SCALE.md](../SCALE.md#scaling-out-replicas)),
not on each of them. A forecast graded twice at once, its tenant changing hands during a
pass, still files one verdict: one sample, not two.
