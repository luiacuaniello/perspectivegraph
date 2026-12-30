# Attack paths in the pull request

*Part of the [PerspectiveGraph manual](../MANUAL.md).* The merge gate - GitHub Action, CLI and Trivy plugin - and what a developer sees on the pull request.

## The wedge: attack paths in your pull request

This is the one to try first - everything else exists to make it accurate. A
finding only changes behavior if it reaches the person who can fix it, where they
already work, so PerspectiveGraph plugs straight into the PR:

- **A PR comment** on the change that sits on a critical path (the kill chain +
  the one-edge fixes).
- **A merge-gate status** - a GitHub commit status `perspectivegraph/attack-paths`
  that goes **red** when the change opens an internet→sensitive-asset path and **green**
  once it no longer does. Make it a *required* status check in branch protection
  and it **blocks the merge** - shift-left, not a comment you can scroll past.
  With `DASHBOARD_URL` set, its Details link opens that commit's page in the dashboard
  (`#verdict/<owner>/<repo>/<sha>`): whether the commit was analysed and when, the routes
  it opened or made likelier, and the ones that run through it but were there before it.
  The page also takes a repository and a commit by hand, at `#verdict`. Give it the whole SHA that
  the scan was sent with: the engine does not find a commit by its first digits.
- **Remediation-as-PR** - `POST /remediation/pr` (or the **Open fix PR** button on
  a path) branches off the default branch, commits the generated fix
  (NetworkPolicy / Terraform / a script), and opens a pull request. The fix
  arrives as something you *review and merge*, not copy-paste. Its text says which
  files are drafts. A merge alone closes nothing: a NetworkPolicy or a Terraform file
  has to be applied, and a script (`.sh`) has to be run.
  Ask again and you get the pull request that is open, as it is, or a new one if it was
  closed or an earlier try failed. Files that the default branch has already are left out.

One `GITHUB_TOKEN` drives all three (GitHub Enterprise via `GITHUB_API_URL`). Until it is
set, the comment and the status are written to the log instead. The same path context the analyzer already
carries (`repo_slug` / `pr_number` / `commit_sha`) is what routes each action to the
right PR and commit.

A fix pull request has no dry run. **Open fix PR** is grey, with the reason under it, and
`POST /remediation/pr` refuses, when

- there is no token, or `GITHUB_DRY_RUN=true`;
- nothing on the path was reported with a repository (`?slug=` at `/ingest`). What the connectors
  read from a live account or cluster has none;
- the repository is not in `REPO_ALLOWLIST` (below).

The file is under *Fix* all the same: copy it from there. In GraphQL the reason is
`attackPaths { fixPullRequest { repository blocked } }`.

**The comment and the status count what the merge gate counts** (below): the routes a change
opened or made likelier, not every route through an asset it touched. They run after the
report has landed, so the comparison is between analysis passes. A route between an entry and a
sensitive asset that is new, or likelier, since the previous pass belongs to the pull-request
commits on it that arrived in between - the previous pass is the estate the change found. A
route that was already there gets no comment and keeps the status out of it. When a change makes
a route red, the status says how many routes were already there, and the comment says whether
the change opened the route or made it likelier, with both figures. Every commit on a route is
judged, not only the first one found on it.

A route that appears through a commit's assets *after* it arrived belongs to the pull request
that arrived with it: a second request putting a load balancer in front of a rescanned image is
the second request's doing, not the rescan's. If no pull request arrived with it - the rest of a
report too large to land at once, a change made outside any pull request - it counts against
the commits already on it, and the status says "since this change arrived" rather than claiming
the change opened it.

With `GOVERNANCE_BACKEND=postgres` the replica that analyses the tenant saves this state in
the database after each pass that changed it, before it publishes the pass, and every other
replica loads it - when it starts, with each pass it serves, and before its first pass of a
tenant it takes over. A restart, a deploy or a replica added resumes it, each commit keeps
the estate it arrived against, and a commit that arrives while the engine is down is compared
with the last pass saved before it stopped. On the file backend it stays in memory. There a
restart loses it, and a commit already in the graph when the engine starts is judged by the
per-commit rule, as is every commit in the graph when the saved state cannot be read - which
never stops the engine from starting. The status says so ("in the graph before the engine was
watching"), as the gate does for a commit the engine already holds. `PR_ATTRIBUTION=commit`
(Helm `prAttribution: commit`) keeps the rule before 1.22: every route through the commit
counts.

**`REPO_ALLOWLIST` is required for any of it to write.** That routing context is a node
property, and node properties arrive on the ingest path - which every scanner holding
the shared HMAC key can reach. Without a bound, one planted node redirects a write to
any repository the token can reach, and a `success` commit status in a repository where
this check is *required* opens a merge gate rather than closing one. So the operator
names the destinations, as exact slugs or an owner wildcard:

```bash
REPO_ALLOWLIST=acme/payments-api,acme/*
```

Empty means every real write is refused (for the comment and the status, the dry run still logs
what it would do), and a
refusal is logged with the slug it declined.

Everything below - the connectors, topology discovery, scoring, runtime
confirmation, the dashboard - exists so that red check is *true*: a real, reachable
path, not noise.

### The merge gate: GitHub Action, CLI and Trivy plugin

**What counts against the change.** The gate applies this pull request's report to a copy of
the estate - through the same normalizer the ingest path runs - and compares the critical paths
of the copy with the estate's own. A route between an entry and a sensitive asset that did not
exist before is one the change **opens**; one that became likelier, it **worsens**. Those count.
A route that was there before does not, even when it runs through an asset the change touches -
the rescanned image, the re-rendered deployment - and the verdict reports how many there were
(`preexisting`) rather than hiding them. Nothing is written into the live graph.

Before 1.22 the gate counted every route through an asset stamped with the commit, and so
blocked a change for routes it did not cause: in the demo lab, nine where the change opened two.
That rule is still there, by name: `attribution: commit` (CLI `-attribution commit`). The gate
also falls back to it by itself - and says so - when it has no report to compare (poll-only), or
the engine predates the comparison. And when the engine *already* holds the commit (`persist` on
an earlier run, or another step posting the same scan to the webhook), the comparison cannot
tell its routes from older ones, so routes through it count per commit: conservative on purpose,
it can block a change the comparison would pass, never the reverse.

Under the per-commit rule the gate posts the report and then waits for a pass that read the
graph after the last of it was written. `prVerdict` dates each verdict by when its pass read
the graph (`analysedAt`), and answers `analysed` from that same pass, so a pass that was
already running when the report landed does not count: it saw the estate as it was before,
or only part of the report, and would have read as zero routes. The gate gets each pass as
soon as its paths are known, without waiting for the risk simulation that follows them.

When none of the change's assets can be reached from an attack seed at all, a clean verdict says
so. That is fine for a service that is not deployed; for one that is, the usual cause is a scan
naming the image differently from the workload that runs it.

**A suppressed route still counts.** The gate, the commit status and the verdict on a commit
do not look at [suppressions](working-the-findings.md#triage--suppression-close-the-false-positive-loop):
when you accept or dismiss a route that turned a check red, the check stays red. Otherwise
whoever may suppress a route could get a change past the gate.

**Local mode needs no deployment.** The runner reads your estate read-only, applies this pull
request's scan, and answers in-process with the same engine:

```yaml
- uses: luiacuaniello/perspectivegraph@v1
  with:
    mode: local
    aws-region: eu-west-1     # read-only; give the job an OIDC role with SecurityAudit
    report: trivy.json
    base-reports: |           # the scan of what runs now - the base branch
      trivy=trivy-base.json
```

`base-reports` is what makes the comparison fair. Without it the estate knows nothing of the
scanned image's findings, so every route through them counts as the change's - the same answer
the per-commit rule gives.

An estate is not optional, and that is the point: without one there are no attack paths, only
a flat list of findings - the thing this replaces. If you collect your estate on its own
schedule, pass `estate: estate.json` (what `perspectivegraph awscollect -json` writes) instead
of `aws-region`.

**Server mode points at a running engine**, which keeps the graph across pull requests, plus
triage, history and the dashboard. The comparison is an API call (`POST /gate/impact`, the same
query parameters as the ingest webhook, the report as the body), so it takes the API token:

```yaml
- uses: luiacuaniello/perspectivegraph@v1
  with:
    api: https://perspectivegraph.internal
    token: ${{ secrets.PG_API_TOKEN }}
    report: trivy.json
```

The baseline is the graph as it stands - what runs now, as your main-branch pipeline and
connectors last described it. To also record the pull request's scan in the live graph (the
engine's own PR comments and commit status are driven by what is ingested), add
`persist: true` with `ingest` and `hmac-secret`; the verdict is computed first, without it. A
proxy in front of the API must pass `/gate/` and let a report through, up to the 32 MiB the
backend accepts, as for `/ingest`. The bundled dashboard does, and so does the Helm ingress: it
raises the nginx-based controllers' 1 MiB default (`ingress.maxBodySize`, rendered as the
ingress-nginx and F5 NGINX annotations; one you set yourself wins). Any other proxy needs the
same.

Both modes run the same comparison (package `impact`), the same normalizer, the same pathfinder
and the same triage priority. Under `attribution: commit` they return the same per-commit
verdict - a test asserts they agree path-for-path on identical input.

The scan is not the only thing a pull request can send: a rendered manifest set
(`helm template`, `kustomize build`) as the report with `source: k8s` is compared the same way,
so a change that publishes a Service fails the check the same way a vulnerable dependency does -
and one that re-renders every manifest unchanged passes. That matters because manifests are how
most routes actually open.

If the estate holds more than one cluster, its dumps are sent with `?cluster=` (see
[onboarding](onboarding.md#kubernetes-topology-auto-discovered-exposure)), and the gate must name
the same cluster: `cluster: prod-eu` on the Action, `-cluster prod-eu` on the CLI. Kubernetes names
repeat across clusters, so the cluster is part of every object's identity; a manifest sent under
another name, or none, meets nothing in the estate and passes as clean. The Action stops with an
error when `cluster` is set and the gate binary is older than 1.28.0, rather than drop it.

**A Terraform plan is judged before anything is deployed.** Most routes into an AWS account
are opened by infrastructure code: a security group rule, a policy attachment, a bucket policy.
`source: terraform` reads the plan as `terraform show -json` writes it:

```yaml
- run: |
    terraform plan -out tfplan
    terraform show -json tfplan > plan.json
- uses: luiacuaniello/perspectivegraph@v1
  with:
    mode: local
    source: terraform
    report: plan.json
    aws-region: eu-west-1   # recommended: what the configuration does not manage
```

A plan carries the state it starts from and the state it would leave, so the gate compares the two
and needs no estate of its own; with `aws-region` or `estate` it also sees routes that run through
what the configuration does not manage - a role defined elsewhere, an image, a cluster. Server mode
takes plans too, the engine's graph joining the plan's starting state. The whole plan is judged,
whatever it was made for: with `-target`, what it leaves out is read as the state holds it, which is
how the apply leaves it. A plan Terraform stopped making on an error (`errored`) is refused, with an
error that says so: what it holds is not all it would do. More plans go in `reports`, one
`terraform=path` per line, and each is read by itself: what one names and only another holds counts
as outside it. Gate plans that build on each other one at a time, each made once the one before is
applied.

A security group, a subnet, a load balancer and an API serve whatever uses them, and a plan
describes only what its configuration manages. With `aws-region` the plan is laid over the account
as the live read describes it - security groups, instances, subnets, route tables, network ACLs,
load balancers and their targets, ECS services, API Gateway APIs - and the whole is judged as one: a
rule added to a group another configuration manages reaches the instances that use it, an instance
launched into an existing group meets that group's rules, a route given to an existing subnet opens
what sits in it, a listener added to an existing load balancer or a route added to an existing API
is as public as the load balancer or the API is. What the plan takes away of a group, a route table,
a network ACL, a load balancer or an API goes from the account's picture too, and what another
configuration put there stays; but a target, a target group or a listener rule of a load balancer
that goes on listening, a rule that lets in another group, or one of several open routes of an API
can still count when the same plan gives more to what it led to. A stage serves its API as last
deployed: a route the plan takes away, or puts behind an authorizer, stays open until the plan
deploys the API as well, or a stage deploys by itself, while one it opens counts at once. Without a
live read - the plan alone, an `estate` file, or server mode, none of which hold them - that is not
there to meet. What the plan opens of a group, subnet, route table, network ACL, load balancer, API
or VPC it did not create is then listed as outside the plan, and a run that finds no route is
`unknown` rather than clean.

**What a plan uses and does not hold can be listed, rather than read as closed or harmless.** An
instance can sit in a security group, or behind a route table, that another configuration manages;
the role it runs as, or a policy attached to that role, can be defined elsewhere. The plan names
each of these and does not say what is in it. So the gate judges the change a second time, with each
taken for the most it could be: a group that lets the internet in, a table that routes to it, a role
that holds the account. A route that opens only then is not one the gate found, so it never blocks;
nor is it one the gate can rule out, so what the route rests on is listed as outside the plan, and
the run is `unknown`. What the plan named before the change counts as open before it as well: a tag
added to an instance in somebody else's group lists nothing, while launching one there, moving one
to another such group, or giving the role it holds more, does. These are judged this way:

- the rules of a security group or a network ACL, where an entry of the ACL may come before one the
  plan holds that denies; the routes of a subnet's route table - its VPC's main one, where the
  configuration associates none - over IPv4 and over IPv6; and the prefix lists a rule lets in;
- the listeners and targets of a load balancer, the load balancer in front of a target group, and
  an address a load balancer forwards to;
- the stages, the resource policy, the routes and the integrations of an API; the routes an OpenAPI
  document defines, which are not read, to each function and load balancer it names; the function a
  stage variable names, where the plan does not hold the variable's value; the ECS services behind a
  private integration with Cloud Map, where none that registers there is held; and whether a domain of
  its own served an API whose default endpoint the plan turns on;
- the role behind an instance profile, a launch template, a task definition or a function: it may be a
  role of the plan too, one such a workload can take and that nothing in the plan gives to any;
- the role of a task definition revision the plan registers without moving the ECS service to it, which
  a later deployment may do, and the one a service had by a revision the plan takes it off;
- the policies and the permissions boundary of a role or a user that are defined elsewhere, also where
  the plan takes off a role it holds a boundary, or a policy of its own, that kept them from counting;
  a role or a user from elsewhere that a role trusts, or that a bucket's policy lets in; and who can
  take a role's session that one of the two names (`arn:aws:sts::…:assumed-role/ROLE/SESSION`);
- a function that a permission lets an API call, where the permission names no one API, or names one
  and no route the plan holds is known to lead to the function: whether a route of that API asks for
  nothing;
- of a function URL, whichever the plan does not hold: the URL, or the two permissions that let
  everyone through it; and whether one that had only the first of them let everyone in before the plan
  adds the second;
- what a bucket holds that the plan opens, to everyone or to a role, and does not define, and whether
  one it takes Block Public Access off is public.

A live read settles most of these: the network, load balancers, the stages with their variables, the
policies and routes of APIs, roles and policies, and the role a function or a running service holds.
It is a read of one Region: what the account has in another is not in it, and an `estate` file of
the others can stand beside it. It does not settle the entries of a prefix list a rule of the plan
lets in, the profile a launch template gives, the role of a task definition a service is moved to,
by the plan or after it, whether a function's URL is open, the routes an OpenAPI document of the
plan defines, a default endpoint the plan turns on, or what a bucket holds: those the verdict says
to check by hand, or a data source settles. A few do, where they are read while planning:
`aws_iam_policy` a policy's text, `aws_iam_instance_profile` the role of a profile,
`aws_launch_template` the instance profile it gives, `aws_ecs_task_definition` the role of its
tasks, `aws_ec2_managed_prefix_list` a list's entries, and `aws_prefix_list` that a list is one of
AWS's own.

An `estate` file, and the engine's graph in server mode, hold assets, not the rules, routes and
targets between them. They settle the role of a function, a bucket, or a role the plan names as such,
that they describe, and, of an asset the plan leaves as it was, whether the internet reaches it. They
describe a role where they hold its policies, as the AWS connector and `awscollect` read them from
1.44.1 on: a list that only names it does not. They do not settle a group, a route table, an instance
profile, a launch template or a policy the plan begins to use, or a function's URL: they do not hold
those.

The engine's graph can also hold a link to an asset that it does not hold itself, such as one that only
an event you posted names. Where a change, whatever the report, makes such a link matter, a run that
finds no route is `unknown` in the same way: the verdict says which link, as described by no feed, and
the feed that describes the missing asset settles it. In local mode an `estate` file with such a link
ends in an error that names it.

What was not read is not clean either. Where the job's role may not read part of the account
`aws-region` names - its load balancers, its ECS services, its instance profiles, a function's tags,
the access entries of an EKS cluster - the gate judges the rest, and a run that finds no route is
`unknown` and says what was refused. So is one where AWS did not say which account it read: the job
has to reach STS, where `sts:GetCallerIdentity` needs no permission. So is one whose plan is of
another account than the one read: `aws-role` takes a read-only role in the plan's. EKS Pod Identity
is the exception: `SecurityAudit` has the two permissions that read it,
`eks:ListPodIdentityAssociations` and `eks:DescribePodIdentityAssociation`, only since November 2026,
so only the log says that a role lacks them. An `estate` file does not record what could not be read
when it was made: `awscollect` prints it (`partial collect`) as it writes the file.

Some things are listed with a live read or without. One is a network interface the plan does not
describe and binds an Elastic IP to, adds a security group to, attaches to an instance - one it
manages or not - or launches one with: the instance the address or the group is of, or the addresses
and groups the interface gives an instance, are not the plan's to say. So is an instance the plan does
not manage that the plan binds an Elastic IP to, or that a network interface is attached to which the
plan describes, binds an Elastic IP to or adds a security group to, or which has an IPv6 address or a
public address a data source shows: where the address, the group or the interface leads is not the
plan's to say. So is a network interface the plan manages that has a public or IPv6 address and that
it attaches to no instance: where the address leads, if anywhere, is not the plan's to say either. So
is a network interface the plan manages that was there before the plan, attached to one of its
instances, in a subnet and groups through which the internet may reach it: an address bound to it
outside the plan, such as an Elastic IP, does not show on the resource, so where such an address leads
is not the plan's to say - a data source read while planning shows it, or that there is none. Each can
be listed where the plan brings it, or changes what reaches through it - the rules of a group added to
it, the groups of an interface the plan describes - or changes what lies beyond the instance a route
through it reaches, or beyond any instance already running where the plan does not say which: what
that instance's role may do, the profile it holds, a store it reaches now marked as one to keep.

An `unknown` verdict says what settles what it lists. A live read settles what the account holds, so
it names `aws-region` where the run did not read the account; server mode reads none, so there it
sends to local mode. A live read settles neither a network interface the plan does not describe nor
an instance outside the plan: describe the interface in the configuration - an
`aws_network_interface` data source read while planning - and manage the instance there, in the
configuration that binds or attaches what reaches it; attach there, to an instance it manages, an
interface the plan gives an address. What is left once the account is read, it says to check by
hand. `allow-unknown` passes the build either way.

Nothing in the plan is judged by rules of its own. Each state is written in the shapes the AWS
API returns and read by the collectors that read a live account, so a planned instance is judged
exposed by the same code - security groups, public address, route to an internet gateway - as a
running one, and is keyed the same way. A resource the plan creates has no identifier yet: it
gets a placeholder that keeps the prefix AWS will give it (`sg-`, `i-`, `igw-`) and names its
block in the configuration, and the configuration's references say what each identifier not
assigned yet will be. Read: security groups and their rules, managed prefix lists, subnets,
route tables and routes, network ACLs and their rules, internet gateways, Elastic IPs, EC2
instances and their instance profiles - their own, or their launch template's - load balancers
with their listeners, listener rules, target groups and attachments, ECS services - in `bridge`
or `host` mode, those that register with a load balancer or Cloud Map - and the task roles of
their task definitions, API Gateway REST, HTTP and WebSocket APIs with their resources, methods
or routes, integrations, stages and stage variables, EKS Pod Identity associations
and access entries, IAM roles and users with their policies, attachments and permissions
boundaries, S3 buckets with their policies, ACLs - canned, or the grants of an access control
policy - and Block Public Access, and Lambda functions with their URLs and permissions. A
resource's tags are its own and the ones its provider adds to every resource (`default_tags`),
which the plan holds in `tags_all`. What AWS does on launch is read as it will do it: an instance
launched in a subnet that gives IPv6 addresses on creation (`assign_ipv6_address_on_creation`) has
one, though the plan says nothing of it. An instance has the network interface AWS creates with it
(`primary_network_interface_id`), any attached to it after - by an `aws_network_interface_attachment`
or by the interface's own `attachment` block - and any it is launched with, created apart from it
(`network_interface`, `primary_network_interface`), whose subnet and security groups it then has.
An interface's security groups are the ones it is created with and any an
`aws_network_interface_sg_attachment` adds to it. An Elastic IP bound to the instance, or to any of
these, gives the instance its address, and so do an IPv6 address of any of them - one it asks for,
or, for one the plan creates asking for none, one its subnet gives on creation - and the public
address an `aws_network_interface` data source shows of one. Each interface attached to an instance
is reached on its own, through its subnet and its security groups, as AWS reaches it: from the
internet where it gives the instance an address, and from other instances in any case. The
interfaces an instance the plan launches is launched with are read together as its own - their
subnet and their groups, or, in subnets apart or with one the plan does not describe, their groups
alone; one that exists already is read as the provider reads it back, with the groups and IPv6
addresses the plan gives the interface it was launched with.
Which listener forwards to which target group is not read - here as from a live account, a load
balancer the internet reaches on any port reaches every target it forwards to.

Some of a plan is known only after apply: a bucket policy that names its own bucket's ARN, when
the plan creates the bucket; or a reference by `count.index` or `each.key` to a resource the
same plan creates several of - a rule that lets in `aws_security_group.app[count.index].id`, a
route table association of `aws_subnet.public[count.index].id`, a network interface attached to
`aws_instance.web[count.index].id`, whatever addresses it has - which Terraform writes as the
whole resource, so that the reader can tell it is one of them but not which; or a list that
restricts - the subnets a network ACL covers, a role's managed policies, the roles a policy is
attached to - built from references that do not name its members one at a time, and can stand
for more than it will hold, where an ACL that keeps something out, or a policy that denies,
could close a route that stays open; or a list of members - the groups of an instance, the
groups or subnets of a load balancer or a service, the groups a rule lets in, and the lists that
restrict as well - with a reference the reader cannot follow to what it will hold, so that the
list can hold members the reader does not see; or the groups of an instance launched in none,
or of a network interface created in none, which are its VPC's default one; or any other value
the reader needs that the
configuration writes - from references, or from a function such as `uuid()` - a route table's
routes, an ECS service's network configuration, a listener's actions, a target group's target
type or port, a security group rule's type, a bucket's canned ACL or the grants of its access
control policy, a tag that can mark a crown jewel - its own, or one its provider adds where it
writes `default_tags` other than as a constant, from anything but the root module's variables,
which Terraform knows while planning, or from those where the resource's own tags are not all
known - a function URL's authorization type, an API Gateway method, integration or stage - or
writes in a `dynamic` block, which the plan's
configuration leaves out with what it is written from: a field of one, or, whole, a listener's
actions, an ECS service's network or load balancers, a bucket ACL's grants and a VPC's default
network ACL's entries; or the subnets of a load balancer the plan changes in place, its
`subnet_mapping` written in a `dynamic` block whose `for_each` is known only after apply - the
provider plans it as the mapping the load balancer has, and marks only the subnets it derives
from it known only after apply; or a list of a resource the plan changes in place - an
instance's groups, a security group's or network ACL's rules, a route table's routes, the subnets
a network ACL covers, a role's managed policies, a load balancer's subnets or groups - written
from a value known only after apply as a whole, a `for` expression over one or a data source read
at apply, or from a local value, which the plan does not hold, unless the plan says each value its
changes are built from is known (`relevant_attributes`, which Terraform writes from 1.2 on): the
provider plans such a list as the one the resource has, unmarked; Terraform stops on that resource
on apply where the list would change, and the list changes when the apply is run again;
or a name
written as a literal - an instance profile, a role, a function - that matches none of the plan's
resources while one of that type has its name known only after apply, and may then be it. A
route through such a value can be neither found nor
ruled out, so a run that finds no route is `unknown`, and says which values were missing; plan
again once the resource exists, or set `allow-unknown`. Every value the reader takes says whether
the plan settles it, and a test fails the build where a reader takes one any other way. Where an
unknown value can be read as the most it could be, it is - a load balancer's address type as dual
stack, a listener's protocol as every transport, a rule's ports as all of them, a subnet's
`assign_ipv6_address_on_creation` as giving an address, a grant's permission as
`FULL_CONTROL`, the subnets an ACL that lets nothing in covers as the fewest it could - and what the
gate does not decide by, a name or a tag such as `Name`, is not listed. What the plan records is followed: its
variables, and what a module is called with, defaults to or returns where it is a constant; a
sensitive variable or output is never read, and a list built from one is known only after
apply. Where the plan creates one instance, the
reference names it, and is read as the attribute the field holds, which Terraform drops as well:
a function's role as the role's ARN, a route added through a VPC as going into its main route
table. A group an instance names by its `name` is found by the name it will have, written or
generated from `name_prefix`, and a role's inline policies are read as the plan holds them,
whether its configuration writes them - as they are, or in a `dynamic` block - or they were put
on it otherwise. The plan alone also has limits worth knowing. A role's inline policies written
in a `dynamic` block whose `for_each` is known only after apply look in the plan like the ones
AWS fills in otherwise, from `aws_iam_role_policy` resources: where the plan creates the role
they are known only after apply, as those are, and read as none; where it changes the role in
place the provider plans them as the ones it has, and they are read so. Write them as
`aws_iam_role_policy` resources - `inline_policy` is deprecated - or from a `for_each` the plan
knows. One of the lists above written from a value known only after apply as a whole, on a
resource where the plan changes nothing else, is planned as the one the resource has, so the
plan shows the resource unchanged: Terraform applies the plan without touching it, and the list
changes only with the next plan, which shows the change. A route through it passes only where
that plan is not gated.

An AWS managed policy's text is not in the plan: AdministratorAccess, PowerUserAccess, IAMFullAccess
and AWSDenyAll are read from a copy built into the engine, any other from the account where
`aws-region` brings it, or from an `aws_iam_policy` data source, and with neither as granting nothing.
An instance in a subnet the configuration does not describe is judged by its security groups alone,
erring toward reporting - by the subnet's own routing and network ACL with `aws-region`, and, with an
`estate` file or in server mode, by the estate's own verdict when the plan leaves the instance's
exposure as it was - and one the plan launches there is read as getting an IPv6 address from it. And a
plan is of the account its own resources are in: by their ARNs, or else by the role their provider
assumes, the last of several, or the `aws_caller_identity` read with the same provider. Where nothing
says the account of some of them - new, and planned with the credentials of the job - `account`
(`-account`) does, so its instances meet the estate's. Without it, local mode takes the plan to be of
the account read, or else of the one the `estate` file is mostly about, and server mode goes by
whatever ARNs the plan names.

A plan is never written into the live graph - the ingest webhook does not take one, and `persist` is
refused - because it describes what does not exist yet. Nor is a plan ever read in part: one whose
references would take the reader more than a step for every two of its bytes is refused with an
error that says so (a 400 in server mode). A plan Terraform writes comes near that only when it
creates thousands of resources and lists them by `count.index` or `each.key` - about 2,500
instances, each written in its own security group,
`vpc_security_group_ids = [aws_security_group.g[count.index].id]`: Terraform lists such a reference
as the whole resource, so the reader puts each instance in every group of the block. Create the
resources referred to in an earlier plan, or fewer at a time: once they exist, their identifiers are
known and nothing is followed. A single value written that way - the policy an attachment attaches,
the group a rule opens - never comes near it, however many there are: it is known only after apply,
as above, since the plan does not say which instance it names.

In server mode the engine reads a plan in its compute pool, as it runs the comparison: no more
reports are read at once than the pool has slots - half of `GOMAXPROCS`, the CPUs the engine may
use, and at least one, shared with its other heavy analyses - so plans posted together cannot
take more memory than that many readings. A request that finds no slot free for 20 seconds is
answered 503, and so is one whose reading and comparison are not done 45 seconds after it
arrived; a reading also stops when its caller goes away, as the gate does after 30 seconds. It
stops at its next step, and the plan is not answered from the part read: the gate reports an
error, which fails the build whatever `allow-unknown` says.

`make terraform-lab-aws` checks five common changes on a real account, with AWS as the referee:
it applies each plan after the gate has judged it and asks whether the internet then reaches the
instance (see [Accuracy](accuracy.md#terraform-plans-refereed-after-apply)).

**It has three outcomes, and the third is the point.** Every two-state gate gives a pipeline
whose scanner output never arrived the same green tick as one that is genuinely clean. Here
that is `unknown`, and it fails the build by default:

| Verdict | Exit | Meaning |
| --- | --- | --- |
| `clean` | 0 | The engine analysed this change: it opens or worsens no critical path, or no more than `max-critical` lets through |
| `blocked` | 1 | It opens or worsens critical attack paths - the check names each, and why |
| `unknown` | 2 | **Nobody analysed it.** The scan, the ingest or the SHA is wrong - or no route was found, or none beyond `max-critical`, in an estate read only in part, or in a change part of which is known only after apply or lies outside what it and the estate describe |

When the gate cannot judge at all - no credential, an engine it does not reach - it ends in an
error: exit 3, and the action's `verdict` is `error`. That fails the build whatever
`allow-unknown` says. With `soft-fail` the build passes even then, and only the outputs and the run
summary show the error: a step of your own that reads `verdict` has to look for `error` too.

Set `allow-unknown: true` while you roll the gate out. Leaving it on afterwards turns a broken
ingest back into a green check, which is the one thing this gate is for.

**Without GitHub Actions**, the action is a thin wrapper over one command:

```bash
perspectivegraph gate -local -aws-region eu-west-1 \
  -report trivy.json -slug owner/name -sha "$COMMIT_SHA"
```

**As a Trivy plugin**, the answer arrives where the CVE list does:

```bash
trivy plugin install github.com/luiacuaniello/perspectivegraph
trivy image -f json myapp:pr-42 | trivy perspectivegraph gate -local -aws-region eu-west-1 -report -
```

Run like that, it keeps the gate's exit codes. As an output plugin
(`-o plugin=perspectivegraph --output-plugin-arg "gate ..."`) it works the same way, but Trivy
folds every verdict other than clean into exit 1.

**Two things to settle before wiring it up.**

- **Fork pull requests.** The gate needs secrets, and GitHub gives a fork's `pull_request` run
  none - so a fork PR cannot be analysed, and the gate stops with an error, which
  `allow-unknown` does not turn into a pass. Do **not** reach for
  `pull_request_target` to work around it: that event runs with your secrets against the
  contributor's code, and in local mode your secrets are cloud credentials. Run the gate on
  `push` to your own branches instead, and let fork PRs go without it.
- **Public repositories.** When it blocks, the check prints the route - real asset names, the
  CVE linking them, the sensitive asset at the end - into the job log and summary, which on a
  public repository are public. Use `soft-fail` and post the detail somewhere private, or keep
  the gate on a private repository.

Full input reference in [`action.yml`](../../action.yml). The comparison is `POST /gate/impact`;
the per-commit rule's query is `prVerdict` in the [API schema](../api/schema.graphql), unchanged
for the gates built on it.

## Developer feedback on the PR

When a scan is fed with PR context (the `make seed` demo passes
`?slug=acme/payments-api&pr=42`), the action layer comments on the originating
pull request - but **only** for findings on an open attack path, with the
path diagram and a remediation hint, which for a CVE names the package and the
version that fixes it there. The likelihood it gives is an estimate: it says with how
much confidence, and whether a runtime sensor fired. Each path has one comment, which
is updated when what it says changes, and stays as it was once the path is closed. Of
many open paths at most ten get one, the likeliest first, and the last comment says how
many more paths count against the change.
Without a `GITHUB_TOKEN` it runs in **dry-run**, logging exactly what it would post. Set
the token *and* the allowlist that bounds where it may write (see above) to go live:

```bash
GITHUB_TOKEN=ghp_… REPO_ALLOWLIST=acme/payments-api make run-backend
```

The analysis does not wait for the comments and the commit statuses: they follow a
moment later. When the forge does not answer, or says that there were too many calls,
the engine leaves it alone for a minute, then for up to ten, or for as long as the
forge asks, up to an hour. It then sends what is true by that time.

A forge can also refuse one comment for its text. The engine does not send that one again
while the text stays the same, unless it was restarted in between. The other comments do
not wait for it, and the last one counts its path with those that have no comment.

The engine edits the comments that begin with its own hidden marker. An answer of yours
that quotes one stays as you wrote it.

Then open the dashboard at http://localhost:5173 and the GraphQL playground at
http://localhost:8080/graphql. Prefer Postman? Import
[`docs/perspectivegraph.postman_collection.json`](../perspectivegraph.postman_collection.json) -
health checks, every ingest webhook (with the demo payloads embedded) and all
GraphQL queries, ready to run.

Pointing it at a **real environment** (your own scanners, not the demo seed)?
Follow the [onboarding runbook](onboarding.md) - per-source `curl`/CI
snippets, the identifier-correlation helper, and a "no paths?" troubleshooting
guide.

### GitLab CI

You can include the GitLab merge-request gate template in your project's `.gitlab-ci.yml`.
GitLab includes another project's files only from the same GitLab instance, and this
repository is on GitHub, so the template is included by URL, pinned to a release:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/luiacuaniello/perspectivegraph/vX.Y.Z/ci/gitlab/perspectivegraph-gate.yml'

variables:
  PERSPECTIVEGRAPH_VERSION: "X.Y.Z"
```

Use the same release for the template and for `PERSPECTIVEGRAPH_VERSION`, the gate binary it downloads. In server mode, configure `PERSPECTIVEGRAPH_API`, `PERSPECTIVEGRAPH_INGEST`, `PERSPECTIVEGRAPH_TOKEN`, and `PERSPECTIVEGRAPH_HMAC_SECRET` as appropriate for your deployment. Store credentials as masked GitLab CI/CD variables and protect them according to your pipeline's security requirements.

The template runs on merge-request pipelines. Server mode queries a deployed engine; local mode evaluates the supplied estate or reads AWS using the configured region and role. Unknown verdicts fail by default; enable `PERSPECTIVEGRAPH_ALLOW_UNKNOWN` only during a deliberate rollout.

A URL pinned to a tag keeps the template from changing under your pipelines: move it when you upgrade, together with `PERSPECTIVEGRAPH_VERSION`.
