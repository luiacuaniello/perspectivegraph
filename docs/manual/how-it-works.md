# How it works

*Part of the [PerspectiveGraph manual](../MANUAL.md).* What an attack path is, the architecture that finds one, and the data model underneath.

## The core idea

We model the whole environment as a directed graph `G = (V, E)`:

- **Vertices `V`** - assets, identities, and findings (`Container`, `IAM_Role`, `CVE`, ...)
- **Edges `E`** - relationships (`HOSTS`, `ASSUMES`, `AFFECTS`, `EXPOSES`, ...)

An **attack path** `P` is a sequence of nodes `v₁ → v₂ → … → vₖ` from an *Internet-Exposed* node to a
*Sensitive Asset*. The **baseline** score composes the per-edge exploit probabilities:

```
S(P) = ∏  p(vᵢ, vᵢ₊₁)
      i=1..k-1
```

Taking `-ln` turns this into an additive cost `w = -ln p`, so the **highest-probability path is the
shortest path** - found with Dijkstra from every seed, then listed by
priority.

**Seed origin (two threat models).** By default the only seeds are *Internet-Exposed* nodes, so a path
is the crisp "reachable from the internet -> sensitive asset" story. A second, opt-in lens
(`SEED_IAM_USERS=true`) also treats IAM users as seeds, on the premise a long-lived credential could
leak - which surfaces "if this credential leaks, what does it reach" (leaked key -> IAM privesc ->
admin) as scored paths. The two origins stay separable: the dashboard says of such a path *if its
credentials leak*, and its `entry` in GraphQL is `credential`, where that of the others is `internet`,
or `public` for an asset open to anyone. The exports and the pull request comment tell them apart too.
The default stays internet-origin so the headline is not diluted.
Every engine starts from the same seeds - the path list, the risk simulation, the alternative
routes and the database path finder - so turning the lens on moves the risk figure too.

**An exposed sensitive asset: reachable is not compromised.** A crown jewel that is itself a
seed is compromised only when something stands open: a database or a VM reachable from the
internet still wants a password or an exploit, so it counts when an edge reaches it, and it is
reported on its own by the `no-internet-exposed-sensitive-asset` invariant (CRITICAL). There is no
route to show for it, so **Today** counts it and names it in the headline. One that
is **open to anyone** - `public_access`: a bucket whose ACL lets anyone read, a role whose trust
admits `"*"` without a condition - is compromised as it stands. It is listed as a
**direct-access path** (`directAccess: true`): the asset alone, no steps, score 1, priority P1,
with an S3 public access block as the generated fix. Counting every exposed asset as
compromised used to pin the risk figure at 100% and hide every other fix's effect.

That product is only the *starting point*: it assumes the hops are independent and treats a heuristic
guess like measured evidence. The engine is honest about all three gaps, and the layers are what make
it a risk tool rather than a number generator (see [Honest probabilities](scoring.md#honest-probabilities-provenance-not-false-precision)):

- **Correlation** - the product assumes independent hops, so it also reports `scoreUpperBound` (the
  shared-cause bound) and flags `correlatedHops`; the real value lies in `[score, scoreUpperBound]`.
- **One coherent posterior** (`posteriorMean` + `[scoreCiLow, scoreCiHigh]`) - a single Monte Carlo
  composes the two uncertainties that used to be separate, non-nesting numbers: **epistemic** (each `p`
  is a **Beta posterior** whose width reflects its evidence - KEV/runtime tight, heuristic wide; a real
  `evidence_count` adds its observations to it when known) and **attacker capability** (the score is
  marginalized over a latent attacker, `M(P) = Σ_c P(c)·∏ p(e|c)` over commodity/criminal/APT,
  anchored so the profiles average back to each hop's own probability - which leaves the correlation
  the bare product drops as the only thing it adds, so `score ≤ mixtureScore ≤ scoreUpperBound`). `posteriorMean` is the coherent point estimate the credible
  interval brackets (it even corrects the Jensen gap the plug-in `mixtureScore` ignores); `profileScores`
  keep the per-profile breakdown. The **headline risk** (`riskSimulation`) is marginalized the same way
  (`Σ_c P(c)·R_c`, `mixtureCompromiseProbability` + `profileCompromise`), so the environment number and
  the per-path scores share one correlation model instead of the Monte Carlo silently assuming
  independent edges.
- **Calibration** - red-team/BAS verdicts grade the scores against reality (Brier/ECE + a diagnosis).
  No score has been checked against field data yet: until you record outcomes of your own, read
  "55%" as an estimate.

## Architecture

PerspectiveGraph is **event-driven and modular**. Each layer is decoupled so individual scanners and
sensors can be swapped without touching the core. Data flows in one direction: raw scanner output →
normalized events → graph → attack paths → actions.

![Architecture, from top to bottom. Scanners and CI jobs push reports and dumps to the ingest server; connectors pull from AWS and Kubernetes. Both publish events on NATS JetStream. The normalizer writes them into the graph in PostgreSQL. The analyzer reads the graph and hands ranked attack paths to the API, which answers people, CI and AI agents, and to the actions, which post to GitHub, GitLab and webhooks.](../diagrams/architecture.svg)

1. **Ingestion.** Scanner reports, Falco alerts and dumps of a cluster or an account are pushed to
   `POST /ingest/{source}`. Connectors, once you enable them, pull instead: from AWS, and from the
   cluster the engine runs in. Either way a collector turns the input into events in one vocabulary,
   the [ontology](#the-ontology), and they go on the same bus.
2. **Normalization and identity resolution.** What several tools say of one asset meets on one node.
   Images are matched by name and tag, whatever registry each tool names: Trivy's `image:tag`, an ECR
   reference and a pod's spec with the same tag are one image, so give different builds different
   names or tags. No tag means `latest`. A digest is joined to a tag when a scan of the tag, a pod's
   status or a workload's reference names both. Credentials that a scanner copied are masked
   before they reach the graph, as far as they can be recognized.
3. **Graph core.** The directed graph `G = (V, E)`, one per tenant, in PostgreSQL: in plain tables,
   or in Apache AGE (deprecated).
4. **Attack path analyzer.** Looks for the routes from exposed nodes to sensitive assets, scores each
   one with `S(P) = ∏ p(edge)`, and checks the policy invariants.
5. **API and actions.** The API answers the dashboard, the merge gate and AI agents, and takes in what
   people decide: suppressions, tickets, red-team verdicts. The actions comment on pull requests, set
   a commit status and send alerts, once you configure them. A generated fix becomes a pull request
   only when someone asks for it.

## The ontology

The common vocabulary every collector maps onto. Defined in
[`backend/pkg/ontology`](../../backend/pkg/ontology).

| Category | Node labels (`V`) | Edge types (`E`) |
| --- | --- | --- |
| **Infrastructure** | `VirtualMachine`, `Container`, `Function`, `API`, `VPC`, `LoadBalancer`, `Database`, `Bucket` | `HOSTS`, `CONNECTS_TO`, `EXPOSES`, `ROUTES_TO` |
| **Code / App** | `Repository`, `Package`, `Library`, `Image` | `DEPENDS_ON`, `COMPILED_INTO`, `BUILT_FROM` |
| **Identity** | `User`, `IAM_Role`, `ServiceAccount`, `IdentityProvider` | `ASSUMES`, `HAS_PERMISSION`, `CAN_ESCALATE_TO`, `AUTHENTICATES`, `ESCAPES_TO` |
| **Security** | `CVE`, `Weakness`, `Misconfiguration`, `Secret` | `AFFECTS`, `EXPLOITS`, `MITIGATES` |

`CVE` is a known vulnerability in a dependency (from Trivy); `Weakness` is a
SAST/code-level finding, CWE-classified (from Semgrep); `Misconfiguration` is an
IaC/cloud misconfiguration; `Secret` is an exposed credential.

`MITIGATES` joins a control to what it protects. It is drawn, not walked: no route goes along it,
and it lowers no score.

`CAN_ESCALATE_TO` is an IAM **privilege-escalation** edge: a principal that can,
through its effective permissions, gain another's privileges (the "BloodHound
for cloud" question). The IAM collector flattens each principal's allowed
actions and matches them against known escalation primitives (e.g.
`iam:PassRole` + a compute action, `iam:AttachUserPolicy`, `iam:CreatePolicyVersion`; the ones
acting on the principal's own user or groups count only for users), drawing
the edge toward a synthetic account-admin sensitive asset. A role whose trust policy
admits `"Principal":"*"` is marked `internet_exposed` - publicly assumable, the
seed of a full internet→admin path. So is a role that trusts GitHub Actions' OIDC
issuer without pinning the token's `sub` to an owner: any workflow in any repository
can assume it, and the route starts at a *GitHub Actions (any repository)* identity
provider.

Two boolean node attributes drive analysis:

- `internet_exposed` - a valid **seed** for traversal.
- `crown_jewel` - a valid **target** (e.g. a DB holding PII, an admin IAM role).

## Event contract

Collectors emit a single normalized envelope (`ontology.Event`) onto NATS. This is the *only*
contract collectors must satisfy - everything downstream consumes it:

```jsonc
{
  "source": "trivy",            // which collector
  "kind": "finding",            // asset | finding | relationship | runtime
  "observed_at": "2026-06-08T…",
  "nodes": [ /* ontology.Node[] */ ],
  "edges": [ /* ontology.Edge[] */ ]
}
```

## Component map

| Layer | Package | Responsibility |
| --- | --- | --- |
| Ingestion (push) | `internal/ingestion` | HTTP webhook + collectors: scanners (`trivy`, `semgrep`, `custodian`, `falco`, `build`), discovery (`k8s` incl. deep RBAC escalation, `cloudnet`, `eks`, `lambda`, `apigateway`, `iam` privesc), identity federation (`sso`: IdP→User→IAM_Role), data classification (`dataclass`) and supply-chain (`supplychain`: cosign/SLSA trust + SBOM). `terraform` reads a plan as a change to the estate, for the merge gate |
| Connectors (pull) | `internal/connector` | Agentless, scheduled PULL sources that feed the **same** bus, so the whole downstream pipeline is reused. A leader-only `Scheduler` (mirrors `analyzer.Service`) polls each `Connector`, isolates per-source failures, and exposes health at `GET /connectors` + `connector_*` metrics. Connector `aws` reuses the `cloudnet`, `iam`, `eks`, `lambda` and `apigateway` collectors verbatim (transport-abstracted: `fixtures` for demo/test, `aws-sdk-go-v2` for live); `kubernetes` reads the cluster the engine runs in and passes it to the `k8s` collector; `azure` maps the project's own sample of Azure network state (NSG CIDR rules + ASG sources, VMs, VNet peerings) onto the `cloudnet` shape and reuses that collector; it reads no Azure account yet |
| Bus | `internal/broker` | NATS JetStream publish/subscribe, on two lanes: an ingest that names a commit (`?sha=`), which a merge gate may be waiting on, has its own durable consumer, so it never queues behind a connector's resync. A NATS server of its own, or, for one process, one inside it (`NATS_EMBEDDED_DIR`), with no port open |
| Normalization | `internal/normalization` | identity resolution (image dedup, container→image) with **join confidence + provenance** (`resolution_method` / `resolution_confidence` / `resolution_alias`), event → graph |
| Graph | `internal/graph` | `Store` interface + in-memory, plain PostgreSQL tables (`relational`, the default) and Apache AGE (deprecated: 2.0.0 removes it) implementations (optional `Pruner` capability - `last_seen` staleness TTL so departed assets don't become phantom paths; on AGE, native agtype node/edge properties and an optional DB-side `CriticalPaths` via Cypher, safe-railed). The plain tables find every row by its primary key; AGE is written with set-based SQL on its label tables, every row found through an index and an unchanged row not written at all. Both keep a graph version in the database that every replica reads, which moves only when something an analysis reads changed |
| Analyzer | `internal/analyzer` | reachability (in-process Dijkstra by default; opt-in DB-side Cypher) + path scoring + runtime confirmation; Yen K-shortest, Monte Carlo risk quantification, what-if simulation |
| Compliance | `internal/compliance` | render attack-path posture as a NIST OSCAL 1.1.2 assessment-results document |
| Observability | `internal/metrics` | Prometheus collectors (ingest/normalize/analyzer/dead-letter) exposed at `/metrics`. Open and unthrottled so a scrape never starves - and on the API's own port, with `tenant` labels, so do not publish that port (see [THREAT-MODEL](../THREAT-MODEL.md)) |
| Tracing | `internal/tracing` | OpenTelemetry spans over OTLP/HTTP, off until `OTEL_EXPORTER_OTLP_ENDPOINT` is set: the ingest request, its publish, each message's consumption and graph write (the trace rides the NATS headers as W3C `traceparent`, so it crosses replicas), every analysis pass and every API request. Hand-written on the protobuf wire format the build already links, so it adds no module; batched, retried on 429, 502, 503 and 504 with `Retry-After`, dropped rather than blocking when the queue is full (`perspectivegraph_tracing_spans_total{outcome}`) |
| Request correlation | `internal/reqid` | stamps every request with an id, echoed in `X-Request-Id`, attached to context-aware log lines and written into the audit record's `fields.request_id` - so one call joins the audit log, the application log and what a user reports. An inbound id is honoured only when short and alphanumeric, since that value is echoed and logged |
| Rate limiting | `internal/ratelimit` | per-client-IP token-bucket middleware for the ingest and API servers, with a capped client table (a flood of spoofed IPv6 sources cannot grow it without bound) and a shared overflow bucket past the cap |
| Leases and leader election | `internal/leader` | Postgres advisory locks: a lease per tenant shares the analysis out among the replicas - the holder analyses the tenant, publishes its passes for the others to serve, and alone fires its side effects - and one leader runs the connectors and the audit log's retention and anchors |
| Merge gate | `internal/impact` | what a change adds to the estate's attack paths: it applies the change to a copy of the estate in memory and compares the two. The estate is only read |
| Policy | `internal/policy` | architectural invariants (forbidden graph shapes) |
| ATT&CK | `internal/attck` | the MITRE ATT&CK technique and tactic of each hop |
| Threat intelligence | `internal/threatintel` | CISA KEV and FIRST EPSS on the CVE nodes; off until `THREATINTEL=on` |
| Coverage | `internal/coverage` | which sources have reported, how recently and how much, so that "no route found" is not taken for "nothing was read" |
| Action | `internal/action` | what goes out to the forges: comments on a pull request (GitHub) or merge request (GitLab) and, on GitHub, the merge gate's commit status and pull requests that carry a generated fix. It writes only to the repositories in `REPO_ALLOWLIST` |
| Alerts | `internal/notify` | tells a chat or SOAR webhook that a new attack path appeared |
| Remediation | `internal/remediation` | generates a NetworkPolicy, Terraform or a script that cuts an edge, and says when it is a draft; each fix records the edges it cuts, so the API can *verify* the cut via what-if |
| Detection | `internal/detection` | Falco and Sigma rules generated for a route, to notice somebody who uses it |
| Ticketing | `internal/ticket` | owned, tracked remediation tickets per path (one open per path), in a file (`TICKETS_PATH`) or in PostgreSQL, + optional `TICKET_WEBHOOK_URL` external dispatch |
| Validation | `internal/validation` | red-team/BAS verdicts per path (confirmed/refuted/partial/missed) + precision/recall over the tested subset; **probability calibration** (Brier/log-loss/ECE + reliability diagram) pairing each verdict with the path's predicted score; in a file (`VALIDATIONS_PATH`) or in PostgreSQL |
| Checks from outside | `internal/redteam`, `internal/benchmark`, `internal/labrecord`, `internal/kevholdout` | what the engine is compared with: AWS's own policy simulator, scenarios whose routes are known, the recorded results of the labs, and CVE forecasts that are graded later |
| Search | `internal/search` | optional OpenSearch full-text index |
| Suppression | `internal/suppress` | triage/suppression store (per-tenant, keyed by attack-path id; reason + owner + optional expiry), in a file (`SUPPRESSIONS_PATH`) or in PostgreSQL |
| History | `internal/history` | temporal store: per-path lifecycle (first/last seen, open/resolved → MTTR, reopens) + posture trend series, fed each analyzer pass; in a file (`HISTORY_PATH`) or in PostgreSQL, so path age survives restarts |
| API | `internal/api` | GraphQL for the dashboard, and REST for triage (`/suppressions`), tickets, verdicts (`/validations`), exports, fix pull requests (`/remediation/pr`), the merge gate (`/gate/impact`) and the AI assistant |
| AI assistant | `internal/ai` | questions, a summary and explanations in plain language, through Claude or an OpenAI-compatible model; off without a credential |
| AI agents | `internal/mcp` | the engine as read-only tools that an AI agent calls (`perspectivegraph mcp`) |
| Sign-in and roles | `internal/auth` | the HMAC signature on what is ingested; bearer tokens and OIDC/JWT on the API, with roles |
| Tenants | `internal/tenant` | how a tenant is named past sign-in: one spelling, everywhere |
| Audit log | `internal/audit` | append-only, each record with the hash of the one before it: a record changed or deleted breaks the chain |
| Encryption at rest | `internal/cryptostore` | AES-256-GCM for the suppressions, tickets, verdicts and history kept in files, and for the audit log; off until `STORE_ENCRYPTION_KEY` is set |
| Secret masking | `internal/scrub` | masks what looks like a credential in a scanner's report before it is stored |
| Signed exports | `internal/exportsign` | Ed25519 signatures over the OSCAL and SIEM exports |
| Abuse detection | `internal/secwatch` | watches the engine itself: bulk reads of the attack map, and guessing of credentials (lockout) |
| Client address | `internal/clientip` | the address that rate limits and the lockout go by: the connecting peer, or the one in `X-Forwarded-For` when `TRUSTED_PROXY_CIDRS` names the proxy |

These are the packages a reader looks for, not all of them. Each opens with a comment that says
what it is for: `go doc ./internal/impact`, run in `backend/`, prints the one of the merge gate.

The full, dated feature history is in [CHANGELOG.md](../../CHANGELOG.md).

## Tech stack

100% open source, no vendor lock-in, no "freemium" walls. The libraries in the binary and in the
dashboard carry permissive licences only (Apache-2.0, MIT, BSD, ISC), and CI refuses any other.
PostgreSQL has a licence of its own, permissive too.

- **Core:** Go (concurrency, tiny static binaries, cloud-native)
- **Graph DB:** PostgreSQL, in plain tables; [Apache AGE](https://age.apache.org/) (openCypher) is deprecated, and 2.0.0 removes it
- **Event bus:** [NATS JetStream](https://nats.io/)
- **Search:** OpenSearch *(optional - `make up-search` + `OPENSEARCH_URL=http://localhost:9200`)*
- **Threat intel:** CISA KEV + FIRST EPSS *(optional - `THREATINTEL=on`)*
- **API:** GraphQL
- **Frontend:** React + TailwindCSS + [Cytoscape.js](https://js.cytoscape.org/)
- **Sensors:** Trivy, Semgrep, Cloud Custodian, Falco, CI build-provenance (`/ingest/build`), supply-chain cosign/SLSA/SBOM (`/ingest/supplychain`)
- **Discovery:** Kubernetes (`/ingest/k8s`, incl. **container-escape** detection → ATT&CK T1611), cloud-network (`/ingest/cloudnet`), IAM privilege-escalation graph (`/ingest/iam`), and SSO/IdP federation (`/ingest/sso`)
- **Data classification:** Macie/DLP findings (`/ingest/dataclass`) mark assets as sensitive assets with an authoritative `classified:<source>:<kind>` basis ([how to send them](onboarding.md#data-classification-macie-or-a-dlp-tool))
- **Agentless connectors:** scheduled, leader-only **PULL** sources that reach out to a cloud account or a cluster instead of waiting for an upload (`CONNECTORS_ENABLED`, health at `GET /connectors`). Connectors: **AWS** (`aws`), live through the AWS SDK with read-only credentials; **Kubernetes** (`kubernetes`), live on the cluster the engine runs in; and **Azure** (`azure`), which so far reads only the project's own sample file: with `AZURE_CONNECTOR_MODE=sdk` the connector stays off
- **Multi-tenant + SSO:** per-tenant isolated graphs (proven by test), bearer/OIDC auth with per-tenant/per-app/role RBAC, and a runtime login gate (`GET /auth/config` → token or "Sign in with SSO")
- **Dev workflow:** GitHub PR comment + a **PR merge-gate status** (red when the change opens an internet→sensitive-asset path; the CI gate compares the change with the estate; its Details link opens the commit's page in the dashboard), and **remediation-as-PR** (`POST /remediation/pr` opens a branch+commit+PR with the fix)
- **AI-native (Claude *or* HuggingFace):** natural-language Q&A over the graph, a board-level executive summary, and plain-English path explanations - grounded in the live attack paths (`ANTHROPIC_API_KEY`, or a free `HF_TOKEN`)
- **ATT&CK:** each kill-chain hop mapped to a MITRE ATT&CK technique + tactic, and the techniques the open routes use counted on Today
