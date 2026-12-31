# Security, authentication and hardening

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Data hygiene, tenants and SSO, authentication and audit, and hardening the containers and the application.

## Data hygiene: a map of the attack surface, never a vault of secrets

PerspectiveGraph ingests raw scanner output, which can incidentally carry a **live
credential** - an AWS key in the message of a finding, a password on a Falco
command line. The graph is a map of *how to attack the org*, so the one thing it
must never become is a store of those secrets: a single read of the attack map
would otherwise hand an attacker working keys. At ingest, secrets in a known form
are **redacted out of property values**, in lists and objects too, before they reach
the store. You still learn *"an AWS key is hardcoded in `config.py:7`"*, and the store
has `***redacted:aws-access-key***` in the place of the key, on a node stamped
`secrets_scrubbed`. The known forms are:

- the keys and tokens of AWS, GitHub, GitLab, Slack, Google, npm and the AI providers, and JWTs;
- a PEM private key, the whole block;
- a value of 8 characters or more beside a word like `password`, `secret`, `token` or
  `api_key`: in code (`password = '…'`), in JSON (`"password": "…"`), on a command line
  (`--password …`), or as the key of a property;
- the token of an `Authorization` header, and the password in a URL.

Three things read like such a value and are left as they are: the ARN of a secret, an image with its
digest, and a name that ends in `-secret`, `-token`, `-password` or `-api-key` with a version, a date
or a digest behind it (`acme/rotate-secret:1.4.2-alpine`). Behind a key such as `secret:` they are
masked all the same, and a property called `secret`, `token` or the like keeps its value only where
that is an ARN.

This is best-effort. It masks these forms and no others, so do not rely on it as the only
control. Identifiers the graph joins on (ids, names, commit SHAs, image digests, refs) are
deliberately left untouched. On by default (`SCRUB_INGEST`); retention of the
scrubbed findings is governed by `GRAPH_TTL` - the graph is derived and
re-seedable, so nothing sensitive needs to live there long-term.

## Multi-tenant isolation & SSO login

This tool is, literally, a map of how to attack each customer - so the one thing
it must never do is leak across tenants. Every tenant gets its **own** graph - a
schema of plain tables, or an AGE graph - and search index, and **every** API read
funnels through `snapshot(tenantOf(ctx))`, so a principal scoped to tenant A can never see tenant B's graph or attack paths.
That's the load-bearing security claim, so it's **proven by an end-to-end test**
(two tenants stay disjoint, the default tenant sees neither, id normalization
doesn't break the boundary), with per-tenant + per-app + role (viewer/operator/
admin) RBAC on top.

Two rules keep a principal from landing in a tenant it was not given. Once a tenant
besides the default is configured - in `INGEST_HMAC_SECRETS`, `API_TOKENS` or
`CONNECTOR_TENANT` - an OIDC token that names no tenant is refused rather than read as the
default tenant's, so the default tenant's users carry the claim too (`tenant: default`).
And because tenant names are normalized to `[a-z0-9_]`, the engine refuses to start when
two configured names become one: `acme-corp` and `acme.corp` would otherwise share a graph,
and the second ingest secret would replace the first.

Past authentication a tenant has one spelling. A token, an OIDC claim and an ingest
signature that name `Acme-Corp` all act as `acme_corp`, which is what `/auth/me` reports
and what the graph, the analyzer and every governance store key the tenant by.

Every tenant the configuration names - in `INGEST_HMAC_SECRETS`, `API_TOKENS` or
`CONNECTOR_TENANT` - is opened at startup, so the analyzer covers its graph from the first
pass. A tenant used to be opened by its first write: after a restart, the board of a tenant
whose graph was full read *no attack paths* until something wrote to it. A graph that is in
the database but whose tenant is no longer configured stays closed: the configuration, not
the database, says which tenants an instance serves.

Login is **runtime, not baked in**. The dashboard reads a public `GET /auth/config`
(auth mode + the IdP's public coordinates - no secrets) and renders the right gate,
so a *single* build serves an open, token-secured, or SSO-secured backend with no
rebuild:

```bash
curl -s localhost:8080/auth/config
```

An open backend, a secured one, and one published read-only (`API_ANONYMOUS_ROLE`) answer, in
this order:

```json
{"authRequired":false,"mode":"none"}
{"authRequired":true,"mode":"both","oidc":{"clientId":"…","authorizeUrl":"…"}}
{"authRequired":false,"mode":"token","anonymousRole":"viewer"}
```

A user pastes a token or clicks **Sign in with SSO**, which runs the full **OIDC
Authorization-Code + PKCE** flow (S256 challenge, `state` CSRF check, code→token
exchange at `OIDC_TOKEN_URL` - no client secret in the browser; the RFC 7636
derivation is unit-tested) and comes back to the page it started from. The credential
lives only in the tab's `sessionStorage` and rides as a Bearer - never written to disk or
the bundle. Token validation stays on the JWKS / issuer / audience the backend already
enforces (fail-closed: it refuses to start with a JWKS URL but no `iss`/`aud`).

The last step, code for token, is a request from the page straight to the identity
provider. Browsers let a page do its part only at an `https://` address or on localhost. The
rest is up to three settings, and when one does not fit the sign-in screen says where to look:

- **The dashboard's own Content-Security-Policy** lets the page call its own server and
  nothing else. The dashboard's container adds `OIDC_TOKEN_URL` to it, that one address, so
  it needs the variable as the backend does; the compose file and the chart
  (`auth.oidc.tokenUrl`) give it to both. A config of your own, mounted in that container or
  on another web server that serves the dashboard, is yours to change: add the address to its
  `connect-src`.
- **The identity provider** must accept requests from the dashboard's origin: *Web origins*
  on the client in Keycloak, a redirect URI registered as *Single-page application* in
  Entra, CORS or trusted origins elsewhere.
- **The access token** must be a JWT issued for `OIDC_AUDIENCE`, and most providers issue one
  only when they are asked for it. In Entra, expose an API on the app registration, add its
  scope to `OIDC_SCOPES`, and set `requestedAccessTokenVersion` to 2 in its manifest: Entra's
  default, version 1, names another issuer than the v2.0 addresses you copy from it. In
  Keycloak, give the client an audience mapper. In Auth0, add `?audience=<your API>` to
  `OIDC_AUTHORIZE_URL`. In Okta, use a custom authorization server.

A session lasts as long as its access token, and the provider sets how long that is: the
dashboard asks for no refresh token. When it ends, the sign-in screen comes back and says
so; signing in again returns to the same page, usually without a password, since the
provider's own session outlives it. If that comes too often, give this client's tokens a
longer life. Keycloak's last five minutes unless you say otherwise (*Access Token Lifespan*,
in the client's advanced settings); an hour is common elsewhere.

Once past the gate, the dashboard asks **`GET /auth/me`** what the credential resolved to,
so it offers only what the server will accept. A viewer or operator sees Suppress, Validate,
Create ticket and Open fix PR disabled with the reason, instead of pressing one and meeting
a 403; a mistyped, expired or revoked token sends the tab back to the sign-in screen, there
or on any later request, instead of leaving a dashboard that fails every one. The endpoint
sits behind the same authentication as the data and describes only the caller:

```bash
curl -s -H "Authorization: Bearer $TOKEN" localhost:8080/auth/me
```

```json
{"subject":"token:1a2b3c4d","role":"viewer","tenant":"default","anonymous":false,"canWrite":false}
```

`subject` is the caller's name in the audit log: for a static token its fingerprint, never the
token; for someone signed in with SSO, `jwt:` and the `sub` their provider gave them.
`canWrite` is the server's own write check answered in advance: suppressions, tickets,
verdicts and fix PRs need `admin`. `apps` appears when reads are scoped to applications, and
`anonymous` is true for a caller with no credential - on an open instance, or a visitor to
a published one.

A request whose credential is turned away says why, in the shape of a GraphQL error on every
path:

```bash
curl -s -H "Authorization: Bearer $OLD_TOKEN" localhost:8080/auth/me
```

```json
{"errors":[{"message":"unauthorized: this credential has expired","extensions":{"code":"expired_credential"}}]}
```

| `code` | Status | What it means |
|---|---|---|
| `missing_credential` | 401 | No bearer token was sent. |
| `invalid_credential` | 401 | Not one this instance accepts. For an OIDC token, the engine's log says what does not fit: its audience, its issuer, its signature. If the log says nothing, the token was not a JWT, or another was refused within the same minute. |
| `expired_credential` | 401 | It was good, and its time is over. Right after signing in, it means that the engine's clock is ahead of the provider's. |
| `early_credential` | 401 | It is genuine, and its time has not come: the engine's clock is behind the provider's. |
| `insufficient_role` | 403 | The account is known, and nothing gives it a role. At most once a minute the engine's log says what the token has where it looks for one. See [who gets which role](#choosing-between-sso-and-static-tokens). |
| `no_tenant` | 403 | The token names no tenant, and this instance serves several. |
| `unverified_credential` | 503 | The identity provider's signing keys cannot be fetched now. Keys fetched in the last 24 hours stay good meanwhile, unless the backend restarts. |
| `locked` | 429 | This address sent too many different wrong credentials (`AUTH_LOCKOUT_THRESHOLD`). |

A 403 without a `code` turns no credential away. Either your role does not allow the action,
or you sent no credential to a published instance, and that call needs one: the gate, say, or
an AI answer. A 429 without one is the rate limit, and its `Retry-After` header says in how
many seconds to come back.

### Trying SSO end-to-end on a laptop (the bundled Keycloak)

An opt-in compose profile stands up a demo IdP, so the login gate can be exercised
without a cloud tenant. Its realm is called `demo`, and so are its one user and the password:

```bash
docker compose --profile app --profile sso up -d
```

Then put these in `.env`, run the same command again so that the backend and the dashboard
pick them up, and open <http://localhost:3000> → **Sign in with SSO**:

```bash
# Server-side validation - fetched by the BACKEND, over the compose network.
OIDC_JWKS_URL=http://keycloak:8080/realms/demo/protocol/openid-connect/certs
OIDC_ISSUER=http://localhost:8088/realms/demo
OIDC_AUDIENCE=perspectivegraph
# SPA-facing coordinates - used by the BROWSER, on the published port.
OIDC_CLIENT_ID=perspectivegraph
OIDC_AUTHORIZE_URL=http://localhost:8088/realms/demo/protocol/openid-connect/auth
OIDC_TOKEN_URL=http://localhost:8088/realms/demo/protocol/openid-connect/token
OIDC_LOGOUT_URL=http://localhost:8088/realms/demo/protocol/openid-connect/logout
```

**The two hosts differ on purpose**, and it is the step people get wrong. The JWKS is
fetched by the backend inside the compose network, so it uses the service name
(`keycloak:8080`). The issuer is a string *inside the token*, which Keycloak mints from
the address the browser used (`localhost:8088`) - so it has to match that one. They are
independent settings and they are meant to disagree. The Helm equivalent is
`values-sso-demo.yaml`, which splits them the same way.

**Where the role comes from.** The demo realm puts it in the token, with a hardcoded claim
mapper (`role: admin`). A real provider seldom has a `role` claim, but can send the groups your
directory already has, and `OIDC_GROUP_ROLES` maps those to `viewer`, `operator` or `admin`. An
account that neither gives a role to is signed in and sees nothing.
[Choosing between SSO and static tokens](#choosing-between-sso-and-static-tokens) has the
details.

Demo only: Keycloak runs `start-dev` with an in-memory database and an imported realm.

## Auth, multi-tenancy & audit (optional, but do it before production)

Every door is open by default for zero-config local dev - and the backend
**logs a loud warning** when it is. The trust layer:

- **Ingest webhooks (write path)** - HMAC-SHA256 of the request body, keyed by a
  **per-tenant** secret that never travels on the wire (GitHub/Stripe model).
  Senders add `X-PerspectiveGraph-Signature-V2: v2=<hex>` with
  `X-PerspectiveGraph-Timestamp: <unix seconds>`, and `X-Tenant: <id>`. The v2 signature
  covers the time, the method, the path, the parameters and the body, and each one is
  accepted once within ±5 minutes - so a captured request cannot be replayed, or
  re-attributed to another commit by rewriting `?sha=`. The older
  `X-PerspectiveGraph-Signature: sha256=<hex>` covers the body alone; it is refused
  unless `INGEST_HMAC_ACCEPT_V1=true`.
- **GraphQL API (read path)** - a bearer credential: a static token mapped to a
  role+tenant, or an **OIDC/JWT** (RS256/384/512 or ES256/384/512, verified against the
  JWKS - each algorithm only with a key of its own kind and curve; `role` and
  `tenant` claims). RBAC roles are `viewer` / `operator` / `admin`. An operator reads what a
  viewer reads and changes nothing: every change needs `admin`. GraphiQL is
  disabled when auth is on, and the dashboard asks its users to sign in.
  A query is read one way: a POST with a JSON body sent as `application/json`, or a GET
  with it in the URL; any other content type is refused with 415, before the body is read.
  While the API is open, the GraphiQL page loads its files from jsDelivr at pinned
  versions, each checked by the browser against its hash (Subresource Integrity), under a
  Content-Security-Policy that lets it run those files and nothing else, and sends no
  Referer, which would hand the CDN the query in its URL. The dashboard's nginx adds no
  policy of its own on `/graphql`, so the page opened from the dashboard runs under that
  one alone; `scripts/csp-check.py` holds both of the dashboard's nginx configs to it.
- **Multi-tenancy** - each tenant's assets live in their **own isolated graph**
  (a schema of plain tables or an Apache AGE graph, and a search index). Ingest routes by the
  authenticated tenant; queries are scoped to it. A tenant can never read or
  write another's data.
- **Immutable audit log - of *reads*, not just writes.** The tool is a map of how
  to breach the org, so *who looked at it* matters as much as who changed it. Every
  request and denial, **every view of the attack paths or the graph**
  (`view.attack_paths` / `view.graph` - with the path ids seen), and **every export**
  (`export.oscal` / `export.ndjson` - the moment the whole map leaves the tool) is
  appended to a **hash chain** (each record links to the previous via SHA-256, so
  tampering is detectable). It answers "who saw - or exfiltrated - which attack paths". A
  read made again within `AUDIT_READS_WINDOW` (a minute by default) is counted rather than
  written again: the first is recorded as it happens, and the window ends with one record
  saying how many times it was repeated, and when - so a polling dashboard does not write a
  record every five seconds.

  What it records, and what it does not, is [listed below](#what-the-audit-log-records).

  The log is the file `AUDIT_LOG_PATH` names, written by one backend. With
  `GOVERNANCE_BACKEND=postgres` it is in the database, where several replicas can write: a
  chain for each tenant and one for the system. The runbook says how to
  [verify the chain](../OPERATIONS.md#verifying-the-chain) and
  [how long its records are kept](../OPERATIONS.md#retention-and-rotation).

A backend with one tenant, signed reports, a token for the API and an audit log:

```bash
INGEST_HMAC_SECRET=$(openssl rand -hex 32) \
API_TOKENS=$(openssl rand -hex 16):admin \
AUDIT_LOG_PATH=./audit.log \
  make run-backend
```

In production, set `PG_ENV=production`: the backend then **refuses to start** unless
both the API and ingest are authenticated, so the permissive default cannot be
reached by forgetting to configure it. Same idea as the OIDC check - a
misconfiguration should be a startup error someone reads, not a warning scrolling
past in a log.

### What the audit log records

| Record | When |
|---|---|
| `api` | With authentication on, every request of a caller the API let in: who, which path, from which address. It is written before the answer, so it does not say how the request ended. |
| `view.attack_paths`, `view.graph` | Somebody read the attack paths or the graph. |
| `export.oscal`, `export.ndjson` | Somebody took an export. |
| `gate.impact` | The merge gate compared a change with the graph. `paths` is how many attack paths count against the change. |
| `suppress.put`, `suppress.delete`, `ticket.create`, `ticket.close`, `validation.put`, `validation.import`, `validation.delete`, `remediation.pr` | The change was made. |
| `remediation.branch` | A fix was written to a branch, at least in part, and its pull request could not be opened. |
| `ai.query`, `ai.summary`, `ai.explain` | Attack paths were sent to the model provider. `outcome` is `ok`, or `error` when no answer came back. |
| `auth.deny` | A request was refused: for its credential or its signature, for a change asked for without the role `admin`, or because a visitor has to sign in for the assistant and the merge gate. `reason` says which. `subject` is who asked, where the credential says so - also a token that the identity provider signed, and that has expired or has no role. Else it is `unknown`, and `hmac` for a report. |
| `auth.locked` | A request came from an address that is [locked out](#application-hardening). |
| `ingest` | A report arrived with a right signature. |
| `auth.lockout.alert` | The engine locked an address out (`remote`), after too many wrong credentials. |
| `exfil.alert` | One caller (`principal`) read or exported so much of the attack map within five minutes that [`EXFIL_ALERT_THRESHOLD`](#application-hardening) was reached. |
| `audit.anchor`, `audit.prune` | With `GOVERNANCE_BACKEND=postgres`: [where each chain ends](../OPERATIONS.md#verifying-the-chain), noted once an hour, and [how many old records were removed](../OPERATIONS.md#retention-and-rotation) after `AUDIT_RETENTION`. |
| `audit.gap` | In the file of `AUDIT_LOG_PATH`: how many records [could not be written](../OPERATIONS.md#when-the-log-cannot-write), and since when. |

A change refused for another reason - its content is wrong, or its path does not exist - leaves
only the `api` record. A change that was made always has a record of its own.

Not recorded are:

- requests over a rate limit: `API_RATE_RPS`, `INGEST_RATE_RPS`;
- the endpoints that need no credential: `/healthz`, `/metrics`, `/auth/config` and
  `/export/pubkey`;
- reports sent to an engine that checks no signature, because `INGEST_HMAC_SECRET` is not set;
- anything at all, when neither `AUDIT_LOG_PATH` nor `GOVERNANCE_BACKEND=postgres` is set.

### Choosing between SSO and static tokens

The two credential types are not interchangeable, and the difference that matters is
**how you take access away**.

**For people, use OIDC.** Revocation is your IdP's, which is where it belongs:
disable the account in Okta/Entra, their tokens expire on their own `exp` and no new
ones are issued. Nothing to redistribute, nothing to restart, and the audit trail
already records `jwt:<sub>` per request. This is the path to use for a team.

```bash
OIDC_JWKS_URL=https://your-idp/.well-known/jwks.json \
OIDC_ISSUER=https://your-idp/ \
OIDC_AUDIENCE=perspectivegraph \
  make run-backend
```

Issuer and audience are mandatory when JWKS is set - the backend refuses to start
without them, because a verifier that skips `iss`/`aud` accepts any token the
IdP ever minted, including ones meant for a different relying party.

**Then decide who gets which role, because signing in does not.** A token proves who
someone is; this tool's data is a map of how to attack the organisation, so an SSO
subject with no role gets **no access** until something grants it. Enterprise IdPs keep
that decision in group membership - neither Okta nor Entra mints a `role` claim unless
somebody builds a custom mapping inside the IdP first - so map the groups you already
have:

```bash
OIDC_GROUP_ROLES=pg-viewers=viewer,pg-secops=admin,pg-admins=admin
```

The team that triages, `pg-secops` here, needs `admin`: suppressions, tickets, verdicts and fix
pull requests are changes.

- **The provider has to be told to send the groups**, on its side. In Entra: *Token
  configuration*, *Add groups claim*; it sends object ids, not names, so map those. In Okta: a
  groups claim on a custom authorization server. In Keycloak: a *Group Membership* mapper on
  the client. It sends a group's whole path unless you turn *Full group path* off, so map the
  path: `OIDC_GROUP_ROLES=/pg-admins=admin`. With it off, any subgroup called `pg-admins`,
  wherever it sits, gives the same role.
- A subject in **several** mapped groups gets the **highest** role among them, which is
  what adding someone to the admins group already means to whoever granted it.
- A `role` claim, if your IdP does mint one, still works and is taken together with the
  groups - the higher of the two wins. Both come from the same signed token, so
  preferring one would buy no security, only surprise.
- The role claim has to be one text: `viewer`, `operator` or `admin`. A list is read only as
  groups. An app role in Entra arrives as a list, in the claim `roles`. For one with the value
  `pg.admin`, set `OIDC_GROUPS_CLAIM=roles` and `OIDC_GROUP_ROLES=pg.admin=admin`.
- An entry that does not parse is **dropped and logged at error level**. Silently
  ignoring `pg-admins=administrator` would leave the group granting nothing, which reads
  as a working configuration to whoever wrote it and as a broken login to whoever is
  locked out.
- Claim names are configurable for directories that namespace them
  (`OIDC_GROUPS_CLAIM=https://acme.example/groups`, and the same for `OIDC_ROLE_CLAIM`,
  `OIDC_TENANT_CLAIM`, `OIDC_APPS_CLAIM`). The group claim is read whether it arrives as
  a JSON array or a delimited string.
- `OIDC_DEFAULT_ROLE=viewer` grants a role to **everyone the IdP authenticates**. That is
  a legitimate configuration when the IdP application is already restricted to the right
  people, and a serious widening otherwise - so it is off by default and startup warns
  when it is on.

**For machines, use static tokens** - CI jobs, an ingest sender, a scripted
integration. Give each one its own entry so it can be withdrawn alone, always set an
expiry, and store the hash rather than the value. An entry is `token:role:tenant:expiry:apps`,
and with `sha256$…` as its token it holds the digest alone:

```bash
API_TOKENS='sha256$9f2b…:operator:acme:2027-12-31,sha256$41ac…:viewer:acme'
```

A token is any string that is hard to guess and contains no `:` or `,`; nothing is
registered anywhere. Generate one, keep only its digest in the configuration, and hand the
token itself to the client, which sends `Authorization: Bearer` and the token. Take the digest
with `printf`: `echo` adds a newline, and the digest is another. A Mac without `sha256sum` has
`shasum -a 256`:

```bash
TOKEN=$(openssl rand -hex 32)
printf '%s' "$TOKEN" | sha256sum
```

The digest goes behind `sha256$` in the entry, `9f2b…` here:

```bash
API_TOKENS='sha256$9f2b…:viewer:acme:2027-12-31'
```

**In a Compose `.env` file, keep the single quotes** (or write `sha256$$…`). Compose expands
`$` in `.env` values, so an unquoted `sha256$9f2b…` reaches the backend as `sha256:viewer`
with the digest gone - and all it says is a warning about an unset variable. Then check what
each token resolves to before handing it over:

```bash
curl -s -H "Authorization: Bearer $TOKEN" https://pg.example.com/auth/me
```

- `"invalid_credential"`: a wrong token, or its entry was dropped at startup (the log says why).
- `"expired_credential"`: past the expiry in its entry.
- `"anonymous": true`: the API is not checking credentials at all.
- Anything else is what this token grants: its role, tenant and apps.

The honest limit: `API_TOKENS` is read **once at startup**. Withdrawing a static
token before its expiry means restarting the process. On Kubernetes `helm upgrade` does
that when `auth.apiTokens` changes; after a change in a Secret of your own, run
`kubectl rollout restart` ([when it is needed](kubernetes.md#changing-a-value-later)). That
is acceptable for machine credentials on a scheduled rotation, and
it is the reason people should be on OIDC, where disabling the account is enough: the
token already issued ends at its own time, no other follows, and this service is not
involved at all.

## Container & compose hardening

The images and the compose stack are built to the bar you'd expect in a review:

- **Small images, from pinned inputs.** The backend is a multi-stage build → a static
  (CGO-off, `-trimpath`, stripped) binary of about 35 MB (13 MB compressed) on
  `distroless/static:nonroot` - **no shell, no package manager, no root.** The dashboard is a
  Vite build served by nginx on `alpine-slim`, without the optional modules. Every base image
  (incl. Postgres/AGE, OpenSearch, and the chart's NATS) is **pinned by SHA-256 digest**, not a
  floating tag, so every build starts from the same bases.
- **Least privilege at runtime.** Every compose service sets
  `no-new-privileges:true`; the backend additionally runs `read_only: true`,
  `cap_drop: [ALL]`, non-root, with a `tmpfs` `/tmp` - it writes only to its volume.
- **No accidental exposure.** All published ports bind to `127.0.0.1`, so a laptop
  demo never puts Postgres/OpenSearch/the API on the LAN. The event bus runs inside the
  backend and listens on no port at all. OpenSearch's demo security plugin is explicitly
  disabled only behind the opt-in `search` profile.
- **Real health gating.** The backend ships a `healthz` subcommand (the distroless
  image has no shell/curl) used as its Docker `HEALTHCHECK`; the dashboard waits on
  `condition: service_healthy`, which in turn waits on Postgres being healthy -
  so `make up-full` comes up in the right order, every time.
- **CI scans the supply chain** - `govulncheck`, `npm audit`, and a Trivy image scan
  gate the build. `npm audit` fails on any high or critical advisory: in the
  dashboard's production dependencies without exception, and in build tooling unless
  the package's `audit-exceptions.json` names it, with the reason it does not apply
  and a date by which it must be looked at again. Plus an **AGE store integration
  job** (Postgres+AGE service container) that exercises the real, hand-written
  Cypher path - including an injection round-trip - that unit tests with the
  in-memory store can't cover (see
  [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)).

### Application hardening

Beyond the container surface, the backend itself is built defensively:

- **Cypher injection defense (AGE store).** No value is written into a Cypher
  statement: ids, names, property values and timestamps are bound as parameters, so
  attacker-influenceable scanner output (image tags, IAM role names, file paths) is
  never parsed as Cypher or SQL. What AGE cannot take as a parameter stays in the text,
  bounded: labels and edge types are validated against the ontology allowlist, graph
  names against a strict identifier pattern, and property names are backtick-quoted
  with any backtick escaped. A test writes hostile values and property names through a
  real AGE database and reads them back unchanged.
- **Per-IP rate limiting.** Token-bucket caps on the ingest webhook and the API
  (`INGEST_RATE_RPS` / `API_RATE_RPS`) blunt floods before any work is done.
- **Transport timeouts.** Both HTTP servers set explicit `ReadHeader`/`Read`/
  `Write`/`Idle` timeouts (Go's defaults are *none*), so slow-client / Slowloris
  connections can't pin resources; outbound clients (JWKS, forge APIs, webhooks)
  are timeout-bound with size-capped response reads.
- **CORS allowlist, not `*`.** `CORS_ALLOWED_ORIGINS` echoes only allow-listed
  browser origins (default: the dev/demo dashboards), so a page an analyst visits
  can't probe the API. **Fail-closed OIDC:** with `OIDC_JWKS_URL` set, the backend
  refuses to start without `OIDC_ISSUER` and `OIDC_AUDIENCE` (no unvalidated iss/aud).
- **Self-applied SAST.** CI runs `gosec` (static security analysis of the tool's
  own Go) and `gitleaks` (secret scan) alongside `govulncheck` + Trivy - a security
  tool held to the bar it sets.
- **At-rest encryption of triage and audit records.** `STORE_ENCRYPTION_KEY`
  encrypts the file-backed governance stores (suppressions/tickets/validations/history)
  **and the audit log** with AES-256-GCM, so a stolen volume doesn't hand over what people
  decided and who looked at what. **It does not encrypt the graph**, the attack map itself:
  give the database, its disk and its dumps encryption of their own. With
  `GOVERNANCE_BACKEND=postgres` the four stores are in that database too, and the key seals
  only the details of each audit record. AES-GCM also authenticates what it
  opens, so with the key set a record it did not seal is **refused**, not read:
  someone who can write to the volume without the key cannot add a suppression, or
  rewrite the audit chain, whose hashes carry no key. Stores written before the key
  are sealed once, with the engine stopped - `perspectivegraph seal-stores`
  (`-dry-run` lists what it finds) - or by one start with `STORE_SEAL_EXISTING=true`.
  Use a random key of 64 hex characters: a passphrase becomes the key through a
  single SHA-256, so whoever holds a backup can test guesses at hashing speed, and
  `PG_ENV=production` refuses one.
- **Signed exports.** With `EXPORT_SIGNING_KEY` (Ed25519) the OSCAL/SIEM exports
  carry a detached signature (`X-PerspectiveGraph-Signature`); a consumer fetches
  the public key at **`GET /export/pubkey`** and verifies integrity + origin.
- **Abuse detection on its own data.** Many different wrong credentials from one IP
  trigger a temporary **lockout** (`AUTH_LOCKOUT_THRESHOLD`, HTTP 429). The same one sent
  again counts once, and an expired one not at all: that is a tab left open, not somebody
  guessing, and everybody behind the same proxy would be shut out with it. An unusual volume of
  attack-path reads/exports by one principal raises an **exfiltration alert**
  (`EXFIL_ALERT_THRESHOLD`) - both logged and written to the audit log.
- **Token lifecycle & object-level RBAC.** API tokens take an optional **expiry**
  (`token:role:tenant:YYYY-MM-DD`) and can be stored **hashed** (`sha256$<hex>`) so
  the live secret never sits at rest; a token (or OIDC `apps` claim) can be scoped
  to a set of **applications**, restricting *reads* (paths, graph, violations,
  exports, search) to those apps. It bounds **writes** too: the governance records -
  suppressions, tickets, validations - are keyed by attack-path id, and a scoped
  principal may only act on a path within its own applications. That half was missing
  and a self-assessment found it: the boards were scoped by tenant alone, so one team's
  admin could suppress another team's path - hiding a real finding from the people
  responsible for it. The numbers follow the reads: the counts of routes and violations, the plan
  and the risk, which is simulated on the part of the graph that belongs to those apps or is
  connected to them. One residual is deliberate: what measures the whole tenant is not scoped, and
  names nothing. That is the **calibration and precision/recall aggregates**, `status`, and
  `history` with its trend, repair times and ages.
- **Fail-loud persistence.** `GRAPH_STRICT=true` refuses to start if the graph's
  PostgreSQL is unreachable instead of silently falling back to the non-persistent in-memory
  store. An event that cannot be written is tried again for an hour, and then goes to a
  **dead-letter stream**, not the void.
- **Large estates arrive whole.** An event over the bus's message limit (1 MiB on a
  default NATS) is split into chunks, nodes first; a large cluster or account used to be
  refused at ingest with a 502. The ingest response names the request's batch, and
  `ingestBatch(id)` says when all of it has reached the graph - the merge gate waits for
  that before it trusts a verdict.
- **Edges wait for their nodes.** An edge whose endpoint has not arrived - from another
  feed, or another chunk - is parked, and lands in the write that brings the endpoint.
  It used to be redelivered with its whole event for four minutes and then dropped.
  A parked edge waits up to 7 days; `perspectivegraph_graph_pending_edges` counts them.
- **A bounded bus.** A handled event leaves the stream as soon as it is acknowledged;
  `NATS_MAX_AGE` (default `168h`) caps how long an unhandled one waits, and how long a
  dead-lettered one is kept. A dropped connection is retried for as long as it takes,
  and a NATS that comes back empty gets its stream and consumer recreated.
- **No half-alive process.** A listener that cannot bind, or a bus connection or
  consumer that stops for good, ends the process with an error instead of a log line,
  so the orchestrator restarts it rather than routing to a replica that has lost part
  of itself.
- **Observability built in.** Prometheus metrics at **`GET /metrics`** (ingest /
  normalize / analyzer-pass timing / dead-letters / bus connection + Go runtime), so
  you don't operate it blind.
- **Throughput.** Both PostgreSQL stores use a real connection pool (not a single
  pinned connection) and write each event in **one transaction**; plain tables find
  each row by its primary key, and AGE looks vertices up by id through a per-label
  index - so an event's cost grows linearly with its size (on AGE, 5,000 nodes and
  edges each in under ten seconds on a laptop; see
  [SCALE.md](../SCALE.md#writing-an-event)).
- **Concurrent replicas converge.** Writes to one tenant's graph take a
  transaction-scoped advisory lock, so two replicas writing the same asset at once
  update one vertex instead of creating two.
- **Queryable graph, honest traversal.** Node and edge properties are stored as
  **native agtype** (the graph is queryable in Cypher, not a JSON blob). Path
  finding uses the **in-process Dijkstra by default** - polynomial and bounded. A
  DB-side Cypher finder is an **opt-in** (`ANALYZER_DB_PATHS`): since AGE has no
  weighted shortest-path it *enumerates* paths (unbounded worst-case), so it's
  safe-railed with a `statement_timeout` + `LIMIT` and falls back to Dijkstra on a
  runaway query. Legacy JSON-blob data is still read, so upgrades don't lose paths.
- **Replica-safe side-effects.** Run more than one backend replica, and one of them acts for
  each tenant: it alone sends the drift alerts, and the comments and statuses on pull requests.
  With `GOVERNANCE_BACKEND=postgres` that is the holder of the tenant's lease (a Postgres
  advisory lock with automatic failover), which also analyses the tenant while the others serve
  its passes. Without it, it is the elected **leader**, for every tenant. The connectors always
  run on the leader alone. No external coordinator. An alert is sent again when the receiver's
  answer is lost, so it can arrive twice; without a governance database one can also be lost, or
  come twice, as the lead passes on ([SCALE.md](../SCALE.md#scaling-out-replicas)).

> Hardening is layered, not absolute: the default Postgres password and open
> auth are deliberate **local-dev** defaults (the backend logs a loud warning).
> Set `POSTGRES_PASSWORD`, `INGEST_HMAC_SECRET` and `API_TOKENS`/OIDC before any
> shared or production deployment - see [`.env.example`](../../.env.example).
