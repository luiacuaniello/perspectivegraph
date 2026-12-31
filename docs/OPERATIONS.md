# Operations & production hardening

The bundled `docker compose` stack is tuned for a **demo**: local database, no auth, no TLS,
best-effort persistence. The Helm chart runs the production profile by default, and does not
render without credentials. This runbook is what changes for a real deployment. It
complements, and does not repeat, the [threat model](THREAT-MODEL.md) (trust boundaries +
operator checklist), the manual's
[Application hardening](manual/security.md#application-hardening), and
[SECURITY.md](../SECURITY.md).

Environment-variable names below are the actual configuration keys (see
`backend/internal/config`).

## 1. Demo vs production - what actually changes

| Concern | Demo (`docker compose`) | Production |
|---|---|---|
| Database | bundled Postgres+AGE image | external, encrypted PostgreSQL, the graph in plain tables: a managed one will do (§3) |
| API auth | open | `API_TOKENS` and/or OIDC (`OIDC_*`) required |
| Ingest auth | open | per-tenant HMAC (`INGEST_HMAC_SECRETS`) + `INGEST_RATE_RPS` |
| Transport | plaintext | TLS in-app (`TLS_CERT_FILE`/`TLS_KEY_FILE`) or at the ingress; `POSTGRES_SSLMODE`; `NATS_TLS_*` |
| Secrets | env vars in compose | secret manager / mounted files, never inline |
| Exposure | localhost | behind a gateway/WAF; network policy between components |

## 2. Secure configuration reference

Turn these on for any deployment reachable beyond a trusted boundary:

| Setting | Example | What it is |
|---|---|---|
| `API_TOKENS` | `s3cr3t:admin,0th3r:viewer:acme:2027-12-31` | Tokens for the API: the token, its role, and after those a tenant and a last day if you want them. An operator reads what a viewer reads; every change needs `admin`. An entry that does not parse is dropped, with a line in the log. With `PG_ENV=production` and none left, the backend refuses to start rather than serve an open endpoint. |
| `OIDC_ISSUER` | `https://idp.example.com/realms/pg` | SSO, in place of tokens or beside them, with `OIDC_JWKS_URL`, `OIDC_AUDIENCE`, `OIDC_CLIENT_ID`, `OIDC_AUTHORIZE_URL`, `OIDC_TOKEN_URL` (the dashboard's container needs that one too) and `OIDC_SCOPES`. |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | How many different wrong credentials one address may send in five minutes before it is locked out for fifteen. |
| `INGEST_HMAC_SECRETS` | `acme:a-long-secret` | The secret each tenant signs its reports with, as `tenant:secret`, several with commas. With one tenant, `INGEST_HMAC_SECRET`. |
| `INGEST_RATE_RPS` | `50` | Reports a second taken from one address. |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | `/etc/pg/tls/tls.crt` | HTTPS in the backend itself, unless the ingress ends TLS. |
| `POSTGRES_SSLMODE` | `verify-full` | Never `disable` in production. |
| `NATS_TLS_CA` | `/etc/pg/nats/ca.crt` | TLS to the bus, with `NATS_TLS_CERT` and `NATS_TLS_KEY`. |
| `SCRUB_INGEST` | `true` | Takes credentials that a scanner's output carries by accident out of it, before it reaches the graph. On unless you turn it off. |
| `CORS_ALLOWED_ORIGINS` | `https://dashboard.example.com` | The origins whose pages may call the API from a browser. |

Least privilege for the outbound integrations: give connectors a read-only cloud role
(`AWS_CONNECTOR_MODE=sdk` + a role with AWS's `SecurityAudit` policy), scope `GITHUB_TOKEN`
to the target repo only, and leave `ANTHROPIC_API_KEY`/`HF_TOKEN` unset unless you accept
sending attack-path context to that provider.

Token scope is the second line, not the first. **`REPO_ALLOWLIST` is the first**, because
the *destination* of a forge write comes from an ingested node property rather than from
your configuration - so it is chosen by whoever can post an event, which includes every
scanner holding the ingest HMAC key. Name the repositories explicitly, one by one or with an
owner and `*`:

```bash
REPO_ALLOWLIST='acme/payments-api,acme/*'
```

Empty refuses every real write. The pairing matters: the allowlist bounds where the
engine *asks* to write, the token scope bounds what the forge *lets* it write, and
neither alone is sufficient.

Three ready-to-use hardened profiles apply the settings above:

- **Kubernetes (recommended):** `deploy/helm/perspectivegraph/values-production.yaml` -
  auth + ingest HMAC on, an external PostgreSQL with `sslMode: verify-full`, TLS at the
  ingress, durable audit log, and secrets sourced from your own manager
  (`secrets.existingSecret`, e.g. Vault / Sealed Secrets / External Secrets).

  The chart comes from the registry, so a production cluster needs no git checkout. The
  profiles ship **inside** the chart: pull it once, and the values files are in the folder
  `perspectivegraph`, to edit and keep under your own change control. The Secret the profile
  names has to exist before the install:

  ```bash
  helm pull oci://ghcr.io/luiacuaniello/charts/perspectivegraph --untar
  helm upgrade --install perspectivegraph ./perspectivegraph \
    -f perspectivegraph/values-production.yaml \
    --set postgres.externalHost=db.internal --set ingress.host=pg.example.com
  ```

  It is cosign-signed; verify it before it runs (see the
  [manual](manual/kubernetes.md)). In a git checkout the chart is the folder
  `deploy/helm/perspectivegraph`.

- **One machine (a VM with Docker and a DNS name):** `make prod-init DOMAIN=<name>` - every
  credential generated as a file, TLS from Caddy with a certificate it renews, the event
  bus inside the backend with no port, the governance state in the database, and a dump
  every day whose restore CI runs on every change.
  [Production on one machine](manual/single-vm.md) is the procedure around it. It runs the
  bundled database, so it is the profile for an estate one machine can hold, not for one
  that needs a database you can fail over.

- **Docker Compose, assembled by hand:** `.env.production.example` (copy to `.env`,
  fill in, `chmod 600`) - for when the pieces above are ones you already run, or the
  backend serves TLS itself with a certificate of yours.

  ```bash
  cp .env.production.example .env && chmod 600 .env
  ```

  Fill it in, then start the stack:

  ```bash
  docker compose --profile app up -d
  ```

  As it is written, the file runs the bundled database. For one of your own, set
  `POSTGRES_DSN` in it (§3).

  What `.env` cannot hold, a mount, goes in a `docker-compose.override.yml` beside it, which
  Compose reads on its own as long as no `-f` flag or `COMPOSE_FILE` names the files. For the
  certificate, with `tls.crt` and `tls.key` in `./tls`, and `TLS_CERT_FILE` and `TLS_KEY_FILE`
  set in `.env`:

  ```yaml
  services:
    backend:
      volumes:
        - ./tls:/etc/pg/tls:ro
  ```

  The dashboard then calls the API over HTTPS too, and checks that certificate. Set
  `BACKEND_TLS_NAME` to the name the certificate is for. If no public authority issued it,
  mount the certificate of the one that did into the `frontend` service in the same way, and
  set `BACKEND_CA_FILE` to that file.

### Keeping secrets out of the environment

Every credential above also accepts a **`<KEY>_FILE`** variant holding the *path* to a
file with the value: `API_TOKENS_FILE`, `INGEST_HMAC_SECRET_FILE`,
`POSTGRES_PASSWORD_FILE`, `STORE_ENCRYPTION_KEY_FILE`, `EXPORT_SIGNING_KEY_FILE`,
`GITHUB_TOKEN_FILE`, `GITLAB_TOKEN_FILE`, `ANTHROPIC_API_KEY_FILE`, `HF_TOKEN_FILE`, and
the rest.

Use them. The process environment is one of the least private places on a Unix host:
anything that can read `/proc/<pid>/environ` sees it, `docker inspect` prints it in full
to anyone in the `docker` group, it lands in crash dumps, and every child process
inherits it. A mounted file keeps the value out of all of that, and it is what makes
Docker secrets, Swarm secrets, a Vault Agent sidecar and a Kubernetes Secret mounted as a
volume work without the credential ever passing through the environment.

**Docker.** On one machine, `make prod-init` creates the files and
[`docker-compose.vm.yml`](../docker-compose.vm.yml) mounts every one - see
[Production on one machine](manual/single-vm.md). In a stack you assemble yourself, create
them:

```bash
mkdir -p secrets && chmod 700 secrets
printf '%s' "$(openssl rand -hex 32)"        > secrets/ingest_hmac_secret
printf '%s' "tok-$(openssl rand -hex 16):admin" > secrets/api_tokens
printf '%s' "$(openssl rand -hex 32)"        > secrets/postgres_password
printf '%s' "$(openssl rand -hex 32)"        > secrets/store_encryption_key
chmod 644 secrets/*
```

and mount each as `docker-compose.vm.yml` does, in a `docker-compose.override.yml`. For one
of them:

```yaml
services:
  backend:
    environment:
      API_TOKENS_FILE: /run/secrets/api_tokens
      API_TOKENS: ""     # so a value left in .env cannot win over the file
    secrets: [api_tokens]
secrets:
  api_tokens:
    file: ./secrets/api_tokens
```

The files are 644 and the directory 700, and not the other way round: Compose mounts each
file with the host's owner and mode, and the containers open them as their own users - the
backend as uid 65532, Postgres as 999 - so on Linux a 600 file of yours is one neither can
read, and the backend refuses to start. The directory is what keeps other users of the
machine out. (Docker Desktop maps ownership, which hides the difference on a laptop.)

`docker-compose.vm.yml` mounts each file at `/run/secrets/…`, points the matching `*_FILE`
variable at it, blanks the environment-borne version so a stale value cannot win, and sets
`PG_ENV=production`. `secrets/` is gitignored. Verify with
`docker inspect perspective-backend | grep -i secret` - you should see only paths.

**Kubernetes.** The chart already provisions a Secret and consumes it with
`secretKeyRef`; set `secrets.existingSecret` to bring your own from External Secrets,
Sealed Secrets or Vault. It has no value for the `*_FILE` variables: on Kubernetes they are
for manifests of your own, which mount that Secret as a volume.

**A `<KEY>_FILE` that is set but unreadable stops the process.** That is deliberate: an
operator who mistypes a mount path would otherwise start cleanly with no credential at
all - and "no API token" is not an error, it is the demo profile - which is exactly the
open deployment the mount was meant to prevent. A trailing newline is stripped (secret
managers add one); nothing else is touched, so a passphrase may begin or end with a space.

### Changing a credential

The backend reads its credentials when it starts, so a new value counts from its next
restart: `docker compose --profile app up -d` after a change in `.env`, `docker compose restart
backend` after a change in a secret's file. (Without `--profile app` the first one leaves the
backend as it is, except on the single-VM recipe, whose `.env` names the profile.) On Kubernetes `helm upgrade` replaces the pods, except in
[two cases where you restart them](manual/kubernetes.md#changing-a-value-later).

- **`API_TOKENS`** holds several. Add the new token, restart, move the clients to it, then
  take the old one out and restart again.
- **`INGEST_HMAC_SECRET`, `INGEST_HMAC_SECRETS`:** one secret per tenant, so the old and the
  new one are never accepted side by side. Change it on the backend and on every sender at
  the same time. A report still signed with the old one is refused with 401 and has to be
  sent again: the backend's log names its source and its sender's address. A merge-gate run
  that falls in between fails, and can be repeated.
- **`STORE_ENCRYPTION_KEY`** can only be changed by giving up what it has sealed. No command
  opens with one key and seals with another. With file governance that is triage, tickets,
  verdicts, history and the audit log: with a new key the backend does not start on them. To
  start again without them, move the files away and keep the old key with them. With
  `GOVERNANCE_BACKEND=postgres` it is the audit log alone: the backend starts, but the records
  written before cannot be read any more, and `verify-audit` fails.
- **`POSTGRES_PASSWORD`:** change it in the database first, with `ALTER ROLE` or `\password` in
  `psql`, then in the backend's setting. The bundled database reads the setting only when it
  creates its data.
- **`NATS_PASSWORD`**, where the bus asks for one: change it on the bus and on the backend at
  the same time, and restart both. A backend with another password than the bus does not start.
- **The certificate in `TLS_CERT_FILE`:** restart the backend after each renewal, before the old
  one expires. If it is self-signed, restart the dashboard too: it checks the backend against that
  same certificate. The certificates for NATS and PostgreSQL are read again at each new connection.
- **`EXPORT_SIGNING_KEY`:** keep the old public key (`GET /export/pubkey`). Exports signed
  before the change verify only with that one.
- **`GITHUB_TOKEN`, `GITLAB_TOKEN`, `ANTHROPIC_API_KEY`, `HF_TOKEN` and the webhook
  addresses:** replace the value and restart.
- **The keys an identity provider signs with** need nothing from you: the backend reads them
  again from `OIDC_JWKS_URL` when a token names one it does not know.

## 3. The database: PostgreSQL + Apache AGE

The graph lives in PostgreSQL, kept one of two ways, which `GRAPH_STORE` picks
([ADR 0001](adr/0001-graph-storage.md)):

- **In plain tables**, a schema per graph: the default since 1.44.0. Any PostgreSQL holds
  them, managed or not: no extension, no image of its own, no superuser.
- **In the [Apache AGE](https://age.apache.org) extension**, as every install kept it before
  there was a choice. **AGE is deprecated, and 2.0.0 removes it.** Few managed services
  offer it, so where the database runs decided whether this way was open at all.

The default, `auto`, keeps an install where its graphs are: in AGE while AGE holds them and
the plain tables none, and in plain tables otherwise - a new install among them, even on a
PostgreSQL with AGE installed, as the bundled image and CloudNativePG are. It decides for the
whole install, not tenant by tenant, so a tenant new to an install on AGE gets its graph in
AGE too; and when both stores hold graphs of the install, it refuses to start until
`GRAPH_STORE` says which one is meant. An install still on AGE says so in a warning at every
start and on `/metrics` (§6). Its graph moves to plain tables with
`perspectivegraph copy-graph` ([UPGRADING](UPGRADING.md#the-graph-in-plain-tables)).

### Where you can actually get one

| Where | Plain tables | AGE | What it costs you |
|---|---|---|---|
| **AWS RDS / Aurora PostgreSQL** | **yes** | no | Managed: replicas, failover and backups are the service's. AGE is not on its extension allow-list |
| **Google Cloud SQL / AlloyDB** | **yes** | no | Managed, as above. AGE is not in its supported-extensions list |
| **Azure Database for PostgreSQL flexible server** | **yes** | **yes** (PostgreSQL 16, 17 and 18) | Managed, as above. AGE is turned on with two server parameters (recipe below); Azure's in-place major-version upgrade does not support it on every version: check its list before you upgrade |
| **CloudNativePG** in your cluster - `postgres.cloudnativepg.enabled` in the chart | yes | yes | Replicas, failover, verified TLS and backups to object storage, run by the operator. The storage, the operator's upgrades and restore drills are yours ([Kubernetes](manual/kubernetes.md#a-production-database-cloudnativepg)) |
| **Self-managed** on Kubernetes or a VM | yes | yes | Backups, failover, patching and TLS become yours. For AGE, the `apache/age` image or the one this project builds in `deploy/postgres`, which preload the extension |
| The bundled `perspectivegraph-postgres` container | yes | yes | **Demo only.** Not sized, backed up or tuned for production, whatever its vulnerability report says |

So on AWS and GCP a managed database is open to you, with the graph in plain tables; AGE
there means running PostgreSQL yourself - on Kubernetes, under CloudNativePG, which the chart
sets up - and with AGE deprecated, only an install whose graph is still in it has a reason
to. One thing makes either a smaller decision than it looks: the graph is **derived**
state - every node and edge is reconstructible by re-ingesting the feeds. That holds for the
graph only. With `GOVERNANCE_BACKEND=postgres` the same database holds triage, tickets,
verdicts, history and the audit log, which no feed brings back, so back it up (§4).

### What the engine needs of it

Tested against **PostgreSQL 17**, both stores on the images the chart deploys - bundled and
under CloudNativePG, with AGE 1.7.0 installed - which the CI integration job runs too, and
plain tables without AGE, on the image the AGE one is built from. Other combinations are not
tested here.

**The role does not need to be a superuser.** For plain tables, a role that owns the database
needs no grant. Any other role needs two; run them as an administrator, connected to that
database:

```sql
GRANT CONNECT, CREATE ON DATABASE perspectivegraph TO perspective;
GRANT USAGE, CREATE ON SCHEMA public TO perspective;
```

- The first is for the graph: the backend creates a schema for each tenant's graph, and owns
  it.
- The second is for `GOVERNANCE_BACKEND=postgres`, which more than one replica needs. In a new
  install its tables - triage, tickets, verdicts, history, the audit log - are created in
  `public`, where PostgreSQL 15 and later let only the database's owner create any. Without
  the grant the backend stops at its start with `permission denied for schema public`.

Do not take them back after the first start: the backend needs both at every start. To make
the role the owner instead, run `ALTER DATABASE perspectivegraph OWNER TO perspective;`.

An install whose graph is still in AGE needs two more:

```sql
GRANT USAGE ON SCHEMA ag_catalog TO perspective;
GRANT SELECT ON ag_catalog.ag_graph, ag_catalog.ag_label TO perspective;
```

And with AGE the connection needs the library actually loaded, which happens only two
ways:

- the role may run `LOAD 'age'` - a **superuser-only** command, which is what the bundled
  demo does and what no managed service permits; or
- **`age` is in `shared_preload_libraries`**, so the library is present before the session
  opens. The bundled image does this by default; Azure exposes it as a parameter.

The backend works out which of the two it is on the first query and adapts. Check what you
have with:

```sql
SELECT extversion FROM pg_extension WHERE extname = 'age';   -- is it installed
SHOW shared_preload_libraries;                                -- is it preloaded
```

**Let the backend create its own graph.** Each graph is a schema owned by whoever created
it - AGE's `create_graph`, or the backend for plain tables - and a role that does not own
that schema is refused on the first write with `permission denied for schema ...`. If an
administrator pre-creates the graph, hand it over with `ALTER SCHEMA <graph> OWNER TO <role>`
(and the tables in it) rather than leaving the engine a tenant in someone else's schema.

### Azure Database for PostgreSQL

Plain tables need nothing here but the first two grants above. The steps below turn AGE on,
which only an install whose graph is still in it needs:

1. On the server's **Parameters** blade, add `AGE` to **`azure.extensions`** and to
   **`shared_preload_libraries`**, and save. The server restarts to load the library.
2. Connect to the database and run `CREATE EXTENSION IF NOT EXISTS age CASCADE;`.
3. Apply the grants above and point the backend at it.

Do **not** run `LOAD 'age'` by hand there: with the library preloaded it does not quietly
succeed, it fails with a privilege error.

### Self-managed

On Kubernetes, the chart can hand the database to the CloudNativePG operator, which takes
most of the list below off you - see
[A production database: CloudNativePG](manual/kubernetes.md#a-production-database-cloudnativepg).
Otherwise run PostgreSQL - any image, for the graph in plain tables; for a graph still in
AGE, `ghcr.io/luiacuaniello/perspectivegraph-postgres`, `apache/age` or your own build of
the extension - as a StatefulSet, under another PostgreSQL operator, or on a VM. Whatever
you pick, the list of things you have just taken on is the same, and none of it is optional
for production: backups with a tested restore (§4), a replica and a failover path, patching
for PostgreSQL (and AGE, while you keep it), TLS, and monitoring. §4 covers backup and
restore; the demo image is not a starting point for any of it.

### Pointing the backend at it

The connection carries the attack map: encrypt it, and check who answers, with
`sslmode=verify-full`. The certificates of Amazon RDS, Aurora and Cloud SQL come from an
authority of their own, and without it the backend does not start. In the chart
`postgres.caSecret` names the Secret that holds it
([how](manual/kubernetes.md#transport-security-tls--data-in-transit)); elsewhere add
`sslrootcert=<file>` to the DSN.

```bash
POSTGRES_DSN='postgres://user:pass@db.internal:5432/perspectivegraph?sslmode=verify-full'
```

In place of the DSN there are `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`,
`POSTGRES_PASSWORD` and `POSTGRES_SSLMODE`. `POSTGRES_DSN_FILE` or `POSTGRES_PASSWORD_FILE` names a
file instead, which keeps the password out of the environment.

Under Docker Compose use `POSTGRES_DSN`. `docker-compose.yml` sets `POSTGRES_HOST` and
`POSTGRES_PORT` itself, to its own database, so a value for them in `.env` changes nothing.
That database starts all the same, and stays empty.

### Emptying a graph, and removing an AGE graph

The graph is built from the feeds: it can be emptied and filled again, and an AGE graph can go
once its copy in plain tables has proved itself. The decisions - triage, tickets, verdicts,
history and the audit log - cannot be built again, and with `GOVERNANCE_BACKEND=postgres` they
are in the same database. So take a backup first (§4), stop the backend, and connect as the
database user the backend uses. Each tenant other than the default one has a graph of its own:
`perspective_<tenant>` in place of `perspective`.

**To empty a graph in plain tables**, delete its schema. The backend makes a new one when it
starts. If the install still has an old AGE graph, remove that one first, or the next start goes
back to it:

```sql
DROP SCHEMA tables_perspective CASCADE;
```

**To empty a graph in AGE**, delete what is in it (without `LOAD 'age'` where the library is
preloaded, as on Azure). The next start then keeps the graph in plain tables, unless
`GRAPH_STORE=age` is set:

```sql
LOAD 'age'; SET search_path = ag_catalog, "$user", public;
SELECT * FROM cypher('perspective', $$ MATCH (n) DETACH DELETE n $$) AS (gone agtype);
```

**To remove an AGE graph**, do not run AGE's `drop_graph` alone. It deletes the graph's schema
and everything in it, and the decisions are often there too: by default the graph and the
database user are both called `perspective`, and PostgreSQL creates a table in the schema with
its user's name when there is one. This moves them out, removes the graph, and gives them a
schema of the same name, where the backend finds them. It is one transaction: if a step fails,
nothing has changed.

```sql
BEGIN;
CREATE SCHEMA perspective_kept;
DO $$
DECLARE t regclass;
BEGIN
  -- every table that is neither AGE's own nor the engine's notes about the AGE graph
  FOR t IN SELECT c.oid FROM pg_class c
            WHERE c.relnamespace = 'perspective'::regnamespace AND c.relkind = 'r'
              AND c.relname NOT LIKE '\_pg\_%'
              AND c.oid NOT IN (SELECT l.relation FROM ag_catalog.ag_label l)
  LOOP
    EXECUTE format('ALTER TABLE %s SET SCHEMA perspective_kept', t);
  END LOOP;
END $$;
SELECT ag_catalog.drop_graph('perspective', true);
ALTER SCHEMA perspective_kept RENAME TO perspective;
COMMIT;
```

Then start the backend and see that the decisions are there before you let go of the backup:
`perspectivegraph verify-audit -postgres` counts the audit records, and fails when there are none.

## 4. Backup & restore (the graph is sensitive data)

The database holds a map of your attack surface. The graph in it can be rebuilt by ingesting
the feeds again. With `GOVERNANCE_BACKEND=postgres` it also holds triage, tickets, verdicts,
history and the audit log, and those cannot. Back it up and test the restore. On one machine
the [single-VM recipe](manual/single-vm.md) does both: a dump every day,
`scripts/prod-restore.sh` to bring one back, and CI restores one on every change. Under
CloudNativePG the operator's backups are physical copies, which need none of what follows
([Kubernetes](manual/kubernetes.md#a-production-database-cloudnativepg)).

**Back up** the whole database: the graphs' schemas, AGE's catalog where there is one, and the
governance tables.

```bash
pg_dump --format=custom --dbname="$POSTGRES_DSN" --file pg-graph.dump
```

**Restore** into a new, empty database that the backend's role owns - `perspective` here. Run
both commands as an administrator of the server you restore to; the role has to exist there
first, with its password.

```bash
createdb --owner=perspective perspectivegraph_restore
pg_restore --exit-on-error --dbname=perspectivegraph_restore pg-graph.dump
```

Every table comes back with the owner it had. With `--no-owner` they would all belong to the
administrator, and the backend would be refused its own tables. If the role is not to own the
database, leave `--owner` out and give it the grants of section 3 between the two commands: a
dump does not carry the rights on the database itself. On a managed service the administrator
is not a superuser, so it first has to be allowed to act for the role:
`GRANT perspective TO <administrator>;`.

**With AGE only**, re-attach its catalog to the restored schema. This is not optional, as the
notes below explain:

```bash
psql -d perspectivegraph_restore -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL session_replication_role = replica;
UPDATE ag_catalog.ag_label l SET graph = g.namespace::oid
  FROM ag_catalog.ag_graph g
 WHERE l.graph = g.graphid AND g.graphid <> g.namespace::oid;
UPDATE ag_catalog.ag_graph SET graphid = namespace::oid WHERE graphid <> namespace::oid;
COMMIT;
SQL
```

Then point the backend at the new database (`POSTGRES_DB`), or rename it into the old one's
place.

Notes:
- **With the graph in plain tables there is no last step:** `pg_restore` alone brings it
  back, as any other table.
- **With AGE, the last step is what makes the restore work.** AGE names each graph in its
  own catalog by a raw OID - the OID of the graph's schema, in `ag_graph.graphid` and
  `ag_label.graph` - and `pg_dump` writes it as a plain number. The schema the restore
  creates gets a new OID, so without the fix every query fails with
  `graph with oid N does not exist` (measured on AGE 1.7.0; the recipe here before 1.36.0
  stopped at `pg_restore` and had this flaw). The fix sets both columns back to the value
  `create_graph` gives them. The foreign key between them does not cascade, hence
  `session_replication_role`: a superuser, or on PostgreSQL 15 and later a role granted
  `SET ON PARAMETER session_replication_role`.
- Beyond its owner the new database needs nothing beforehand: the dump creates AGE's
  extension, and its catalog rows come back with the data.
- Store dumps encrypted (they contain A1 from the threat model). Apply the same retention
  and access controls you would to a secrets store. Keep `STORE_ENCRYPTION_KEY` apart from
  them, and keep it: without it nobody reads the details of the audit records in a dump, and
  `verify-audit` fails on them.
- With `GOVERNANCE_BACKEND=file` the governance stores live on the backend's volume, not in
  the database (`VALIDATIONS_PATH`, `SUPPRESSIONS_PATH`, `HISTORY_PATH`, `TICKETS_PATH`,
  `KEV_HOLDOUT_PATH`, `AUDIT_LOG_PATH`): back that volume up too.

## 5. Upgrades

1. Read [UPGRADING.md](UPGRADING.md) for the target version - it lists the releases that
   need an action from you, and what the action is. Then the
   [CHANGELOG](../CHANGELOG.md) for everything else that changed.
2. Take a backup (section 4).
3. Roll the backend image forward. The graph schema is created/managed by the backend;
   there is no separate migration step, but a major version may re-derive nodes/edges - a
   backup lets you roll back.
4. Verify: `/healthz` returns 200 and `attackPaths` returns after one `ANALYZER_INTERVAL`.

Pin to a signed, digest-referenced image and verify it before rollout (see
[SECURITY.md "Our own supply chain"](../SECURITY.md#our-own-supply-chain)). In the chart the
digest goes into the image's `tag`, after the version (`backend.image.tag=vX.Y.Z@sha256:<digest>`)
or alone (`@sha256:<digest>`), and the same for `frontend.image.tag` and `postgres.image.tag`.

## 6. Observability & SLOs

- `GET /healthz` - liveness/readiness (the container HEALTHCHECK uses the `healthz`
  subcommand; distroless has no shell).
- **Which release is running**: the first line of the backend's log
  (`perspectivegraph starting version=vX.Y.Z`, from 1.37), `perspectivegraph version` in the
  container, and `perspectivegraph_build_info{version,goversion}` on `/metrics` - one series
  per replica, so a rollout that has not reached all of them shows as two versions. From
  1.40, without access to the cluster: `engine { version }` over GraphQL, which any role
  can read and the dashboard shows at the foot of every page. It answers for the replica
  that served the request, so during a rollout two refreshes can disagree.
- `GET /metrics` - Prometheus metrics: `perspectivegraph_connector_*`,
  `perspectivegraph_analyzer_*`, ingest and auth counters, and
  `perspectivegraph_broker_connected` (0 while the bus is reconnecting, and while the disk of
  an embedded bus is full).
  `perspectivegraph_auth_denied_total{surface,reason}` counts refused credentials where
  they are refused (API and ingest), and three refusals that turn no credential away:
  `write_forbidden` is a change asked for without the admin role, `anonymous_ai` and
  `anonymous_gate` are visitors who have to sign in for the paid and the heavy endpoints. Each
  is an `auth.deny` record in the audit log, with that `reason`. For a credential the API
  refuses, the reason is also the `code` the caller got: `invalid_credential` is what
  guessing looks like,
  `expired_credential` is sessions coming to their end, and `unverified_credential` means that
  the identity provider's keys cannot be fetched
  ([all of them](manual/security.md#multi-tenant-isolation--sso-login)). A request from an
  address that is locked out is recorded as `auth.locked`;
  `perspectivegraph_ingest_signatures_total{version}`
  shows whether anything still signs v1; `perspectivegraph_graph_pending_edges` counts
  edges waiting for an endpoint. The pending count is refreshed by the passes of the
  replica analysing the tenant, so it can trail the writes until the next one.
  `perspectivegraph_ingest_requests_total{source,result}` counts the reports sent to the ingest
  endpoint: `accepted`, `refused` (for its signature, its size or its content), `limited` (over
  `INGEST_RATE_RPS`, so the sender has to try again) or `failed` (the bus did not take it). Each
  one refused or failed is a line in the log, `ingest: report not accepted`, with the sender's
  address and the reason.
  `perspectivegraph_graph_sweeps_total{source,result}` counts complete snapshots applied
  and `perspectivegraph_graph_swept_total{kind}` what they removed (`node`, `edge`, and `claim` for
  what a source had said of an asset that stays) or set waiting (`parked`); a jump in removals for one source is the thing to look at when an
  asset disappears unexpectedly - the log line names the scope.
  `perspectivegraph_audit_write_failures_total{backend,outcome}` counts audit records not
  written as they were: `tombstoned` (a stand-in kept who did what in the chain) or `lost`
  (nothing was written - a full disk, a database down or not keeping up). Any increase is
  an action that went unaudited, and the shipped rules alert on the first one.
  `perspectivegraph_outbound_failures_total{kind}` counts the attempts to tell another system
  something that failed: `alert` for the webhook in `ALERT_WEBHOOK_URL`, `comment` and `status`
  for the ones on pull requests, `ticket` for the tracker in `TICKET_WEBHOOK_URL`. The log has
  the reason, and when it is tried again: after a minute, then less and less often, at least
  every ten minutes unless the receiver asks for more time, an hour at most. A comment that the
  forge refuses for its text is not sent again while the text stays the same, and the log has one
  line on it: `the forge did not take this comment`. A ticket waits for somebody to press
  **Send again** on its path's page. A count that goes on growing means that nobody is told of
  new paths.
  `perspectivegraph_graph_store_info{backend}` names the store each replica keeps the graph
  in: `postgres-tables`, `apache-age` or `memory-degraded`. Apache AGE is deprecated, and the
  shipped rules raise an `info` alert while any replica reports it (§3). They raise a critical
  one on `memory-degraded` (`PerspectiveGraphRunsInMemory`), and another when no backend answers
  a scrape at all (`PerspectiveGraphDown`).
- Suggested SLOs to alert on: ingest error rate, every tenant checked
  (`perspectivegraph_analyzer_checks_total`, summed over the replicas), analyzer pass
  duration vs `ANALYZER_INTERVAL`, connector `last_error`, and spikes of `auth.deny` with the
  reason `invalid_credential` (possible credential stuffing) from the audit log.
- **Ready-to-use**: [`deploy/observability`](../deploy/observability) ships a Grafana
  dashboard and Prometheus alert rules for exactly these signals - import the dashboard,
  load the rules, point a scrape at `/metrics`. For analyzer load/scale characterization see
  [SCALE.md](SCALE.md) (`make scale-test`).

### Health, and what it now refuses to hide

`GET /healthz` returns **503** when the engine is serving in a reduced mode, and 200
otherwise. The Helm readiness probe hits it, so a degraded pod is taken out of rotation.

That distinction did not exist until it was found by running the stack: `/healthz`
returned 200 unconditionally, so the probe only ever proved the HTTP server was
listening. Meanwhile, when Apache AGE was unreachable at startup the backend **fell back
to in-memory stores** with a single warning - leaving the engine computing over an empty,
volatile graph. An empty graph answers *"no attack paths"*, which reads as good news. So
a database outage presented as a clean bill of health, one layer below where
`ingestCoverage` can see it.

Two changes close that:

- **`PG_ENV=production` now refuses to start** when the graph store is unavailable, instead of
  falling back. `GRAPH_STRICT=true` gives the same refusal outside production, and
  `docker-compose.yml` sets it. After a reboot Docker starts the backend and the database at
  the same moment: the backend stops, with the reason in its log, and is started again until
  the database answers. If you genuinely want the in-memory store, set `PG_ENV=demo`, and
  under Compose `GRAPH_STRICT=false` as well.
- When the fallback *does* engage in any other environment you name (`PG_ENV=staging`,
  say), `/healthz` reports 503 with the reason, so nothing downstream mistakes it for a
  working deployment. With `PG_ENV=demo`, the default, it keeps answering 200: running
  without a database is what that profile is for, not a failure. There, only the
  `graph store UNAVAILABLE` warning in the log and the `perspectivegraph_graph_store_info`
  metric say that the graph is in memory.

`/healthz` does **not** fail while the event bus is down, on purpose: the API still
serves the graph it has, and taking every replica out of rotation for a NATS restart
would turn a pause in ingest into an outage of the dashboard. The bus is covered in two
other ways instead:

- **A reconnect is retried for as long as it takes**, and on reconnecting the backend
  recreates its stream and consumer if the server came back empty. Watch
  `perspectivegraph_broker_connected`; the shipped `PerspectiveGraphBusDisconnected`
  alert fires when it stays 0.
- **What cannot recover ends the process.** A listener that cannot bind (a taken port,
  an unreadable certificate), a connection closed for good, or a consumer that stops
  exits with status 1 and the reason on the last log line, so Kubernetes or Compose
  restarts it. It used to log once and keep running without that part of itself - and
  the liveness probe, which only checks that the API port accepts connections, saw
  nothing wrong.

**An analysis that has stopped.** When the analysis fails and the API can still answer, it answers
from the last one. `status { stale analyzedAt }` says so when the next analysis is overdue: a little
over an hour after the last at the default `ANALYZER_INTERVAL`, and about ten minutes with the graph
in memory. With many tenants or large graphs it is later, by three times what it takes to analyse all
of them once. A graph that nobody writes to is not stale: it is analysed again before that. When it is
stale, the dashboard shows the age of the data beside an amber dot, and **Today** says of when its
answer is. The shipped alert `PerspectiveGraphAnalyzerStalled` fires after half an hour, so do not
wait for the dashboard. The backend's log has the reason, on the lines that begin with `analyzer:`.

**A store that cannot be read.** When the engine cannot read one of its stores, for example the one
with the test results, the dashboard shows what it could read. A line at the top of the page begins
with `Missing here:`, names the parts that are missing and gives the engine's reason. The page asks
again every five seconds, and the line goes when everything is there. A script that queries
`/graphql` gets the same: the parts under `data` that could not be read are null, and `errors` has
one entry for each, with its `path`. Read `errors` before you take a null for "nothing".
`status` has no error then: its `fingerprint` ends in `:unread` while the suppressions, the tickets
or the test results cannot be read. The backend's log says when that begins and when it is over.

**A full disk under the bus.** After one write that its disk refuses, NATS takes no more
events until it is started again, also when there is room again. With the embedded bus
(`NATS_EMBEDDED_DIR`) the backend stays up while the disk is full, because the API needs no
bus: reports are refused with a 502, `perspectivegraph_broker_connected` is 0, and a line of
the log names the directory. When the disk takes writes again, the process ends within half a
minute, and Kubernetes or Compose starts it again. Started on a disk with no space at all, it
ends at once, and the last line of the log names the disk. A NATS server of your own has to be
restarted by you, once its disk has room. Then send the refused reports again.

**A full disk under the decisions.** A suppression, a ticket or a verdict that cannot be written is
answered with a 500, and changes nothing: the path stays on the board, and no tracker hears of the
ticket. The log says why, and names the file. Make room, then do it again. A report of verdicts
stops at the first one that cannot be written, and the answer says which one that is: send the
whole report again. Its findings are judged together, and each test counts once.

**A database that is away.** An accepted report outlasts it for an hour: its events are tried
again, about once a minute. After an hour they go to the dead-letter stream, and
`perspectivegraph_broker_dead_lettered_total` counts them. After a longer outage, send the
reports of that time again. Connectors read again by themselves.

### Logs

- Set **`LOG_FORMAT=json`** in production. The default is `text`, which is what a person
  wants during `make demo` and what no log pipeline wants. `LOG_LEVEL` is
  `debug|info|warn|error`. Both go to stdout; collect them there rather than writing files.
- **The log names your assets.** Each critical route is a line, `critical attack path detected`,
  with the names of its first and its last asset, and in the `text` format a drawing of the
  whole route follows it. An asset can be a person: an SSO user is named by e-mail address.
  Restrict who reads the log as you restrict who reads the dashboard.
- **Limit what Docker keeps.** By default it keeps all that a container ever logged, on the
  machine's disk. The single-VM recipe keeps at most 50 MB for each container. In a stack of
  your own, give each service the `logging:` block of `docker-compose.vm.yml`.
- **Every request carries an id.** It is generated per request (or taken from an inbound
  `X-Request-Id` when that value is short and alphanumeric), returned in the
  `X-Request-Id` response header, attached to log lines made with the request's context,
  and written into the audit record's `fields.request_id`. So one identifier joins what a
  user reports, what the application log says, and what the audit log recorded - which is
  the join you want at the moment you actually need it.
  - It rides in the audit record's `fields`, not in a new column, so the hash chain still
    verifies exactly as before and `verify-audit` is unaffected.
  - Alerts raised by the abuse watchers (`exfil.alert`, `auth.lockout.alert`) deliberately
    carry **no** request id: they describe a window of events crossing a threshold, not
    the one request that happened to be last, and pinning them to it would point an
    investigation at an arbitrary call.
- **`/metrics` is open and unthrottled** - deliberately, so a scrape never starves.
  Series such as `perspectivegraph_analyzer_critical_paths` carry a `tenant` label, so on
  a reachable port they are enough to enumerate tenants and read each one's current path
  count.
  - **Set `METRICS_ADDR`** to move them off the API port onto their own listener, e.g.
    `METRICS_ADDR=127.0.0.1:9090`. That listener serves `/metrics` and nothing else - no
    GraphQL, no auth config, no exports - and speaks plain HTTP by design, because it is
    meant for an address the outside cannot reach and demanding a certificate there is
    the friction that pushes operators back onto the public port.
  - On Kubernetes `values-production.yaml` sets `backend.metricsAddr` to `:9090`, a port of
    the pod named `metrics` that neither the Service nor the ingress has. `127.0.0.1` would
    be the pod's own loopback, where Prometheus cannot reach it. Every pod in the cluster can
    read the port, unless `networkPolicy.backendFrom` names who may: name the namespace of
    your Prometheus there too. [`deploy/observability`](../deploy/observability) has the
    `PodMonitor`.
  - Under Docker Compose write `:9090` too, for the same reason. That port is not published on
    the machine: a Prometheus on the stack's network reads it at `backend:9090`.
  - It is **empty by default**: `/metrics` on the API port is declared stable surface in
    [API-STABILITY.md](API-STABILITY.md), and relocating it silently would break every
    existing scrape config.

### Traces

Off by default. Set `OTEL_EXPORTER_OTLP_ENDPOINT` (Helm `tracing.endpoint`) to an
OpenTelemetry collector's OTLP/HTTP address and the backend sends spans: a report from the
ingest request across the bus to the graph write, in whichever replica consumes it; each
analysis pass; every API request. A request carrying a W3C `traceparent` joins the caller's
trace, and a log line written inside a recorded span carries its `trace_id`.
`perspectivegraph_tracing_spans_total{outcome}` counts spans `exported`, `dropped` (a full
queue) and `failed` (a collector that kept refusing). What each trace holds:
[Running it § Tracing](manual/running.md#tracing); the settings:
[configuration reference § Tracing](manual/configuration.md#tracing).

## 7. High availability

The analysis is **shared out by tenant**. Each tenant is analysed by one replica at a time,
the holder of its lease - a session-scoped PostgreSQL advisory lock per tenant - and the
replicas count themselves through the same locks, so each holds its share: with one tenant
one replica analyses it and the others stand by, with ten tenants and three replicas each
analyses three or four. The holder publishes every pass in the governance database, and
the other replicas serve it within two seconds without computing it: the same paths, risk
and `status { fingerprint }`. It also performs the tenant's side effects - commit statuses
and PR comments, drift alerts, the posture history it records, the pruning - so extra
replicas do not repeat them. The connectors and audit retention, done once per deployment,
are **leader-gated** on one more advisory lock: extra replicas do not multiply the API calls
to your clouds.

Both **fail over on their own**. When a replica dies its connection drops, its locks are
released server-side, and the others take its tenants, or the leadership, at their next
check: the next analyzer tick, 30 s at the default. For the connectors the next check is ten
seconds away at most, and the replica that takes them over reads at once. A replica that
vanishes without closing its connection - its node lost, the network cut - is noticed by the
server within about half a minute, because the lock sessions ask for TCP keepalives. No
external coordinator, and no operator action. The locks are session-scoped, so the backend
needs a connection in session mode: not through a PgBouncer in transaction mode.

Size each replica for the largest tenant it may hold: after a failure, any replica may take
any tenant ([SCALE.md](SCALE.md#scaling-out-replicas)). In PostgreSQL, in plain tables or
in AGE, the graph's version lives in the database, so a write made through any replica is
seen by the tenant's holder at its next pass, one analyzer interval later at most.
`perspectivegraph_analyzer_tenants` says how many tenants a replica analyses, 0 on one that
stands by.

What pins you to one replica is the **file** governance backend, not the election. With
`GOVERNANCE_BACKEND=postgres` the suppressions, tickets, posture history, validations,
KEV holdout, the merge gate's impact ledger and the analysis passes are all shared - and so
is the **audit log**: the chains are in the database, one per tenant and one for the system,
where each append takes a transaction-scoped advisory lock on its chain, reads the chain's
tail and writes in the same transaction, so several replicas extend each chain instead of
forking it, and one tenant's appends do not wait for another's. Keep the database HA at the
managed-Postgres layer.

So the Kubernetes recipe for more than one backend is `governanceBackend: postgres` **and**
`persistence.enabled: false` - nothing more is written to the PVC then, and its ReadWriteOnce
mode would otherwise leave every pod scheduled off the first node hanging on
`FailedAttachVolume`. The chart refuses to render `persistence.enabled` with `replicas > 1`
rather than let you find that out from a stuck rollout.

**What an install has already written to files does not come along.** The database starts with
no suppressions, tickets, verdicts or history, and the audit log begins a new chain there: no
command copies the old records. The files stay where they are, and the chart keeps their
volume ([from the volume to the database](manual/kubernetes.md#from-the-volume-to-the-database)).
So where replicas may come later, start with PostgreSQL.

`values-ha.yaml` is that recipe as an overlay on top of the production profile, so HA is
four decisions rather than a second copy of the whole file. Both files are in the chart,
pulled into the folder `perspectivegraph` as in section 2:

```bash
helm upgrade --install perspectivegraph ./perspectivegraph \
  -f perspectivegraph/values-production.yaml -f perspectivegraph/values-ha.yaml \
  --set postgres.externalHost=db.internal --set ingress.host=pg.example.com \
  --set nats.externalUrl=nats://nats.internal:4222
```

It sets the two settings above, raises the backend to three replicas and the dashboard to
two, spreads them one-per-node, and adds a **PodDisruptionBudget** - because `replicas: 3`
that a drain can evict all at once, or that the scheduler stacks on one node, is three
copies of a single failure domain rather than availability. `values-production.yaml` keeps
the single-replica shape on the file backend: fewer moving parts, and the audit chain in a
file you can archive.

Two single points of failure it does **not** remove, and neither is hidden:

- **The database.** Every replica shares one PostgreSQL. Use a managed instance with a
  replica and automatic failover - with the graph in plain tables, the default, any of them
  will do (§3).
- **The event bus.** The bundled NATS is one replica with its queue on one volume. A restart
  of its pod keeps the queue, and the backend reconnects on its own. While it is away,
  ingest answers 502; if its node is lost, that lasts until the volume is attached to
  another node. The HA overlay therefore refuses to inherit it: it sets
  `nats.enabled: false` and the chart will not render until `nats.externalUrl` points at a
  NATS you run clustered - and give the stream replicas there
  (`nats stream edit PERSPECTIVE --replicas 3`): the backend sets only the stream's
  subjects, retention and age limit, and keeps every other setting you make. What an outage
  of the bus costs is news, not the graph: reports refused meanwhile have to be sent again,
  and the analyzer goes on with the graph it has. The bus can also run inside the backend
  (`NATS_EMBEDDED_DIR`), as it does in the compose stack, which takes the NATS server out
  of a single-node install; it serves that one process, so it is no answer here.

### Retention and rotation

An append-only chain nobody may delete from grows forever, and "forever" is the absence of
a retention policy rather than one. Both backends can be bounded, differently:

**Postgres chains - `AUDIT_RETENTION`.** Set a window and the leader prunes every chain's
records older than it, oldest first: a few minutes after it starts, and then on a cadence
derived from the window (a sixth of it, clamped to between an hour and a day - so a 90-day
window is pruned daily). This is 90 days; without it, the default, everything is kept:

```bash
AUDIT_RETENTION=2160h
```

Pruning removes a **prefix** of each chain and records a checkpoint holding the sequence and
hash of the last record removed, so what survives still verifies link-by-link back to it -
see the [threat model](THREAT-MODEL.md#retention-and-one-honest-tension) for why that is the
only shape of deletion this log allows. `verify-audit` says what was pruned rather than
quietly reporting a shorter chain, the prune is itself an entry in the system chain - how
many records went from which chain - and `perspectivegraph_audit_pruned_records_total`
counts what has gone.

**File chain - rotate it.** There is no automatic pruning, and the two obvious ways to
rotate are both wrong: `logrotate` with `copytruncate` leaves the process writing at its old
offset into a truncated file, and a live `mv` leaves it writing into the file you meant to
retire, because the open handle follows the inode. The procedure that works is **stop, move
the file aside, start** - the engine then begins a fresh chain, and each retired file stays
a complete chain that verifies on its own (a test pins this). Archive the retired files
somewhere append-only: once rotated, their integrity is your archive's problem, not the
engine's. Setting `AUDIT_RETENTION` on a file-backed deployment logs a warning and prunes
nothing, rather than pretending to.

Whichever you use, decide the window on purpose. It is the number a data-protection review
asks for, and the erasure/tamper-evidence tension in the threat model is the reason it
cannot simply be "delete that one record".

### When the log cannot write

An audit write never fails the request it records - otherwise making the log unwritable would
suppress the trail of whoever did it - so a record that cannot be written is logged
(`audit: record NOT written`) and counted (`perspectivegraph_audit_write_failures_total`,
§6), and the shipped alert fires on it. What happens to the chain:

- **File backend.** A write or a sync that fails - a full disk, an I/O error - is cut back
  to the last whole record, so the file never ends in half a line that would stop the next
  start. The log writes again as soon as the disk does, and the first record it writes then
  is `audit.gap`, naming how many records were lost and since when: the gap is in the chain
  `verify-audit` walks, not only in the application log. A machine that loses power can still
  leave part of a record at the end of the file: the next start cuts it off, says so in the
  log, and puts an `audit.gap` in its place. A record whose detail cannot be
  encoded is replaced by a tombstone that keeps who did what. Until 1.43.2 the file log
  stopped at its first failed write, silently, until the process restarted, and the chain
  still verified whole.
- **Postgres backend.** A record the database refuses is replaced by a tombstone; one that
  cannot be written at all - the database unreachable, the queue in front of it full - is
  logged and counted as lost.

A gap names records that went unaudited; it does not name what they were. Treat the alert as
an incident: the actions taken while it fired are the ones the trail cannot answer for.

### When the log file stops the start

The engine reads the whole file when it starts, because the next record goes on from the last one.
It stops on a line that it cannot read, unless that is a last line cut short (above). The error says
which file, which line, and what to do.

- **`STORE_ENCRYPTION_KEY` was set, removed or changed** since the file was written. Then the file is
  in order, and the key is not the right one. Do what the error says. No key opens what
  [another one sealed](#changing-a-credential).
- **Anything else** is damage: a disk, a copy or a person changed the file.
  1. Keep the file as it is. It is the record of who did what, and an edited chain does not verify.
     [`verify-audit`](#verifying-the-chain) says how many records before the damage are in order.
  2. With the engine stopped, move the file to a safe place, and start. A new log begins, as after a
     rotation.
  3. Find out what changed the file. If nothing explains it, treat it as an incident.

### Verifying the chain

Verify the chain wherever it lives: in a file, in the governance database, or there for one
tenant:

```bash
perspectivegraph verify-audit /var/lib/perspectivegraph/audit.log
perspectivegraph verify-audit -postgres
perspectivegraph verify-audit -postgres -tenant acme
```

It answers `audit chain OK` with the number of records. It fails when the file is missing, and
when there is no record in the file or in the database: a log that was deleted must not pass for
one that is in order.

The file is the one `AUDIT_LOG_PATH` names; the chart sets it to `/data/audit.log`. It is on the
backend's volume, so run the command in the backend's container, where the program is
`/perspectivegraph`. With Compose, and with a chart release named `perspective`:

```bash
docker compose exec backend /perspectivegraph verify-audit -postgres
kubectl exec deploy/perspective-perspectivegraph-backend -- /perspectivegraph verify-audit -postgres
```

`-postgres` reads `POSTGRES_DSN` (or the discrete `POSTGRES_*` keys, `_FILE` variants
included) exactly as the server does, so a DSN with a password in it never has to be typed
into a command line where every process on the host can read it. It reports chain by chain:
the system chain, each tenant's, and the legacy chain - the single one releases before 1.43.0
wrote every tenant's records to, pruned and verified like the others.

A chain shows that nothing inside it was changed, not that it was cut short or deleted
whole. So the leader records every hour, in the system chain, where every other chain ends
(`audit.anchor`), and verification fails on a chain that no longer reaches the record an
anchor names, retention apart. The records written since the last anchor are the most that
could go unnoticed. The leader also logs each anchor's sequence and hash
(`audit: chain heads anchored`): shipped off the machine with the rest of the application
log, those lines are what someone able to rewrite the database could not rewrite with it.

## 8. Air-gapped and internal-registry installs

Nothing here phones home: the engine opens no outbound connection until you set a key or a
flag, so an isolated network is a supported deployment rather than a workaround. What an
air-gapped install needs is the artefacts brought in, and their signatures checked **before**
they cross the boundary - verifying inside is verifying a copy you already trusted.

**Mirror, verifying on the way in.** On a host with internet access, with `cosign`, `crane`
and `helm`. `V` is the release you are approving, `DST` a path in your registry:

<!-- x-release-please-start-version -->
```bash
V=1.45.0
SRC=ghcr.io/luiacuaniello
DST=registry.internal/perspectivegraph
ID_RE='https://github.com/luiacuaniello/perspectivegraph/.*'
ISSUER=https://token.actions.githubusercontent.com

for img in perspectivegraph perspectivegraph-dashboard; do
  digest="$(crane digest "${SRC}/${img}:v${V}")" &&
    cosign verify --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" \
      "${SRC}/${img}@${digest}" &&
    crane copy "${SRC}/${img}@${digest}" "${DST}/${img}:v${V}"
done

digest="$(crane digest "${SRC}/charts/perspectivegraph:${V}")" &&
  cosign verify --certificate-identity-regexp "$ID_RE" --certificate-oidc-issuer "$ISSUER" \
    "${SRC}/charts/perspectivegraph@${digest}" &&
  helm pull "oci://${SRC}/charts/perspectivegraph" --version "$V" --untar &&
  echo "verified: ${digest}"

for ref in $(grep -oE '(busybox|nats):[^ ]+@sha256:[0-9a-f]{64}' perspectivegraph/values.yaml); do
  crane copy "$ref" "${DST}/${ref%@*}"
done
```
<!-- x-release-please-end -->

- What is verified is a digest, and that digest is what is copied: a tag could be pointed
  elsewhere in between. For the chart, compare the digest `helm pull` prints with the
  verified one on the line after it.
- The last loop copies the two images that are not this project's: `busybox`, which makes the
  backend wait until the bus answers, and `nats`, the bus. The chart you have just verified
  names both by digest.

**Install from the folder** `perspectivegraph` that `helm pull` made, with every image taken
from your registry. The rest of the production profile is yours to fill in, as in section 2:

```bash
DST=registry.internal/perspectivegraph
pinned() { grep -oE "$1:[^ ]+@sha256:[0-9a-f]{64}" perspectivegraph/values.yaml; }
helm install perspectivegraph ./perspectivegraph \
  -f perspectivegraph/values-production.yaml \
  --set backend.image.repository="${DST}/perspectivegraph" \
  --set frontend.image.repository="${DST}/perspectivegraph-dashboard" \
  --set backend.waitImage="${DST}/$(pinned busybox)" \
  --set nats.image="${DST}/$(pinned nats)"
```

Those four images and the chart are all it needs. The engine ingests what you POST to it, so
no scanner needs outbound access either - only a route to the ingest port.

**What would otherwise try to leave.** All of it is off by default. Check that it still is: in
an isolated network a call that cannot leave hangs rather than fails.

| Setting | What it opens |
|---|---|
| `THREATINTEL` | the CISA KEV and FIRST EPSS feeds, or the copies that `KEV_FEED_URL` and `EPSS_API_URL` name |
| `ANTHROPIC_API_KEY`, `HF_TOKEN` | the model provider (`ANTHROPIC_BASE_URL`, `HF_BASE_URL`) - and it sends attack-path context |
| `GITHUB_TOKEN`, `GITLAB_TOKEN` | the forge (`GITHUB_API_URL`, `GITLAB_API_URL`), for comments, the merge gate and fix pull requests - bounded by `REPO_ALLOWLIST` |
| `ALERT_WEBHOOK_URL`, `TICKET_WEBHOOK_URL` | the address you give |
| `CONNECTORS_ENABLED` | `aws` with `AWS_CONNECTOR_MODE=sdk`: the AWS APIs, STS and the instance metadata service. `kubernetes`: the API of the cluster the engine runs in |
| `OIDC_JWKS_URL` | the identity provider, for its keys. The browser goes there too: `OIDC_AUTHORIZE_URL`, `OIDC_TOKEN_URL`, `OIDC_LOGOUT_URL` |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | your trace collector |
| `OPENSEARCH_URL` | your OpenSearch |

The database (`POSTGRES_DSN` or `POSTGRES_HOST`) and an external bus (`NATS_URL`) are the only
others. One more call comes from the browser: where the API asks for no credential, opening
`/graphql` loads the query page's scripts from `cdn.jsdelivr.net`. Without them that page
stays empty, and nothing else needs it.

**The database is the exception worth planning for.** With the graph in plain tables, the
default, it needs nothing beyond PostgreSQL. An install whose graph is still in Apache AGE
needs the extension from somewhere: mirror the bundled database image, or have your DBA team
build it for your managed instance (§3). The bundled database and CloudNativePG run that image
too, `perspectivegraph-postgres`: add it to the first loop and set
`postgres.image.repository`. The CloudNativePG operator has images of its own.

**A registry that asks for a login** needs a pull Secret in the release's namespace.
`imagePullSecrets` gives it to every pod of the chart, and to the cluster CloudNativePG runs:

```bash
kubectl create secret docker-registry registry-login --docker-server=registry.internal \
  --docker-username="$REGISTRY_USER" --docker-password="$REGISTRY_PASSWORD"
```

Then add `--set 'imagePullSecrets[0].name=registry-login'` to the install.

## 9. Continuous delivery (Argo CD, Flux)

The chart is an OCI artefact, so a GitOps tool consumes it directly - no repository to
clone, no chart to vendor:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: perspectivegraph
  namespace: argocd
spec:
  project: default
  source:
    repoURL: ghcr.io/luiacuaniello/charts
    chart: perspectivegraph
    # Pinned: let a bump be a reviewed commit, not a surprise resync.
    targetRevision: 1.45.0 # x-release-please-version
    helm:
      valueFiles: [values-production.yaml] # ships inside the chart; override with your own
      valuesObject:
        postgres: {externalHost: db.internal}
        ingress: {host: pg.example.com}
        nats: {auth: {existingSecret: perspectivegraph-nats}}
  destination:
    server: https://kubernetes.default.svc
    namespace: perspectivegraph
  syncPolicy:
    automated: { prune: true, selfHeal: true }
```

Keep the secrets out of it: `secrets.existingSecret` points at a Secret your own operator
(External Secrets, Sealed Secrets, Vault) manages, so nothing sensitive lives in the
Application manifest.

`perspectivegraph-nats` is a second Secret of yours, with one key, `NATS_PASSWORD`: the
password of the bundled bus. Do not leave it out. Argo CD renders the chart with
`helm template`, which cannot read the password it drew before, so every render draws a new
one: the running bus keeps the old one, and the next backend pod that starts is refused by it.
Flux does not need it: its helm-controller installs and upgrades as `helm` itself does, and
finds the password in the cluster.

There is **no Terraform module**. The chart plus a `helm_release` resource is the whole
integration, and a module wrapping that would be a layer to maintain rather than a
capability to gain.

## 10. Pre-production checklist

- [ ] API auth enabled (`API_TOKENS`/OIDC) and verified from an unauthenticated client.
- [ ] `GET /auth/me` with each issued token answers the role you meant to grant.
- [ ] Ingest HMAC (`INGEST_HMAC_SECRETS`) + `INGEST_RATE_RPS` set, and
      `INGEST_HMAC_ACCEPT_V1` left at its default `false`, so a captured ingest request
      cannot be replayed.
- [ ] TLS everywhere (`TLS_*`, `POSTGRES_SSLMODE=verify-full`, `NATS_TLS_*`).
- [ ] External PostgreSQL chosen with §3 open (any managed one, with the graph in plain
      tables), its role non-superuser, and the demo image out of the deployment. A graph
      still in Apache AGE copied into plain tables before 2.0.0, which removes AGE.
- [ ] Secrets in a manager/mounted files, not inline in compose/Helm values.
- [ ] Connector role is read-only and reviewed; `GITHUB_TOKEN` scoped to one repo, and
      `REPO_ALLOWLIST` names the repositories it may write to (empty = no writes).
- [ ] Backup scheduled and a restore rehearsed (section 4).
- [ ] `/metrics` scraped; alerts on the SLOs above.
- [ ] Images verified (cosign signature + SBOM + provenance) before rollout.
- [ ] Engine behind a gateway/WAF; network policy between components (`networkPolicy.enabled`,
      on by default, and `networkPolicy.backendFrom` naming the ingress controller's namespace).
- [ ] NATS authenticates its clients: the chart's does on its own; an external one needs
      `NATS_USER`/`NATS_PASSWORD`. Rendering with `helm template` (Argo CD does), pin
      `postgres.auth.password` and `nats.auth.password` (or bring the Secrets), since a
      render without the cluster cannot keep a generated one.

See the [threat model operator assumptions](THREAT-MODEL.md#operator-assumptions-what-you-must-do-for-production)
for the rationale behind each item.

## 11. Publishing a read-only instance

The opposite deployment to §10: one meant to be *reached* by people who have no credential -
a public demo, or an internal dashboard a whole company may read. The engine supports it
directly rather than leaving it to a proxy rule, because a rule that lives outside the
binary is one no test holds. This recipe sets `API_ANONYMOUS_ROLE=viewer`: a caller with no
credential gets the viewer role.

```bash
docker compose -f docker-compose.yml -f docker-compose.demo.yml -f docker-compose.public.yml \
  --profile app up -d
```

On Kubernetes the same switch is `auth.anonymousRole: viewer`.

**What the backend enforces.** `viewer` is the only value it accepts: anything that can
write must be tied to a credential, and a typo (`admin`, `viewr`) stops the process at
startup rather than being quietly downgraded. Writes stay admin-only, so an anonymous
suppression, verdict, ticket or remediation PR answers **403**. A presented-but-wrong token
still fails with **401** - it does not fall through to anonymous, or revoking a leaked token
would silently demote its holder to public read instead of locking them out.

**What the dashboard shows.** `GET /auth/config` answers `authRequired: false` with
`anonymousRole: "viewer"`, so the dashboard opens without a sign-in and carries a quiet
*read-only instance* notice, which is also what tells a visitor why a suppression is refused.
An instance left open by accident reports no `anonymousRole` and keeps the red
open-instance banner. The backend tells the two apart; the page does not guess.

**What it does not do.**

- **It does not make the data safe to publish.** Everything the dashboard shows - assets,
  versions, reachable routes to crown jewels - becomes public. An attack map is precisely
  what an attacker would ask for. Seed a published instance with sample data
  (`make seed`), never with a real estate's findings.
- **It does not close the write side.** `/ingest` is how the graph is built; never proxy
  port 8081. Everything in `docker-compose.yml` already binds to 127.0.0.1, so publish
  *only* the dashboard (3000) through your TLS terminator and nothing else.
- **It does not slow anything down for you.** The costly queries (`whatIf` re-runs the
  simulation, `kShortestPaths` enumerates routes) are now reachable without a credential,
  so the override lowers `API_RATE_RPS` to 10 per client IP. Each request may run at most
  20 of those analyses and half the cores run them at once, so one visitor cannot take the
  machine; `perspectivegraph_api_heavy_refused_total` counts what was turned away.
- **It does not answer AI questions for visitors.** `/ai/*` needs a signed-in caller, so
  anonymous visitors get none even if a key is configured - but keep keys off a published
  instance anyway.
- **It does not run the merge gate for visitors.** `POST /gate/impact` analyses a report
  the caller sends, so it needs a signed-in caller too; a CI gate pointed at a published
  instance passes a token.

**Per visitor, not per proxy.** A published instance is always reached through a proxy:
in the compose recipe every visitor comes through the dashboard's nginx. Keyed on that
peer, the rate limit and the brute-force lockout are one key for everybody, and one person
who tries fifty wrong tokens locks every visitor out. That was reproduced on a real stack. So the
override sets `TRUSTED_PROXY_CIDRS=172.16.0.0/12`, the range Docker gives `docker0` and the
compose networks after it, and the backend reads the real client from `X-Forwarded-For`.
It believes only the hops those addresses appended, so a visitor cannot choose a key or
aim a lockout at someone else. Two conditions:

- Your TLS proxy must set `X-Forwarded-For`. Caddy, nginx and Traefik do by default; a
  plain TCP forwarder does not.
- The compose network must be in that range. Check with
  `docker network inspect <project>_default`; if your daemon allocates elsewhere (a custom
  address pool, or more than fifteen networks on the host), set `TRUSTED_PROXY_CIDRS` to
  that subnet.

On Kubernetes there are two on the way, the ingress controller and the dashboard's own
nginx: set `backend.trustedProxyCidrs` to a range that holds both, usually the cluster's pod
CIDR.

**Checklist for a published instance**

- [ ] `API_ANONYMOUS_ROLE=viewer`, and an unauthenticated `POST /suppressions` answers 403.
- [ ] `/auth/config` shows `"anonymousRole":"viewer"`: the dashboard shows the read-only
      notice, not the red open-instance banner.
- [ ] Sample data only; no connector credentials, no `GITHUB_TOKEN`, no AI keys.
- [ ] Only the dashboard port is proxied; `/ingest` unreachable from the internet.
- [ ] TLS at the proxy, and `API_RATE_RPS` low.
- [ ] The backend logs `trusted proxies configured`, and the proxy CIDR covers the network
      the dashboard runs on.
- [ ] An `API_TOKENS` admin credential kept for yourself, if you need to change anything;
      `/auth/me` with it answers `"canWrite": true`.

An MCP client can be pointed at a published instance the same way the dashboard is: the
server is a client of this API, so `perspectivegraph mcp --api https://<host>` answers from
it without any credential.
