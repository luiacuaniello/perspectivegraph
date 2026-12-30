# Deploy to Kubernetes

*Part of the [PerspectiveGraph manual](../MANUAL.md).* The Helm chart, a local cluster with the SSO demo, and hardening a real deployment.

A Helm chart bundles the backend, dashboard, Postgres+AGE, and NATS. It is published as
an OCI artifact, so installing it needs no clone of this repository - and gives you a
version you can pin, verify and name in a change record:

<!-- x-release-please-start-version -->
```bash
helm install perspective oci://ghcr.io/luiacuaniello/charts/perspectivegraph \
  --version 1.44.1 \
  --set secrets.generate=true
```
<!-- x-release-please-end -->

A default install runs the production profile: the API and ingest are authenticated, and
NetworkPolicies let only the backend reach the bundled database and broker. So the chart
won't render until it knows where the credentials come from. `secrets.generate=true`, above,
has it generate them and keep them across upgrades, and the install notes print how to read
the admin token back; [hardening a real deployment](#hardening-a-real-deployment-beyond-a-trusted-cluster)
has the other ways. For a trial in a cluster you trust, `--set backend.env=demo` installs it
unauthenticated instead.

The chart is cosign-signed like the images. Verify it before it templates anything into
your cluster - a chart is a description of what will run with cluster credentials, so an
unverified one is a larger hole than an unverified image:

<!-- x-release-please-start-version -->
```bash
cosign verify \
  --certificate-identity-regexp 'https://github.com/luiacuaniello/perspectivegraph/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/luiacuaniello/charts/perspectivegraph:1.44.1
```
<!-- x-release-please-end -->

The chart declares `kubeVersion: >= 1.21.0-0` (the floor is `policy/v1`
PodDisruptionBudget), so an older cluster is refused at install time rather than halfway
through. Working from a git checkout instead is still supported everywhere below - swap
the `oci://…` reference for `deploy/helm/perspectivegraph`:

```bash
helm install perspective deploy/helm/perspectivegraph --set secrets.generate=true
```

Bring your own Postgres/NATS by disabling the bundled ones and pointing the chart at
the external endpoints. Read
[the database matrix](../OPERATIONS.md#3-the-database-postgresql--apache-age) before you
pick one: any PostgreSQL, managed or not, holds the graph in plain tables, where
`graph.store: auto` puts a new install. Apache AGE, deprecated since 1.44.0, is only for an
install whose graph is still in it, and a managed offering on Azure only. To run the
database inside the cluster instead, the chart can hand it to CloudNativePG, the
[next section](#a-production-database-cloudnativepg).

```bash
helm install perspective deploy/helm/perspectivegraph \
  --set secrets.generate=true \
  --set postgres.enabled=false \
  --set postgres.externalHost=my-postgres.example.internal \
  --set postgres.auth.user=perspective --set postgres.auth.password=… \
  --set nats.enabled=false \
  --set nats.externalUrl=nats://my-nats.example.internal:4222
```

The external Postgres needs no extension: on its first start the backend creates the
graph's schema of plain tables, which its role owns. Let the role own the database, or give
it the two grants of [what the engine needs of it](../OPERATIONS.md#what-the-engine-needs-of-it).
A graph still kept in [Apache AGE](https://age.apache.org/) needs the extension installed and
the graph created (see
[`deploy/postgres/init-age.sql`](../../deploy/postgres/init-age.sql)). All knobs:
[`deploy/helm/perspectivegraph/values.yaml`](../../deploy/helm/perspectivegraph/values.yaml).

## A production database: CloudNativePG

The bundled Postgres is one pod: no replica, no TLS, no backups. Where a managed PostgreSQL
is not what you want - or the graph is still kept in Apache AGE, which no managed PostgreSQL
on AWS and GCP offers - the chart can hand the database to
[CloudNativePG](https://cloudnative-pg.io), the Kubernetes operator for PostgreSQL. The
database stays inside your cluster, and the operator runs it:

- **A primary and replicas, with failover.** `instances` (default 2) is one primary plus
  streaming replicas. When the primary is lost, the operator promotes a replica and moves
  the `-rw` Service the backend connects through; the backend reconnects on its own.
  Measured on kind with the primary killed: the replica was promoted in 21 seconds and the
  next write landed 4 seconds later, with no backend restart. A primary shut down politely
  is another matter - the operator waits up to three minutes for clients to disconnect, and
  the backend's pool does not - so for maintenance promote a replica first
  (`kubectl cnpg promote`), rather than deleting the primary's pod.
- **TLS the backend verifies.** The connection uses `sslmode=verify-full` against the CA
  the operator issues, mounted into the backend: a pod that took over the address could
  not pose as the database.
- **Backups with point-in-time recovery**, through the operator's Barman Cloud plugin: the
  WAL is archived continuously to object storage and a base backup is taken on a schedule,
  so a restore can stop at any moment rather than at the last backup.
- **The engine's own requirements, set for you.** The backend creates its graph - a new
  install's in plain tables - so it owns the schema. AGE is preloaded too, for a graph
  still kept there, because the backend's role is not a superuser and cannot load it; the
  bootstrap creates the extension and the grants
  [the database section](../OPERATIONS.md#what-the-engine-needs-of-it) lists.

The operator runs **the same image as the bundled database**,
`ghcr.io/luiacuaniello/perspectivegraph-postgres`: PostgreSQL 17 and Apache AGE on Alpine,
rebuilt every release, with no known vulnerability - no finding of any severity, fixed or
not, when the 1.35.1 image was scanned. The operator does not need its own Debian images,
only the PostgreSQL binaries on the PATH, so there is no second image to trust. The chart
runs it as the image's postgres user (uid and gid 999, `image.uid`/`image.gid`), and names it
through an `ImageCatalog` that states the major version (`image.major`, 17): the operator
otherwise reads the version off the tag, and this image is tagged with the release.

**1. Install the operator**, once per cluster:

```bash
kubectl apply --server-side -f \
  https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v1.30.1/cnpg-1.30.1.yaml
```

**2. For backups**, install the [Barman Cloud plugin](https://cloudnative-pg.io/plugin-barman-cloud/)
next to it (it needs cert-manager) and describe the bucket in an `ObjectStore`. On EKS the
database pods can write to S3 with an IAM role instead of keys:

```yaml
apiVersion: barmancloud.cnpg.io/v1
kind: ObjectStore
metadata:
  name: perspectivegraph-backups
spec:
  retentionPolicy: "30d"
  configuration:
    destinationPath: s3://my-bucket/perspectivegraph
    s3Credentials:
      inheritFromIAMRole: true
    wal:
      compression: gzip
```

**3. Install the chart** with the database handed over. The production profile is a file inside
the chart, so pull the chart first and install it from its folder:

```bash
helm pull oci://ghcr.io/luiacuaniello/charts/perspectivegraph --untar
helm install perspective ./perspectivegraph \
  -f perspectivegraph/values-production.yaml \
  --set postgres.cloudnativepg.enabled=true \
  --set postgres.cloudnativepg.backup.objectStore=perspectivegraph-backups \
  --set-string 'postgres.cloudnativepg.serviceAccountAnnotations.eks\.amazonaws\.com/role-arn=arn:aws:iam::111111111111:role/perspectivegraph-backups'
```

`postgres.cloudnativepg.enabled` replaces the bundled pod whatever `postgres.enabled` says,
and the backend's credentials come from the Secret the operator generates, so neither
`postgres.auth.password` nor a `POSTGRES_PASSWORD` in `secrets.existingSecret` is used.
`instances`, `storage.size`, `storage.storageClass`, `resources` and `parameters` size it;
[`values.yaml`](../../deploy/helm/perspectivegraph/values.yaml) has every value. With
`networkPolicy.enabled`, on by default, the database pods accept only the backend, each other
(replication) and the operator's namespace (`operatorNamespace`, default `cnpg-system`).
Without `backup.objectStore` there are no backups, and the notes Helm prints say so.

**4. Restore** by bootstrapping a new cluster from the `ObjectStore`
([recovery](https://cloudnative-pg.io/docs/1.30/recovery/)): the operator does not restore
into a running one. The backend moves to the new cluster in step 5, and the old one goes, so
the new one brings what the chart made for the old: an image catalog, backups and their
schedule. Save this as `perspective-restored.yaml`:

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: ImageCatalog
metadata:
  name: perspective-restored
spec:
  images:
    - major: 17
      image: ghcr.io/luiacuaniello/perspectivegraph-postgres:v1.44.1 # x-release-please-version
---
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: perspective-restored
spec:
  instances: 2
  imageCatalogRef: {apiGroup: postgresql.cnpg.io, kind: ImageCatalog, name: perspective-restored, major: 17}
  postgresUID: 999
  postgresGID: 999
  postgresql:
    shared_preload_libraries: [age]
  storage: {size: 10Gi}
  bootstrap:
    recovery:
      source: origin
      database: perspectivegraph
      owner: perspective
      # recoveryTarget: {targetTime: "2026-10-09T13:00:00Z"}   # stop at a moment instead
  externalClusters:
    - name: origin
      plugin:
        name: barman-cloud.cloudnative-pg.io
        parameters:
          barmanObjectName: perspectivegraph-backups
          serverName: perspective-perspectivegraph-pg
  plugins:
    - name: barman-cloud.cloudnative-pg.io
      isWALArchiver: true
      parameters:
        barmanObjectName: perspectivegraph-backups
        serverName: perspective-restored
---
apiVersion: postgresql.cnpg.io/v1
kind: ScheduledBackup
metadata:
  name: perspective-restored-base
spec:
  schedule: "0 0 3 * * *"
  immediate: true
  backupOwnerReference: self
  cluster: {name: perspective-restored}
  method: plugin
  pluginConfiguration: {name: barman-cloud.cloudnative-pg.io}
```

- `image` is the database image of the release you run, and `storage` at least as large as
  the old cluster's.
- `postgresUID` and `postgresGID` are the image's: without them the cluster starts but cannot
  read what it restored. AGE is preloaded as in the chart's cluster, for a graph still kept
  there.
- `database` and `owner` are the chart's. The operator gives that role a new password, in the
  Secret `perspective-restored-app`. Without them it makes a database and a role called `app`.
- The first `serverName` is the cluster the backups came from. The second is where the new
  cluster keeps its own in the same bucket, and the operator refuses to write there if it finds
  older ones: at the next restore, choose another name.
- With an IAM role on EKS, add the annotation of step 3 to the `Cluster`, under
  `spec.serviceAccountTemplate.metadata.annotations`, and let the role trust the new cluster's
  service account, `perspective-restored`.

Apply it in the release's namespace, wait, and look at the data before you go on. The last
command shows, for a graph in plain tables, how many assets came back and when the last of them
was seen:

```bash
kubectl apply -f perspective-restored.yaml
kubectl wait --for=condition=Ready cluster/perspective-restored --timeout=30m
primary=$(kubectl get cluster perspective-restored -o jsonpath='{.status.currentPrimary}')
kubectl exec "$primary" -c postgres -- psql -U postgres -d perspectivegraph \
  -c 'SELECT count(*), to_timestamp(max(last_seen)) FROM tables_perspective.nodes'
```

A rehearsal ends here: `kubectl delete -f perspective-restored.yaml` removes the new cluster,
and the release has not noticed it.

**5. Move the backend to the restored cluster.** For the chart it is a database of yours: one
it connects to and does not manage. The backend needs the new password first. With the
production profile of step 3 it reads it from your own Secret (`secrets.existingSecret`), so
put it there, under `POSTGRES_PASSWORD`. This prints it:

```bash
kubectl get secret perspective-restored-app -o jsonpath='{.data.password}' | base64 -d
```

Then upgrade, with the chart version that is installed:

```bash
helm upgrade perspective ./perspectivegraph --reuse-values \
  --set postgres.cloudnativepg.enabled=false \
  --set postgres.enabled=false \
  --set postgres.externalHost=perspective-restored-rw \
  --set postgres.sslMode=verify-full \
  --set postgres.caSecret=perspective-restored-ca
```

- **This deletes the old cluster**, with its volumes, its image catalog and its backup schedule.
  The backups in the bucket stay.
- If the chart makes the Secret itself (`secrets.generate=true`), give it the password in the
  same command, as `--set-string postgres.auth.password=<password>`.
- `postgres.caSecret` names the Secret with the certificate authority of the new cluster, so the
  backend still checks who answers.
- The chart's network policy covered the old cluster's pods. Write one for the new cluster's,
  which carry the label `cnpg.io/cluster: perspective-restored`: the backend on port 5432, the
  cluster's own pods on 5432 and 8000, and the operator's namespace on 8000.
- Put these values in your values file, so that the next upgrade keeps them.

The restore of the data was checked end to end on kind, with an S3-compatible store standing
in for the bucket: the chart's schedule took the first base backup and archived the WAL
continuously; a write made after that backup came back in a cluster restored from the store -
so the WAL is replayed, not just the backup copied - with AGE loaded and the graph's schema
still the backend's. The new cluster's own backups and step 5 were checked against the chart's
templates only, so rehearse them once before you need them.

**What stays yours:** the storage class and size, upgrading the operator, the bucket and its
retention, and rehearsing that restore. The graph itself can be rebuilt by re-ingesting the
feeds; with `GOVERNANCE_BACKEND=postgres` the suppressions, tickets, history and audit chain
live in this database too, and those cannot.

`DATABASE=cloudnativepg bash scripts/chart-install.sh` checks the install and the failover on a
throwaway kind cluster, and CI runs it on every pull request: it installs the operator, waits for a
primary and a replica, checks that the backend's session is encrypted and that it owns its
graph, then deletes the primary and checks that a write still reaches the graph through the
replica the operator promoted.

## Local cluster (Docker Desktop / kind / minikube) + SSO demo

On a local cluster the images aren't on a registry, so build them and **load them
into the cluster** (its container runtime doesn't share the host Docker daemon):

```bash
make up-full && make down
```

This is the quickest way to build `perspectivegraph-backend:local` and
`perspectivegraph-dashboard:local`. Load each of the two into the cluster's containerd:

- Docker Desktop: `docker save <image> | docker exec -i desktop-control-plane ctr -n k8s.io images import -`
- kind: `kind load docker-image <image>`
- minikube: `minikube image load <image>`

Then install pointing at the local images (and, to try the **SSO login** end-to-end
against a bundled demo Keycloak, with the SSO overlay):

```bash
kubectl create namespace perspectivegraph
kubectl -n perspectivegraph create configmap keycloak-realm \
  --from-file=realm-demo.json=deploy/keycloak/realm-demo.json
kubectl -n perspectivegraph apply -f deploy/keycloak/k8s-keycloak-demo.yaml

helm install perspectivegraph deploy/helm/perspectivegraph \
  -n perspectivegraph -f deploy/helm/perspectivegraph/values-sso-demo.yaml
```

Reach it with three port-forwards, each in its own terminal: Keycloak for the browser, the
dashboard, and the ingest port, where `make seed` and `make seed-discovery` post their samples:

```bash
kubectl -n perspectivegraph port-forward svc/keycloak 8088:8080
kubectl -n perspectivegraph port-forward svc/perspectivegraph-perspectivegraph-frontend 3000:80
kubectl -n perspectivegraph port-forward svc/perspectivegraph-perspectivegraph-backend 8081:8081
```

Then run `make seed`, open http://localhost:3000, choose "Sign in with SSO" and sign in as
`demo` with the password `demo`.

Full walk-through (incl. why the OIDC URLs differ) in
[Trying SSO end-to-end on a laptop](security.md#trying-sso-end-to-end-on-a-laptop-the-bundled-keycloak).
Demo only: locally-built images + Keycloak in `start-dev`.

## Hardening a real deployment (beyond a trusted cluster)

The default chart runs the **production profile**: it authenticates the API and ingest,
and closes the bundled database and broker to everything but the backend. It still keeps
**governance in memory** until a volume holds it, and the credentials have to come from
somewhere you choose. This tool is a *map of how to attack the org*, so anything reachable
beyond a trusted cluster needs all of it. The chart surfaces the controls as first-class
values:

```bash
helm install perspective deploy/helm/perspectivegraph \
  --set auth.apiTokens="$(openssl rand -hex 16):admin" \
  --set ingest.hmacSecret="$(openssl rand -hex 16)" \
  --set persistence.enabled=true \
  --set graph.ttl=168h
```

In this order: a bearer token for the API (`token:role[:tenant]`), the secret scanners sign
their reports with, a volume for the governance stores and the audit log, and the age at which
an asset that nothing reports any more leaves the graph, with its routes.

`backend.env: demo` turns the authentication off, for a trial in a cluster you trust: the
chart then renders without any credential, and the notes Helm prints carry a ⚠.

- **`auth.apiTokens` / `auth.oidc.*`** - static tokens and/or OIDC (`issuer`/`audience`/
  `jwksUrl`). With `ingest.hmacSecret` they are one way to give the production profile its
  credentials; `secrets.generate` and `secrets.existingSecret`, below, are the others, and
  the chart refuses to render with none of the three. `auth.apiRateRps` /
  `auth.ingestRateRps` cap per-IP request rates (0 disables).
- **`ingest.hmacSecret` / `ingest.hmacSecrets`** - HMAC-sign ingestion so nobody
  can forge scanner data on the open ingest port.
- **`persistence.enabled`** - mounts a ReadWriteOnce PVC so suppressions, tickets,
  red-team validations, MTTR/posture history and the **tamper-evident audit log**
  survive restarts. Without it the audit log is off, and the others are in memory and lost at
  a restart. `governanceBackend=postgres` keeps **all of them, the audit log included**, in the
  database instead, where every replica reads the same rows. Files on a volume have one writer,
  so the chart **refuses to render with `backend.replicas > 1`** while persistence is on
  ([High availability](../OPERATIONS.md#7-high-availability)).
- **`secrets.generate`** - the chart fills every credential left empty with a generated one
  and keeps it across upgrades, the way it keeps the database and NATS passwords: an admin
  API token (unless OIDC is set), the ingest HMAC secret, the at-rest encryption key and the
  export signing key. With it, `-f values-production.yaml --set secrets.existingSecret=""
  --set secrets.generate=true` installs a production instance with no Secret prepared by
  hand - plus the database's password (`postgres.auth.password`), which only the database
  knows, or `postgres.cloudnativepg.enabled=true`, whose operator generates its own. The
  notes Helm prints say how to read the token and the ingest secret back. Back
  the Secret up: the encryption key in it is the only key to the encrypted stores. It is for
  `helm install` and `helm upgrade` only, and for Flux, which runs them - a render without the
  cluster (`helm template`, Argo CD) draws new values every time, so there keep the
  credentials in `secrets.existingSecret`.
- **The backend's own service account** (`serviceAccount`), with no Kubernetes API token
  mounted - nor in any other pod of the chart, since none of them calls the API. A cloud
  role is bound to it and to nothing else: on EKS, the read-only role the AWS connector
  reads the account with, through an EKS Pod Identity association on
  `<release>-perspectivegraph-backend` or an IRSA annotation in `serviceAccount.annotations`
  ([the role](integrations.md#the-read-only-role)).
  The one exception is the Kubernetes connector (`connectors.enabled={kubernetes}`), which
  reads the cluster through its API: then the backend alone mounts a token, and the chart
  grants its account `get`/`list` on what the connector reads - never secrets, nothing that
  writes ([the Kubernetes connector](integrations.md#kubernetes-the-cluster-the-engine-runs-in)).
- **The bus and the database authenticate on their own.** The bundled NATS requires a
  user and a password the chart generates into a Secret and hands the backend, so a pod
  that can reach port 4222 cannot publish events past the ingest signature check. The
  bundled Postgres gets a random password on install (an existing install keeps its
  own). Both are kept across `helm upgrade`; a `helm template` render (Argo CD)
  cannot read the cluster, so there set `postgres.auth.password` and
  `nats.auth.password` - or bring `secrets.existingSecret` and `nats.auth.existingSecret`.
- **`networkPolicy.enabled`** (on by default) - only the backend may open a connection to
  the bundled NATS and Postgres; anything else that talked to them, a backup job say, goes
  in `networkPolicy.postgresFrom`. The backend and the dashboard stay open to the cluster,
  so the ingress controller reaches them wherever it runs; `networkPolicy.backendFrom` (the
  ingress controller's namespace, say) closes the backend to everyone else. It needs a CNI
  that enforces NetworkPolicy - which is why NATS authenticates too.
- **`nats.persistence.enabled`** (default on) keeps the event stream on a volume, so a
  NATS restart does not lose queued events, dead letters, or the record a merge gate
  waits on.
- **`backend.trustedProxyCidrs`** - the network the ingress controller and the dashboard are
  on, usually the cluster's pod CIDR. Without it every visitor has the address of one of those
  two, and the wrong tokens of one person lock out everybody.
- **`imagePullSecrets`** gives every pod the Secret for a registry that asks for a login. In a
  namespace with a quota on cpu or memory, every container has to ask for its share:
  `backend.resources`, `backend.waitResources`, `frontend.resources`, `nats.resources` and
  `postgres.resources` cover them all.
- The notes Helm prints carry a ⚠ when authentication is off, in the demo profile, and a line
  when triage decisions are kept in memory only or when the proxies are not named.
- **Startup ordering** - the backend has `initContainers` that block on the bundled
  Postgres:5432 and NATS:4222 before it boots, so a fresh install connects to
  its database on the first try instead of crash-looping on NATS or *silently* falling
  back to the in-memory graph when Postgres is slow. (External Postgres/NATS are
  assumed reachable and aren't gated.)

### Changing a value later

`helm upgrade` replaces the pods that read a changed value. The backend and the dashboard read
their settings only when they start, so without that the old ones would stay in force: a token
you took out of `auth.apiTokens` would go on working.

In two cases the chart cannot see that a credential has changed, and the restart is yours:

- it is in a Secret of your own (`secrets.existingSecret`, `nats.auth.existingSecret`, or
  `backend.tls.secretName`, where cert-manager renews the certificate);
- the chart is rendered without the cluster, by `helm template` or Argo CD. That is about
  tokens, keys, passwords, `postgres.dsn`, the addresses of webhooks, and a URL with a
  password in it. Every other setting replaces the pods there too.

```bash
kubectl rollout restart deployment/perspective-perspectivegraph-backend
```

After a new NATS password, add `statefulset/perspective-perspectivegraph-nats` to that command. After
a new self-signed certificate, add `deployment/perspective-perspectivegraph-frontend`: the dashboard
checks the backend against that same certificate.

While `persistence.enabled` is on, an upgrade stops the backend before it starts the new one,
because its files take one writer. For that moment neither the dashboard nor `/ingest` gets an
answer.

An install that Helm 4 made with a chart before 1.45.0 needs one command before it can do that.
Kubernetes filled in the settings of a rolling update there by itself, Helm 4 cannot take them
out, and with them in place Kubernetes refuses to stop the old pod first. The upgrade then changes
nothing and prints the command. Argo CD with server-side apply does not print it:

```bash
kubectl patch deployment perspective-perspectivegraph-backend --type merge \
  -p '{"spec":{"strategy":{"type":"Recreate","rollingUpdate":null}}}'
```

### From the volume to the database

`governanceBackend=postgres` is what more than one replica needs. Choose it before the first
decision is recorded if you can: no command copies what an install has already written to
files.

- The database starts with no suppressions, tickets, verdicts or history, and the audit log
  begins a new chain there. A route you had suppressed is back on the list.
- The files stay on their volume. The chart keeps its claim,
  `<release>-perspectivegraph-data`, when you turn `persistence.enabled` off, and the notes
  Helm prints say so.
- To go back to them, set `governanceBackend=file`, `persistence.enabled=true` and
  `backend.replicas=1`. What was recorded in the database meanwhile stays there.

### Uninstalling

`helm uninstall` takes the pods away and leaves the data, with the Secret that opens it.

- **What stays:** the volumes of the bundled database and of NATS, the one of
  `persistence.enabled`, and the Secret the chart made, which holds the database's password and
  the key to the encrypted stores. Install again under the same release name, in the same
  namespace, and the chart takes them back.
- **What goes:** everything else. With `postgres.cloudnativepg.enabled` that is the database
  too, with its volumes: only the backups in the bucket stay.

The Secret holds live credentials, and the volumes the map of your environment. Once the
release is gone and you do not need them any more:

```bash
kubectl delete pvc,secret -l app.kubernetes.io/instance=perspective
```

The Secret also stays when you move to one of your own (`secrets.existingSecret`). Yours needs
the same `STORE_ENCRYPTION_KEY`, or what was sealed with it cannot be opened. Once the backend
runs on yours, delete the old one: `kubectl delete secret perspective-perspectivegraph-secrets`.

### Transport security (TLS) & data-in-transit

The app speaks plain HTTP by default and expects TLS to terminate **at the edge** -
turn it on, it isn't hardcoded off:

- **HTTPS at the ingress (recommended):** `--set ingress.tls.enabled=true
  --set ingress.tls.secretName=perspectivegraph-tls`, and let cert-manager issue
  the cert (`--set ingress.annotations."cert-manager\.io/cluster-issuer"=…`).
- **HTTPS in the pod (no proxy):** `--set backend.tls.enabled=true
  --set backend.tls.secretName=<kubernetes.io/tls secret>` - the API + ingest
  servers then serve TLS ≥ 1.2 directly (env `TLS_CERT_FILE`/`TLS_KEY_FILE` for the
  non-Helm/compose case). The dashboard calls them over HTTPS too, and checks the
  certificate:
  - The certificate has to be for the backend's Service, `<release>-perspectivegraph-backend`,
    or for the name in `backend.tls.serverName`.
  - The Secret has to hold the authority that issued it, under `ca.crt`, where cert-manager
    puts an authority of your own. `backend.tls.caKey` names another key: `tls.crt` for a
    self-signed certificate, `""` for one from a public authority.
  - The ingress has to call the backend over HTTPS as well. The chart sets the annotations
    ingress-nginx and F5 NGINX read for that; another controller may need its own setting.
  - To turn it off again, first run `kubectl delete ingress <release>-perspectivegraph-api`, the
    Ingress of the backend's own paths. Helm would delete it last, and ingress-nginx refuses a
    path that another Ingress still has.
  - After each renewal, and before the old certificate expires,
    [restart the backend](#changing-a-value-later).
- **Database in transit:** the connection carries the attack map, so for a
  managed/external Postgres set `--set postgres.sslMode=verify-full`. The chart defaults an
  external DB to `require`, which encrypts and does not check who answers; the bundled
  in-cluster DB stays `disable` since it has no TLS. When the database's certificate comes
  from an authority of its own, give the chart that authority, or the backend does not start.
  Save it as `ca.crt`, put it in a Secret and name the Secret in `postgres.caSecret`:

  ```bash
  kubectl create secret generic perspective-db-ca --from-file=ca.crt
  ```

  - Amazon RDS and Aurora: the bundle at
    `https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem`.
  - Cloud SQL: the instance's server CA. With an authority of the instance's own, the
    certificate does not carry the host name, so set `postgres.sslMode=verify-ca`.
- **NATS in transit:** point `NATS_URL` at a `tls://` endpoint; `NATS_TLS_CA`
  trusts a private CA and `NATS_TLS_CERT`/`NATS_TLS_KEY` add a client cert for
  **mutual TLS** (Helm: `--set nats.tls.enabled=true --set nats.tls.secretName=…`, a Secret
  with `ca.crt`, `tls.crt` and `tls.key`). If NATS asks for no client certificate, `ca.crt` is
  enough, with `--set nats.tls.clientCertificate=false`.
- **mTLS for all in-cluster traffic (the easy way):** run a **service mesh**
  (Linkerd / Istio) - it transparently mTLS-wraps every pod-to-pod hop (backend ↔
  Postgres ↔ NATS ↔ dashboard) with automatic cert rotation and **no app changes**;
  the per-component TLS knobs above are for when you *don't* run a mesh.
- **Secrets at rest:** the chart writes credentials to a Kubernetes `Secret`
  (base64, not encrypted in etcd by default). Either enable etcd encryption, or
  manage the Secret externally - `--set secrets.existingSecret=<name>` makes the
  chart **stop creating its own** and read a Secret you supply (External Secrets /
  Sealed Secrets / Vault). `STORE_ENCRYPTION_KEY`, once set, encrypts the stores on the
  backend's volume.

Every optional capability is wired through both `docker-compose.yml` (as
`${VAR:-}` passthroughs, off by default) and the chart, so a feature you enable in
code is actually reachable in the running stack:

- **Agentless connectors** - `--set connectors.enabled='{aws,azure}'` pulls cloud
  posture on a schedule (`connectors.interval`); the AWS connector runs from mounted
  fixtures unless `connectors.aws.mode=sdk`: `--set 'connectors.enabled={aws}' --set
  connectors.aws.mode=sdk --set connectors.aws.region=eu-west-1`, and `connectors.aws.roleArn`
  only to read other accounts; the Azure connector reads no
  Azure account yet, only the project's own sample file (`connectors.azure.mode=fixtures`).
- **SSO login** - `auth.oidc.clientId` / `authorizeUrl` / `tokenUrl` / `scopes` are
  the SPA-facing coordinates the dashboard login gate reads from `GET /auth/config`
  to run the Authorization-Code + PKCE flow (the `issuer`/`audience`/`jwksUrl` trio
  above does the server-side token verification). The page calls `tokenUrl` itself, so the
  chart also adds it to the dashboard's Content-Security-Policy, and refuses to render an
  address a policy cannot name. The IdP has to accept requests from the dashboard's origin
  ([SSO login](security.md#multi-tenant-isolation--sso-login)).
- **Dev workflow** - `github.token` makes the PR comment and the merge-gate status real (without
  it they are only logged) and switches fix pull requests on, for the repositories `repoAllowlist` names
  (`--set 'repoAllowlist={acme/payments-api}'`; empty refuses every write);
  `github.dashboardUrl` is the dashboard's address, where a merge-gate status links to that
  commit's page.
- **AI-native layer (Claude or HuggingFace)** - `ai.apiKey` (Anthropic) enables
  `/ai/*` (NL query, exec summary, path explain); empty keeps it self-gated off.
  `ai.hf.token` is the free OpenAI-compatible alternative, used when `ai.apiKey` is
  empty (`ai.hf.model`/`ai.hf.baseUrl` tune it). Both keys land in the Secret;
  `ai.model`/`baseUrl`/`maxTokens` are optional overrides.
- **Hardening** - `scrubIngest` (on by default) redacts secret-looking values out
  of scanner output before the store; `crypto.storeEncryptionKey` encrypts the
  file-backed governance stores at rest and `crypto.exportSigningKey` signs graph
  exports (both land in the Secret).
