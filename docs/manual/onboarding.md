# Onboarding runbook

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Pointing it at your own environment, source by source, until the first path appears.

PerspectiveGraph does **not** scan your infrastructure - it *correlates* the
output of the scanners you already run. There are no agents. Two sources are read by the
engine itself, read-only: AWS accounts (the AWS connector) and the Kubernetes cluster it is
installed in (the Kubernetes connector) - [connecting your own](connect-your-own.md) says where
each applies. Everything else your CI or cron runs and **POSTs** to the ingest endpoint, and
that is what this runbook covers, source by source: the minimum to light up a real attack path.

Set these once for every snippet below: the ingest endpoint, the API, and the repository, as
`owner/repo`, whose pull requests get the comments:

```bash
export INGEST_URL=http://your-host:8081
export API_URL=http://your-host:8080
export SLUG=acme/payments-api
```

---

## 0. Prerequisites

- The stack is up. Quickest path: **`make up-full`** runs everything in
  containers (infra + backend + dashboard on `:3000`). For the host dev loop use
  `make up` (just **Postgres+AGE**) then `make run-backend`. OpenSearch
  and `THREATINTEL=on` are optional. With `make up-full`, `INGEST_URL` is
  `http://localhost:8081` and `API_URL` is `http://localhost:8080`.
- Network: the tester's CI/cron can reach `INGEST_URL`. ⚠️ **`make up-full` and `make demo`
  run open** - no credential on the API or the ingest endpoint, bound to `127.0.0.1` - which
  is right for a laptop and wrong for anything else. A deployment others reach requires
  both, and with `PG_ENV=production` the backend refuses to start without them: see
  [Authentication](#authentication) below, or let `make prod-init` or the chart's
  `secrets.generate` create them ([connecting your own](connect-your-own.md)).
- You can run **Trivy, Semgrep, Cloud Custodian, Falco** against the target, and
  add one **CI step** for build provenance.
- You can **tag** your sensitive data stores (this is what makes them targets -
  see §3).

Health check first. Both answer `ok`:

```bash
curl -s $INGEST_URL/healthz
curl -s $API_URL/healthz
```

### Authentication

If the backend runs with auth enabled (it should, outside a laptop), every
request must be signed/authorized - otherwise you get `401`.

- **Ingest** (`INGEST_HMAC_SECRET` set): every report must be signed. The binary does it -
  `perspectivegraph ingest <source> <file>`, the same release binary as the server (and as
  the `gate`), signs each request afresh, retries a 429 or a 5xx with a new signature, and
  with `-wait` returns only once the report is in the graph. `INGEST_HMAC_SECRET_FILE` in place
  of `INGEST_HMAC_SECRET` names a file that holds the secret:

  ```bash
  export INGEST_URL=https://pg.example.com INGEST_HMAC_SECRET=...
  perspectivegraph ingest -slug acme/payments-api -sha "$GITHUB_SHA" -pr 42 trivy report.json
  kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding -A -o json \
    > cluster.json && perspectivegraph ingest -cluster prod-eu -snapshot cluster:prod-eu k8s cluster.json
  ```

  `-repo`, `-slug`, `-sha`, `-pr`, `-account`, `-cluster` and `-snapshot` are the query
  parameters the endpoint reads, and `-tenant` selects a per-tenant secret. It sends only
  the v2 signature, so it needs an engine of 1.20 or later.

  It prints how many nodes and edges the engine took from the report, and what it left out.
  A line that begins with `warning:` is about something that was taken and does not do what
  you may expect. It ends with an error when the report is refused, and when a dump sent as a
  whole cluster lacks a kind that every cluster has.

  Without the binary, sign with HMAC-SHA256 (v2) yourself and send the signature with the
  time you signed it. The signed text is five lines - `v2`, the unix time, the method, the
  path, the query, then the hex SHA-256 of the body - with the query's parameters **sorted
  by name** and URL-encoded as sent. A reusable helper: `pgsign2` takes the path, the sorted
  query and the file, and sets `PG_TS` and `PG_SIG`:

  ```bash
  export INGEST_HMAC_SECRET=...
  pgsign2() {
    PG_TS=$(date +%s)
    local sum; sum=$(openssl dgst -sha256 -hex < "$3" | sed 's/^.*= //')
    PG_SIG=v2=$(printf 'v2\n%s\nPOST\n%s\n%s\n%s' "$PG_TS" "$1" "$2" "$sum" |
      openssl dgst -sha256 -hmac "$INGEST_HMAC_SECRET" -hex | sed 's/^.*= //')
  }
  q='pr=42&sha=deadbeef&slug=acme%2Fpayments-api'
  pgsign2 /ingest/trivy "$q" report.json
  curl -sS -X POST "http://localhost:8081/ingest/trivy?$q" -H 'Content-Type: application/json' \
    -H "X-PerspectiveGraph-Timestamp: $PG_TS" -H "X-PerspectiveGraph-Signature-V2: $PG_SIG" \
    --data-binary @report.json
  ```

  Each signature is accepted once, within five minutes of its timestamp - sign every
  request afresh. The timestamp is in whole seconds, so the same report signed twice within one
  second has the same signature, and the second is refused with 401: wait for the next second.
  `perspectivegraph ingest` does. The v1 form (`X-PerspectiveGraph-Signature: sha256=` + the HMAC of the
  body alone) is refused unless `INGEST_HMAC_ACCEPT_V1=true`; the `gate` subcommand, the
  GitHub Action, the Postman collection and `perspectivegraph ingest` all send v2 alone.

- **API** (`API_TOKENS` set): send `Authorization: Bearer <viewer-token>` on
  every GraphQL request. The in-browser playground is disabled when auth is on, also on an
  instance that lets visitors in with `API_ANONYMOUS_ROLE`.
  `GET /auth/me` with the same header shows what the token resolved to - the quickest way
  to tell a wrong token (401, `invalid_credential`) from one that expired (401,
  `expired_credential`) and from a role that is too low (`"canWrite": false`).

- **Multi-tenant** (`INGEST_HMAC_SECRETS` / token `:tenant` suffix): add
  `-H "X-Tenant: <your-tenant>"` to ingest requests and sign with *that tenant's*
  secret; the API token's tenant scopes what you can read. Each tenant's data is
  fully isolated in its own graph.

- **Audit-of-views** (`AUDIT_LOG_PATH` set): the tool is a map of how to breach
  the org, so set this in production - it tamper-evidently records who *viewed*
  the attack paths/graph (with the path ids seen) and who *exported* the map, not
  just who changed it. [Check its integrity](../OPERATIONS.md#verifying-the-chain) with
  `perspectivegraph verify-audit <path>`, in the backend's container.

The snippets below show the unsigned, single-tenant form for readability; add the
signature / bearer / `X-Tenant` headers when auth and tenancy are enabled.

---

## 1. The order that builds a correct graph

Feed these sources. Order doesn't strictly matter (edges whose endpoints haven't
arrived yet are retried), but this is the logical flow:

| # | Source | Endpoint | Gives the graph |
|---|--------|----------|-----------------|
| 1 | Cloud Custodian | `POST /ingest/custodian` | cloud topology + IAM + the `internet_exposed`/`crown_jewel` markers |
| 2 | Trivy | `POST /ingest/trivy` | images → libraries → CVEs |
| 3 | CI build provenance | `POST /ingest/build` | the **image ↔ repository** link (`BUILT_FROM`) |
| 4 | Semgrep | `POST /ingest/semgrep` | repository → code weaknesses / secrets |
| 5 | Falco | `POST /ingest/falco` | runtime confirmation on containers |
| 6 | Kubernetes dump | `POST /ingest/k8s` | **exposure topology**: Ingress→Service→Pod→SA→Role |
| 7 | Cloud network | `POST /ingest/cloudnet` | **reachability**: internet-facing SGs, SG-to-SG, VPC peering |
| 8 | IAM authorization | `POST /ingest/iam` | **privilege escalation**: `CAN_ESCALATE_TO` edges to account-admin, public-trust roles |
| 9 | EKS access | `POST /ingest/eks` | **cluster ↔ account**: Pod Identity (service account → IAM role), access entries (IAM principal → cluster-admin) |
| 10 | Lambda | `POST /ingest/lambda` | **serverless entry points**: functions anyone can invoke → their execution role |
| 11 | API Gateway | `POST /ingest/apigateway` | **API entry points**: routes that answer without credentials → the functions and load balancers behind them |
| 12 | Data classification | `POST /ingest/dataclass` | **sensitive assets**: the buckets and databases in which Macie or a DLP tool found sensitive data |

> **Ingesting more than one cloud account?** Add `?account=<id>` to the cloud sources.
> Identifiers like `i-…` and `sg-…` are unique only *within* an account, so without it
> two accounts that happen to share one merge into a single asset - and the engine then
> reports paths running through a machine that does not exist. Identities need no flag
> (an ARN already carries its account). Leave it off only when nothing else names the account.
> The AWS connector always does: a machine it reads, and the same machine sent without the
> account, are two assets, and no route passes from one to the other.
>
> **More than one Kubernetes cluster?** Add `?cluster=<name>` to each cluster's dump, and give
> the merge gate the same name. Every cluster has a `prod` namespace, a `default` service
> account and a `cluster-admin`, so without it two clusters describe one imaginary cluster, and
> a route can enter one and end in the other's cluster-admin. One cluster needs no flag, but name
> it from the first dump on if you will name it later: what was sent without the name stays
> beside the named objects, as a second cluster.

> **Complete snapshots: `?snapshot=`.** An ingest that describes a scope *in full* lets
> the engine forget what that scope no longer contains - see
> [Operating it](running.md#operating-it-freshness-backup--dr). Trivy (an image scanned by reference)
> and Semgrep (a repository named with `?repo=`) declare it on their own. For any other
> source you say it: `?snapshot=cluster:prod` on a dump of the whole cluster,
> `?snapshot=aws:123456789012/eu-west-1` on a whole account's network. Name only a scope
> you really sent in full: what it omits is retracted. Name it from the first report on: what
> was sent without a scope is not retracted by a complete snapshot that comes later, and stays
> until `GRAPH_TTL` ([Keep it fresh](#keep-it-fresh-so-it-cant-drift-into-fiction)).
> `?snapshot=none` declares a report
> partial - a Trivy scan filtered by `--severity` or `--ignore-unfixed`, sent beside an
> unfiltered feed of the same image. A pull request's scan (`slug`/`sha`/`pr`) is never
> complete, and asking for it is refused.
>
> A dump sent as a whole cluster (`cluster:<name>`) is checked, because kubectl writes what it
> could read and leaves out the rest. An empty one is refused. One that lacks a kind every
> cluster has - pods, services, service accounts, roles or bindings - adds what it holds,
> retracts nothing, and the answer names what is missing (`incomplete`).


Sources 6–8 are the **discovery** collectors: they extract the network/exposure
topology and IAM privilege-escalation graph automatically, so paths form without
hand-stitched ids.

---

## 2. Per-source snippets

The answer to a report says what the engine took from it: `nodes` and `edges`. When it has
`warnings`, read them: they name what was taken and does not do what you may expect.

A report is one JSON document. A file that holds two is refused: send each by itself. Only Falco's
alerts may follow one another in one file.

### Trivy (dependency / image CVEs)

The report's `ArtifactName` becomes the Image node - pass the **full image ref**
you actually deploy. `slug`/`pr`/`sha` attach PR context so the action layer can
comment on the right pull request.

Scanning an archive instead - `trivy image --input image.tar`, the usual route in CI
without a Docker daemon - makes `ArtifactName` the file path, which matches no
workload. The Image node then takes the tag the archive was saved with, which Trivy
records in `Metadata.Reference`, so save it under the ref you deploy:
`docker save registry.example.com/payments-api:1.4.2 -o image.tar`. An archive saved
by image ID carries no tag at all: its node keeps the path, says why on the node
(`name_note`), and joins nothing.

```bash
trivy image --format json --output trivy.json registry.example.com/payments-api:1.4.2

curl -sS -X POST "$INGEST_URL/ingest/trivy?slug=$SLUG&pr=42&sha=$(git rev-parse HEAD)" \
  -H 'Content-Type: application/json' --data-binary @trivy.json
```

A scan of files, such as `trivy fs .`, knows only the folder, and that is `.` for most
projects. Add `repo`: with `?repo=payments-api` the asset is `./payments-api`, and
`./payments-api/backend` for a scan of the folder `backend`. Without `repo` it takes the name in
`slug`. With neither, all scans of `.` are one asset, and `warnings` says so. No workload runs a
folder, so scan the image you build from it too: the routes go through the image.

### CI build provenance (the link that connects code findings)

Emit this from CI **right after pushing the image**. Without it, Semgrep findings
float disconnected from the running workload. `image` must match the image Trivy
reported - its `ArtifactName`, or the saved tag for an archive scan; `repository` must
match Semgrep's `repo` (next step).

```bash
curl -sS -X POST "$INGEST_URL/ingest/build" -H 'Content-Type: application/json' -d '{
  "image":      "registry.example.com/payments-api:1.4.2",
  "repository": "payments-api",
  "slug":       "'"$SLUG"'",
  "sha":        "'"$(git rev-parse HEAD)"'"
}'
```

### Supply-chain provenance (cosign / SLSA / SBOM)

Emit this from CI after signing/attesting the image. It stamps the image with
its **trust signals** and **bill of materials**, assembled straight from the
tools you already run - no bespoke format:

```bash
IMG="registry.example.com/payments-api:1.4.2"
SIGNER=(--certificate-identity-regexp '^https://github\.com/acme/payments-api/'
        --certificate-oidc-issuer https://token.actions.githubusercontent.com)

syft "$IMG" -o cyclonedx-json > sbom.json

SIGNED=null
if cosign verify "${SIGNER[@]}" "$IMG" > /dev/null 2> cosign.log; then SIGNED=true
elif grep -qE 'no (signatures found|matching (signatures|attestations))' cosign.log; then SIGNED=false
fi
cat cosign.log

SLSA=null
if cosign verify-attestation --type slsaprovenance "${SIGNER[@]}" "$IMG" > /dev/null; then SLSA=3; fi

jq -cn --arg image "$IMG" --argjson signed "$SIGNED" --argjson slsa "$SLSA" --slurpfile sbom sbom.json \
  '{image: $image, signed: $signed, slsa_level: $slsa, provenance_builder: "github-actions",
    source_repo: "payments-api", sbom: $sbom[0]}' |
  curl -sS -X POST "$INGEST_URL/ingest/supplychain" -H 'Content-Type: application/json' --data-binary @-
```

- **`SIGNER`** is who signs your images - here, a GitHub Actions workflow of `acme/payments-api`.
  cosign refuses to check a keyless signature without both flags. For an image signed with a key,
  write `SIGNER=(--key cosign.pub)`.
- **`signed`** is `true` when cosign accepts the signature, and `false` when it finds none by that
  signer. When the check itself fails - a wrong flag, a registry that does not answer - it stays
  `null`, "not assessed", and the message says why.
- **`slsa_level`** is the level your build reaches. It is sent only when cosign accepts the
  attestation.
- A `null` changes nothing: what an earlier report said of the same image stays.

`sbom` accepts the raw CycloneDX document above **or** a plain
`[{"name","version","type","purl"}]` list. Each component becomes a
`Library`/`Package` the image `DEPENDS_ON`. Include each component's `purl`: it gives
a Maven or npm component the name Trivy uses (`org.apache.logging.log4j:log4j-core`,
`@babel/traverse`), so it meets the CVE Trivy found on it instead of standing beside it.
It also says which package is Python's: `typing_extensions` in a scan and `typing-extensions` in an
SBOM are then one.

An image with `signed:false` that the internet reaches breaks the
`no-internet-to-unsigned-image` invariant: Today counts it under *Policy invariants broken*, the
API names it in `invariantViolations`, and its routes mark the image *unsigned*. Each such image
is one violation, however many ways lead to it. An image that
was not assessed breaks nothing: unknown is not the same as unsigned.

### Semgrep (SAST weaknesses + secrets)

`repo` **must equal** the build provenance `repository`, so findings hang off the
same Repository node that `BUILT_FROM` links to.

```bash
semgrep --config auto --json --output semgrep.json

curl -sS -X POST "$INGEST_URL/ingest/semgrep?repo=payments-api&slug=$SLUG&pr=42&sha=$(git rev-parse HEAD)" \
  -H 'Content-Type: application/json' --data-binary @semgrep.json
```

Without `repo`, the repository has the name in `slug`. With neither, the findings of all such
reports are on one repository, `unknown-repo`, and `warnings` says so.

A report outside a pull request - with `repo`, without `slug`, `pr` and `sha` - counts as the
whole repository: findings it no longer lists are retracted. If you scan a repository in parts,
give each part a scope of its own, `&snapshot=repository:payments-api/services/a`, or each scan
takes back what the other found.

### Cloud Custodian (cloud inventory + IAM)

The collector consumes a **bundle** that groups Custodian's per-policy
`resources.json` outputs by resource type. Assemble it like this (real AWS field
shapes - EC2 `PublicIpAddress`/`IamInstanceProfile`/`Tags`, ALB `Scheme`, IAM
`c7n:AttachedPolicies`, S3 ACL grants, RDS `PubliclyAccessible`):

```bash
curl -sS -X POST "$INGEST_URL/ingest/custodian" -H 'Content-Type: application/json' -d '{
  "provider": "aws",
  "account_id": "123456789012",
  "policies": [
    { "policy": "elb-internet-facing", "resource": "aws.app-elb", "resources": [
      { "LoadBalancerName": "prod-alb", "Scheme": "internet-facing", "Tags": [{"Key":"app","Value":"payments"}] }
    ]},
    { "policy": "ec2", "resource": "aws.ec2", "resources": [
      { "InstanceId": "i-0abc", "PublicIpAddress": "203.0.113.10",
        "IamInstanceProfile": {"Arn": "arn:aws:iam::123456789012:instance-profile/payments-profile"},
        "Tags": [{"Key":"Name","Value":"payments-vm"},{"Key":"app","Value":"payments"}] }
    ]},
    { "policy": "instance-profiles", "resource": "aws.iam-profile", "resources": [
      { "InstanceProfileName": "payments-profile",
        "Arn": "arn:aws:iam::123456789012:instance-profile/payments-profile",
        "Roles": [{"RoleName": "payments-role", "Arn": "arn:aws:iam::123456789012:role/payments-role"}] }
    ]},
    { "policy": "iam-admin", "resource": "aws.iam-role", "resources": [
      { "RoleName": "payments-role", "Arn": "arn:aws:iam::123456789012:role/payments-role",
        "c7n:AttachedPolicies": [
        {"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"} ] }
    ]},
    { "policy": "s3-classified", "resource": "aws.s3", "resources": [
      { "Name": "customer-pii", "Tags": [{"Key":"classification","Value":"pii"}] }
    ]}
  ]
}'
```

**These types are read:** `aws.ec2`, `aws.iam-profile`, `aws.iam-role`, `aws.app-elb`, `aws.elb`,
`aws.s3`, `aws.rds` and `aws.account`. Resources of any other type are left out, and the answer
counts them by type (`ignored`). The account can also come with the request, as `?account=<id>`; a
bundle whose `account_id` is another one is refused.

**Have Custodian add the roles' policies.** It lists a role without them, and an administrator
role is known by its `AdministratorAccess` policy. This policy exports the roles that have it:

```yaml
- name: iam-admin
  resource: aws.iam-role
  filters:
    - type: has-specific-managed-policy   # writes c7n:AttachedPolicies
      value: AdministratorAccess
```

**Keep the resources' own fields.** A load balancer's name and an RDS identifier are unique only
within one account and Region: the collector keys them with the bundle's `account_id` and the
Region in their `LoadBalancerArn` / `DBInstanceArn` (or a top-level `"region"` when the bundle is
one Region's export), and links a load balancer only to instances in its own Region, read from
their `Placement`. Custodian's output carries all of these; a bundle assembled by hand without
them keys by account alone.

**Include the `aws.iam-profile` policy.** EC2 reports an instance's *profile*, not its role, and
a profile is often named differently from the role inside it - Terraform and CloudFormation
name them separately. With the profiles in the bundle the instance reaches its real role; without
them the role is guessed to share the profile's name, and that join is marked as inferred and
weighs half. Roles are keyed on their `Arn`, as the IAM and network feeds key them, so the same
role is one node whichever source reported it. The step from instance to role is priced from the
instance's `MetadataOptions.HttpTokens`, as the network feed prices it, so the two feeds agree on
it; and when the network feed states a join Custodian could only guess, the stated one stays,
whichever arrives first.

**Keep each bucket's `Policy`.** A bucket is made public through its policy today - ACLs are
disabled by default on buckets created since April 2023 - and Custodian's `aws.s3` resources
carry the policy as AWS returns it. A statement that allows `s3:GetObject` to `"Principal":"*"`
makes the bucket public and its data disclosed, and one that allows only `s3:PutObject` makes
it exposed without disclosing it - unless a condition confines the statement to fixed values
of the keys AWS lists for this: the caller's account, organization or ARN (`aws:PrincipalAccount`,
`aws:PrincipalOrgID`, `aws:PrincipalArn`), its network (`aws:SourceIp` no wider than `/8`,
`aws:SourceVpc`, `aws:SourceVpce`), the resource calling (`aws:SourceArn`, `aws:SourceAccount`).
That is S3 Block Public Access's own definition of public. Any other condition - a `Referer`, a
user agent, TLS - is one a stranger can meet, and a wildcard or a negated operator confines no
one. A `Deny` closes what an `Allow` opens only when it has no condition: "deny unless over TLS"
does not stop an attacker who uses TLS. The node says which (`public_via`: `bucket policy` or `acl`).
The roles and users a policy names - often in other accounts - get a `HAS_PERMISSION` edge to
the bucket: the access is on the bucket, whatever their own policies say.

**Export the account's Block Public Access too.** Block Public Access is set on a bucket, on
the whole account, or both, and S3 applies the stricter of the two, setting by setting:
`IgnorePublicAcls` voids an ACL grant, `RestrictPublicBuckets` keeps strangers out of a public
policy. `BlockPublicAcls` and `BlockPublicPolicy` only refuse new grants and leave existing
ones in force, so they close nothing. The bucket's settings come with the bucket when the
`check-public-block` filter annotates them (`c7n:PublicAccessBlock`). The account's come from
one more policy in the export:

```yaml
- name: account-public-access-block
  resource: aws.account
  filters:
    - type: s3-public-block   # annotates c7n:s3-public-block
      key: RestrictPublicBuckets
      value: present          # an account with no setting has nothing to apply
```

It needs `s3:GetAccountPublicAccessBlock`, which `SecurityAudit` includes. Without it, a bucket
the account closes is reported open. The node names the setting that closed it
(`public_blocked_by`, for example `RestrictPublicBuckets (account)`), and its exposure is
written either way, so a bucket closed after an export is retracted by the next one.

### Falco (runtime confirmation)

Point **falcosidekick**'s webhook output at the endpoint, or POST raw Falco JSON
(`-o json_output=true`). Each alert needs `output_fields["container.name"]`
(or `container.id`); include `container.image` so the runtime container links to
the scanned image (its ref must match Trivy's, after registry strip). In Kubernetes,
keep Falco's `k8s.pod.name` and `k8s.ns.name`: the alert then lands on the pod the
cluster dump describes, and marks its routes runtime-confirmed. `cluster` is the name you
give that cluster's dump: without it the alert does not meet the pod.

An alert about a process that runs in no container has `host` in the place of the container. It
belongs to the machine, and Falco names that in the alert's `hostname`: keep it. Without it, the
alerts of all machines are on one asset, `host`, and `warnings` says so.

```bash
curl -sS -X POST "$INGEST_URL/ingest/falco?cluster=prod-eu" -H 'Content-Type: application/json' -d '{
  "rule": "Terminal shell in container",
  "priority": "Warning",
  "output": "A shell was spawned in a container",
  "output_fields": {
    "container.name": "payments",
    "container.image": "registry.example.com/payments-api:1.4.2",
    "k8s.pod.name": "payments-7d9", "k8s.ns.name": "prod"
  }
}'
```

An alert counts as live for 24 hours (`FALCO_ALERT_WINDOW`) from the `time` it carries, or from its
arrival when it carries none, as here. Until then the routes through its container are P1. After
that they go back to their own priority, and the container keeps the last alert: its rule, its
priority and its time. An alert already older than that when it arrives never counts as live, and
neither does one of priority Informational or Debug.

### Kubernetes topology (auto-discovered exposure)

**Installed with the Helm chart, the engine can read its own cluster instead:** add
`kubernetes` to `connectors.enabled` and set `connectors.kubernetes.clusterName`, and the
backend pulls everything below on its own schedule - no dump to post
([the Kubernetes connector](integrations.md#kubernetes-the-cluster-the-engine-runs-in)). A
dump is for a cluster the engine does not run in.

Post a raw cluster dump and PerspectiveGraph discovers the exposure topology, with no
hand-stitched ids:

![A route read from a cluster dump. An Ingress is exposed to the internet, and so is a Service of type LoadBalancer or NodePort: an attack path starts there. The Ingress ROUTES_TO the Service its rule names; the Service EXPOSES the Pods its selector matches; the Pod ASSUMES the ServiceAccount its spec names, and HOSTS its image, where a scan adds its CVEs; the ServiceAccount ASSUMES the Role or ClusterRole a binding grants it.](../diagrams/kubernetes-route.svg)

Every container that keeps running in a pod counts, sidecars and debug containers included. An
init container that ends before the others start does not. The pod's `status` says which digest each
one runs, so a scan of that digest meets a pod that names only a tag.

A report may weigh 32 MiB at most, and the dump of 1,500 pods comes close to that. Passed through
`jq -c .` it is about three times smaller ([more](connect-your-own.md#on-a-laptop)).

```bash
kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding \
  -A -o json > cluster.json &&
curl -sS -X POST "$INGEST_URL/ingest/k8s?cluster=prod-eu&snapshot=cluster:prod-eu" \
  -H 'Content-Type: application/json' --data-binary @cluster.json
```

- **`cluster`** is the cluster's name: on EKS the EKS name, elsewhere one you choose. It keeps two
  clusters' `prod/web-sa` two service accounts.
- **`snapshot`** says that the dump is the whole cluster, so what the next one no longer holds
  leaves the graph. Send both from the first dump on: what a dump without them brought stays
  beside the named cluster until `GRAPH_TTL`.

Include `role` in that list: a Role belongs to its namespace, and the engine keys it with the
namespace, so a `deployer` in one namespace and a `deployer` in another keep their own rules.

**On EKS, the routes continue into the AWS account, and back** (OWASP Kubernetes Top 10,
K08 cluster-to-cloud lateral movement):

- **IRSA.** A service account annotated `eks.amazonaws.com/role-arn` gets an `ASSUMES` edge
  to that IAM role, keyed by ARN as the IAM feed keys it - so a pod's route continues into
  the role's escalations.
- **Escape to the node.** Add `node` to the `kubectl get` list and send the dump with
  `account`, the account the nodes run in: a pod that can escape its container (privileged,
  host namespaces, `hostPath`, dangerous capabilities) reaches its node's EC2 instance, read from
  the node's `providerID`, and from there the instance's role through IMDS, as the network feed
  draws it. Without `account` the instance is one that no other feed describes, and the route
  ends there.
- **aws-auth.** Put this config map of `kube-system` into the same dump: each IAM role or
  user it maps assumes the cluster roles its groups and username are bound to in *this*
  cluster, and `system:masters` is cluster-admin. Sent on its own it binds nothing, because the
  bindings are in the dump. aws-auth names a role without its IAM path,
  so a role created under a path does not meet the IAM feed's node.
- **Pod Identity and access entries** live in the EKS API, not in the cluster: the AWS
  connector reads them, or post an EKS bundle to `/ingest/eks` (see
  `backend/testdata/eks-sample.json`). Its cluster names must be the `?cluster=` the dumps are
  sent with. An access entry's `kubernetesGroups` are not read yet.

The dump with the nodes and the map in it:

```bash
kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding,node \
  -A -o json > objects.json &&
  kubectl get configmap aws-auth -n kube-system -o json > aws-auth.json &&
  jq -s '{kind: "List", items: (.[0].items + [.[1]])}' objects.json aws-auth.json > cluster.json &&
  curl -sS -X POST "$INGEST_URL/ingest/k8s?cluster=prod-eu&snapshot=cluster:prod-eu&account=123456789012" \
    -H 'Content-Type: application/json' --data-binary @cluster.json
```

On a cluster without `aws-auth` this stops at the second command: send `objects.json` then.

**From a pull request, send what the pull request renders.** A change to a manifest is
how most routes actually open - publish a Service, widen an RBAC rule - and until the
merge gate could attribute that change to a commit it stayed silent on exactly the kind of
work that opens a path. So the dump accepts the same `?slug=&sha=&pr=` the scanner
endpoints take, beside the cluster's name, and stamps the objects it CONTAINS with them:

```bash
helm template . > rendered.json   # or: kustomize build . | yq -o json
curl -sS -X POST "$INGEST_URL/ingest/k8s?cluster=prod-eu&slug=$SLUG&sha=$(git rev-parse HEAD)&pr=42" \
  -H 'Content-Type: application/json' --data-binary @rendered.json
```

Two rules keep the attribution honest, and both are tested. Objects the dump only
*mentions* are never stamped: `cluster-admin` is shipped by Kubernetes and every
escalation ends at it, so attributing it to your commit would put that commit on every
route in the cluster. And a dump sent without those parameters - a nightly snapshot of the
live cluster, say - belongs to no commit and is stamped with nothing, exactly as before.

### Cloud network reachability (auto-discovered)

Post security groups + instances + VPC peerings; PerspectiveGraph derives who can
reach whom (`0.0.0.0/0` or `::/0 → internet_exposed`, SG-to-SG ingress → `CONNECTS_TO`,
carrying the ports it opens). Keep each rule's `IpProtocol`, `FromPort` and `ToPort`, and
the IPv6 sources under `Ipv6Ranges` where AWS puts them: exposure is decided port by
port, so the path shows *internet-exposed · tcp/443*, and a shell or database open to
the internet (SSH, RDP, the Kubernetes API, PostgreSQL…) gets a warning of its own. A
rule without a protocol counts as all traffic, as before. For **reachability
precision**, also include the instances' addresses (`PrivateIpAddress`,
`PublicIpAddress`, as `describe-instances` returns them) and `subnets` +
`route_tables` + `network_acls`: an instance is then internet-exposed only on the ports that have a
public address to arrive at, a route to an internet gateway for their family and a NACL
that lets them through, first match by rule number - so an open SG on a private-subnet
instance, on one with no public IP, or behind an ACL that allows only 443 is no longer a
false positive, and ICMP alone is never an entry point. Omit them and the SG alone
decides (backward-compatible); the note on *internet-exposed* then says what the data did not have
(`exposureBasis` in GraphQL). Each of an instance's `NetworkInterfaces` listed with its
`Groups`, as `describe-instances` returns them, is reached on its own, through its `SubnetId`
and its groups, on its own addresses (`Association.PublicIp`, `Ipv6Addresses`); listed
without, its addresses are the instance's. The verdict is re-evaluated on every ingest: close a
security group and the next ingest retracts the exposure.

**ECS services** are workloads too: add them as `ecs_services`, one per service with its
`serviceArn`, `taskRoleArn`, `assignPublicIp` and the `securityGroups` and `subnets` of its
network configuration (flattened from `describe-services` and `describe-task-definition`; the
AWS connector does this). A service is exposed by the same rules as an instance - a public
address only when it assigns one - takes part in SG-to-SG reachability, and assumes its task
role, which any of its containers can fetch. Add the `targetGroups` it registers in
(`loadBalancers[].targetGroupArn` in `describe-services`), and a load balancer reaches it. One
in bridge or host mode has no network configuration: it is reached through its target groups,
or through the Cloud Map service it registers in.

**Load balancers** go under `load_balancers`, one per `describe-load-balancers` entry
(`LoadBalancerArn`, `LoadBalancerName`, `Type`, `Scheme`, `IpAddressType`, `SecurityGroups`,
`AvailabilityZones[].SubnetId`) with its `Listeners` (`Protocol`, `Port`) and `TargetGroups`
(`TargetGroupArn`, `TargetType`, `Protocol`, `Port`, and `Targets` from
`describe-target-health`: `Id`, `Port`) folded in; the AWS connector assembles this. Where two
VPCs use the same addresses, the `VpcId` of each target group, instance and subnet, with the
subnet's `CidrBlock`, says which instance an address is of. An internet-facing one is an entry
point on the ports its listeners serve that its groups admit, from subnets routed to an
internet gateway; an internal one is not. It `ROUTES_TO` its targets - an instance, an ECS
service, a Lambda function, another load balancer - so the instance in a private subnet behind
a public load balancer, which the rules above rightly call unexposed, is reached through it.
The node is keyed as Cloud Custodian's `aws.app-elb` report of the same load balancer, so the
two meet.

Assemble the bundle from `aws ec2 describe-security-groups`, `describe-instances` and
`describe-vpc-peering-connections`; `backend/testdata/cloudnet-sample.json` has the shape. For
more precision add `describe-subnets`, `describe-route-tables` and `describe-network-acls` as
`subnets`, `route_tables` and `network_acls` (each instance carries its `SubnetId`).

`describe-instances` lists the instances inside reservations; the bundle takes the instances
alone. This makes a small one:

```bash
aws ec2 describe-security-groups > sg.json &&
  aws ec2 describe-instances > instances.json &&
  jq -n --slurpfile sg sg.json --slurpfile i instances.json \
    '{security_groups: $sg[0].SecurityGroups, instances: [$i[0].Reservations[].Instances[]]}' > cloudnet.json
```

```bash
curl -sS -X POST "$INGEST_URL/ingest/cloudnet?account=123456789012&snapshot=aws:123456789012/eu-west-1" \
  -H 'Content-Type: application/json' --data-binary @cloudnet.json
```

`snapshot` says that the bundle is the whole network of that account in that Region; leave it
out when it is a part. The scopes in this and the next recipes are the ones the AWS connector
uses, so if you turn it on later, it takes over what you sent.

### IAM privilege-escalation graph (auto-discovered)

Post the account's IAM reality and PerspectiveGraph builds the "BloodHound for
cloud" view: it flattens each principal's **effective** allowed actions
(managed + inline + group policies, resolving the default policy version) and matches them
against known escalation primitives - `iam:PassRole` paired with a compute action
(`lambda:CreateFunction`, `ec2:RunInstances`, …), `iam:AttachUserPolicy`,
`iam:PutRolePolicy`, `iam:CreatePolicyVersion`, `iam:UpdateAssumeRolePolicy`, and
more. The five that act on the principal's own user or groups (`iam:AttachUserPolicy`,
`iam:PutUserPolicy`, `iam:AddUserToGroup`, `iam:AttachGroupPolicy`, `iam:PutGroupPolicy`)
count only for users: a role has neither. Each match draws a `CAN_ESCALATE_TO` edge to a synthetic **account-admin**
sensitive asset. A role whose trust policy admits `"Principal":"*"` is marked
`internet_exposed` (publicly assumable) - the seed of a full internet→admin path.

**Federated trusts.** A role that trusts GitHub Actions' OIDC issuer
(`token.actions.githubusercontent.com`) through `sts:AssumeRoleWithWebIdentity` gets an
*identity provider* node and an `AUTHENTICATES` edge into it. When the trust does not pin
`token.actions.githubusercontent.com:sub` to an owner - no `sub` condition, only the
audience checked, `repo:*`, a negation, or an owner with a wildcard in it - any workflow
in any repository on GitHub can assume the role: the node is marked `internet_exposed`,
the role `federated_trust_open`, and the route starts there. A trust pinned to a
repository (`repo:acme/payments:…`) or an owner (`repo:acme/*`) draws the node without
making it an entry point. AWS no longer accepts new trust policies of the open kind; roles
created before still have them. Other issuers - an EKS cluster's own, Cognito - are not
read yet.

One call dumps every user, role, group and policy in the account:

```bash
aws iam get-account-authorization-details > iam.json
curl -sS -X POST "$INGEST_URL/ingest/iam?account=123456789012&snapshot=aws:123456789012" \
  -H 'Content-Type: application/json' --data-binary @iam.json
```

> **Read-only & honest about scope.** The collector needs only the read-only
> `iam:GetAccountAuthorizationDetails` permission (the live connector adds
> `iam:GetPolicy` and `iam:GetPolicyVersion` to resolve permissions-boundary
> documents; all three are in `SecurityAudit`). It evaluates the parts of AWS
> policy logic that are unambiguous without request context: an **account-wide
> explicit Deny beats any Allow** (so a guardrail-denied action stops producing a
> phantom escalation), a **permissions boundary caps to the intersection** of itself
> and the identity policies (so a bounded principal is no longer confused with an
> unbounded one holding the same policy - see [the boundary
> lab](accuracy.md#the-engines-first-demonstrated-false-positive---found-then-closed)), and a
> primitive held only on **specific literal resources** yields a lower-probability
> edge (`resource_scoped`), since it lands only if those targets are themselves
> privileged. An `Allow` written with `NotAction` grants everything but what it
> names. Still not evaluated, by design: Condition keys and SCPs. An `Allow` under a
> condition counts as granted; a `Deny` under one, a `Deny` confined to specific
> resources (by `Resource` or `NotResource`) and a `Deny` written with `NotAction` are
> not applied - and an escalation that only a conditional `Deny` might block is
> reported at `0.5`, marked `deny_condition_unevaluated`. Each errs toward reporting
> rather than missing. Treat its findings as "worth confirming". See `backend/testdata/iam-sample.json` for the shape, and `make
> bench-cloudgoat` for the precision regressions that pin this.

### AWS Lambda (serverless entry points)

A function runs with an execution role, and the role's credentials sit in its environment:
whoever runs code in it holds the role. The collector draws each function as a `Function`
node that `ASSUMES` its role, keyed by ARN as the IAM feed keys it, so a route continues into
the role's escalations. The function is an entry point when anyone can invoke it:

- a **function URL** with `AuthType: NONE` whose policy lets every principal invoke the URL -
  and, for a URL created since October 2025, invoke the function too: Lambda asks for both
  `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` and answers 403 without the second.
  The console writes both. A URL whose policy is not in the bundle, or whose `CreationTime` is
  not, counts as open;
- a **function policy** that lets `"Principal":"*"` call `lambda:InvokeFunction` with no
  condition narrowing who - anyone with an AWS account, which an attacker has.

The verdict is written either way, so removing a public URL takes the function off the
internet on the next pull. A function invoked through API Gateway is marked `invoked_by`;
whether that is a way in is the API's to say, below.

The bundle holds, per function, what `list-functions`, `get-function-url-config`, `get-policy`
and `list-tags` return (`backend/testdata/lambda-sample.json`). The AWS connector assembles it.

```bash
curl -sS -X POST "$INGEST_URL/ingest/lambda?snapshot=aws:123456789012/eu-west-1/lambda" \
  -H 'Content-Type: application/json' --data-binary @lambda.json
```

### Amazon API Gateway (the front door of serverless code)

An API is how most Lambda functions meet the internet. The collector draws each REST, HTTP
and WebSocket API as an `API` node, and it is an entry point when all of these hold:

- it is **deployed** to at least one stage;
- it is **not private** (a REST API whose endpoint type is `PRIVATE` answers only through a
  VPC endpoint);
- a **route asks for nothing**: no authorizer (JWT, Cognito, IAM, or a custom Lambda
  authorizer, whose logic is not read and so counts as asking), and no API key;
- for a REST API with a **resource policy**, the policy lets everyone invoke it and does not
  deny everyone outside a fixed network ("deny unless from these addresses" keeps an
  internet attacker out; "deny unless over TLS" does not).

Only the open routes lead anywhere: the API `ROUTES_TO` the Lambda function each one
integrates with, keyed by the function's plain ARN as the lambda collector keys it, or to the
load balancer or, for an HTTP API, the ECS services registered with the Cloud Map service,
behind a private (VPC link) integration. A function named through a stage variable takes the API's
`stageVariables`, by stage, and a Cloud Map service the bundle's `registered`: the ARNs of the
ECS services in each. A route behind an authorizer draws no edge, since an attacker has no
token for it. The node lists the open routes (`open_routes`) and says why it is or is not a
way in (`exposure`). The verdict is written either way, so an API whose last open route gains
an authorizer is retracted on the next pull.

The bundle holds, per API, what `get-rest-apis`, `get-resources --embed methods` and `get-stages`
return, or `get-apis`, `get-routes`, `get-integrations` and `get-stages` for HTTP and WebSocket
APIs (`backend/testdata/apigateway-sample.json`). The AWS connector assembles it.

```bash
curl -sS -X POST "$INGEST_URL/ingest/apigateway?account=123456789012&snapshot=aws:123456789012/eu-west-1/apigateway" \
  -H 'Content-Type: application/json' --data-binary @apigateway.json
```

### SSO / IdP federation (Okta → cloud - the modern front door)

Phishing/credential-stuffing an SSO user inherits every cloud role they federate
into. Post a directory export (Okta/Entra admin API) and PerspectiveGraph models
`IdentityProvider(internet) → User → ASSUMES → IAM_Role`. Set `federated_roles`
to the **role ARNs** each user can assume - they converge with the roles the IAM
collector discovered, so a no-MFA user federating into an admin/escalation role
completes the chain *internet → Okta → user → cloud admin*.

```bash
curl -sS -X POST "$INGEST_URL/ingest/sso" -H 'Content-Type: application/json' -d '{
  "provider": "okta",
  "users": [
    {"email":"alice@acme.com","mfa":false,"groups":["cloud-admins"],
     "federated_roles":["arn:aws:iam::123456789012:role/admin-role"]}
  ]
}'
```

`mfa:false` weights the IdP→user hop as easily phishable; `internet_login`
(default true) makes the IdP a seed. Build the payload from your IdP's API -
e.g. Okta `/api/v1/users` + the AWS-federation app's role mappings. When it holds the whole
directory, add `?snapshot=okta:acme`: a user or a role mapping that is gone then leaves the
graph with the next export.

### Data classification (Macie or a DLP tool)

A tool that looks inside your data stores knows best which of them are sensitive. What it says
counts for more than a tag, and more than a guess from the name. Send one record for each store:

```bash
curl -sS -X POST "$INGEST_URL/ingest/dataclass?account=123456789012" \
  -H 'Content-Type: application/json' -d '{
  "source": "macie",
  "records": [
    { "asset": "customer-exports", "kind": "SensitiveData:S3Object/Personal" },
    { "asset": "payments-db", "label": "Database", "region": "eu-west-1", "kind": "pci" }
  ]
}'
```

- **`asset`** is the name of the store in the cloud: the bucket, or the database instance.
- **`label`** is `Bucket` or `Database`. `S3` and `RDS` mean the same, and without a label the
  store is a bucket. Another word is refused.
- **`kind`** marks the store as sensitive when it is `pii`, `phi`, `pci`, `financial`,
  `cardholder`, `personal`, `secret`, `credential`, `sensitive`, `confidential` or `restricted`,
  or the plural of one, or the type that Macie gives a finding of sensitive data. `public` and
  `internal` say that the store is not sensitive, and take back what the same `source` said
  before. Another word does not mark the store, and `warnings` names it.
- A **database** needs its `region`, and its `account`: in the record, or once for the report as
  above.

This makes the report from `findings.json`, the answer of `aws macie2 get-findings`. Macie's
findings about the settings of a bucket say nothing of its data, so they are left out:

```bash
jq '{source: "macie", records: [.findings[] | select(.category == "CLASSIFICATION")
  | {asset: .resourcesAffected.s3Bucket.name, kind: .type}]}' findings.json > dataclass.json
```

---

### Terraform plans (the merge gate only)

A plan is not sent to the estate: it describes infrastructure that does not exist yet, and the
ingest webhook refuses it. The merge gate reads it - `source: terraform`, with the output of
`terraform show -json <planfile>` - and answers whether it opens a route before it is applied.
See [Terraform plans](ci-gate.md#the-merge-gate-github-action-cli-and-trivy-plugin).

## 3. The two markers that make paths appear

The analyzer looks for routes from an **`internet_exposed`** node (seed) to a
**`crown_jewel`** node (target). **No marker on either side → no paths, empty
dashboard.** They are derived for you, but only if your data carries the signal:

- **`internet_exposed`** ← Custodian: ALB `Scheme: internet-facing`, EC2
  `PublicIpAddress`, S3 ACL granting `AllUsers` or `AuthenticatedUsers` (any AWS
  account), RDS `PubliclyAccessible: true`; IAM: a role whose trust admits `"*"`.
- **`public_access`** (open, not just reachable) ← an S3 grant that lets everyone
  READ, or a trust admitting `"*"` with no `Condition`. A sensitive asset carrying it
  is compromised as it stands and gets a direct-access path; one merely
  `internet_exposed` counts only when an edge reaches it.
- **`crown_jewel`** ← **tag your sensitive stores** with one of
  `classification` / `data-classification` / `data` / `sensitivity` =
  `pii | sensitive | confidential | restricted | secret`, or literally
  `crown-jewel=true`; or an IAM role with the `AdministratorAccess` policy.
  The report of [a classifier](#data-classification-macie-or-a-dlp-tool) marks a store too.
  An untagged store with a telling name (`customer-exports`) is marked as a guess. To take
  the guess back, tag the store `crown-jewel=false`, or set one of those keys to `public`.

If your real export doesn't carry these, set them directly on a node via
`/ingest/events` (see §5). To take one back, send the node again with `false` and the same `source`.

---

## 4. Identifier correlation (the make-or-break detail)

A path forms only when every source names the *same real asset* with the *same
node id*. The collectors compute it as:

```
<Label>:<first 16 hex of sha1( lowercase(key) )>
```

The key is what makes the asset unique in the system that owns it, its parts joined
with `|`: an image by its ref without the registry (with `:latest` where it has no tag, and
`name@sha256:…` where it has a digest), a role by its ARN, a pod by `namespace/pod`, a package by
the name Trivy reports and its version, an instance by its account as well, and a load
balancer or database by its account and, when the export says it, its Region
(`account=…|region=…|name`). Use this helper to compute an id when you reference a node by hand:

```bash
pgid() { printf '%s' "$2" | tr 'A-Z' 'a-z' | shasum | cut -c1-16 | sed "s|^|$1:|"; }

pgid Image          "payments-api:1.4.2"
pgid Container      "prod/payments-7d9c8f"
pgid IAM_Role       "arn:aws:iam::123456789012:role/web-admin"
pgid Library        "org.apache.logging.log4j:log4j-core|2.14.1"
pgid VirtualMachine "account=123456789012|i-0web1"
```

These print:

```text
Image:98b06dcdd2c1656f
Container:ba8322df0e416b02
IAM_Role:519edff85bafd335
Library:df15149df9910e54
VirtualMachine:ba33f006eb9f2f35
```

A Kubernetes object sent with `?cluster=<name>` is keyed `cluster=<name>|<key>`.

Practical rules:

- Use the **same image ref** in Trivy, build provenance and Falco. Registry
  prefixes are stripped automatically (`registry/…/payments-api:1.4.2` ≡
  `payments-api:1.4.2`), and Docker Hub `library/` is normalized - but anything
  more exotic must match exactly. No tag means `latest`.
- **Scan the ref your workloads run.** A digest and a tag meet when something says that they
  are one image: a workload's ref that has both (`payments-api:1.4.2@sha256:…`), the pod's
  status, or Trivy's scan of the tag. When the tag moves on, only a scan of the digest still
  speaks of the image a pinned workload runs.
- One name and tag in two registries is one image on the board. Give two different builds two
  names or two tags. A scan of one never takes away what a scan of the other found.
- Keep Semgrep `repo` == build provenance `repository` == supply-chain `source_repo`. A
  repository is keyed by that name alone, so two repositories with the same name under
  different owners are one node: if your estate has them, use `owner/name` in all three.
- Send Falco alerts with the **same `?cluster=`** as that cluster's dump: an alert is keyed
  to the pod it came from, `namespace/pod` in that cluster, and lands on the pod the dump
  describes.
- Give a classification of a **database** its `account` (per record, or `?account=` for
  the report) and its `region`: a database name is unique only within one account and
  Region. Buckets need neither.
- A pod you post yourself, to `/ingest/events`: give its node a `workload` property that
  names what replaces it, such as `prod/Deployment/payments`. A path goes by the workload, so
  it keeps its id, and what you decided about it, when the pod is replaced. The Kubernetes
  dump sets it for you.
- Prefer setting markers through the native source (Custodian tags) so you don't
  have to hand-compute ids at all.

---

## 5. Network topology - now auto-discovered

Earlier this needed hand-stitched `/ingest/events`. It no longer does: the
**`/ingest/k8s`**, **`/ingest/cloudnet`** and **`/ingest/iam`** collectors (§2)
extract exposure, reachability and privilege escalation for you -
Ingress→Service→Pod, Pod→ServiceAccount→Role, internet-facing security groups,
SG-to-SG reachability, VPC peering, and `CAN_ESCALATE_TO` edges to account-admin.
Feed the raw `kubectl get -o json`, AWS `describe-*` and
`get-account-authorization-details` output and the topology appears.

You can still hand-author edges via `/ingest/events` for anything the collectors
don't cover (computing endpoint ids with the `pgid` helper from §4). Here the edge ends on the
pod `payments-7d9c8f` of a dump that was sent with `?cluster=prod-eu`:

```bash
LB=$(pgid LoadBalancer ingress-prod); C=$(pgid Container "cluster=prod-eu|prod/payments-7d9c8f")
curl -sS -X POST "$INGEST_URL/ingest/events" -H 'Content-Type: application/json' -d '{
  "source": "topology", "kind": "relationship",
  "nodes": [{ "id": "'"$LB"'", "label": "LoadBalancer", "name": "ingress-prod",
              "properties": { "internet_exposed": true } }],
  "edges": [{ "type": "EXPOSES", "from": "'"$LB"'", "to": "'"$C"'", "exploit_probability": 0.9 }]
}'
```

An edge is accepted even when one of its ends is not in the graph yet: it waits, and no route
shows until that end arrives. `perspectivegraph_graph_pending_edges` on `/metrics` counts the
edges that wait. If yours is one of them, the id is not the one the collector gave the asset.

Edge types: `EXPOSES`, `ROUTES_TO`, `HOSTS`, `CONNECTS_TO`, `ASSUMES`,
`HAS_PERMISSION`, `CAN_ESCALATE_TO`, `AUTHENTICATES`, `ESCAPES_TO`, `BUILT_FROM`,
`COMPILED_INTO`, `DEPENDS_ON`, `AFFECTS`, `EXPLOITS`, `MITIGATES`. Labels: `LoadBalancer`,
`VirtualMachine`, `Container`, `Function`, `API`, `VPC`, `Database`, `Bucket`, `Repository`,
`Image`, `Package`, `Library`, `User`, `IAM_Role`, `ServiceAccount`, `IdentityProvider`, `CVE`,
`Weakness`, `Misconfiguration`, `Secret`.

`MITIGATES` joins a control, such as a web application firewall, to what it protects. It is drawn,
not walked: no route goes along it, and it lowers no score. When the control does stop a route,
suppress that route with the reason `mitigating-control`.

**The vocabulary is closed, and the endpoint enforces it**: a label or edge type outside
these lists is rejected with `400`, naming the offending value. It has to be closed,
because downstream code treats it as a bounded set - the AI layer renders the target's
label and each hop's edge type into a prompt, and the Apache AGE store interpolates the
label into Cypher. Enforcement used to live in the AGE store alone, so the in-memory
backend accepted anything; it now sits at the ingest door and again at the single writer
into the graph, where a value that arrives by another route is dropped and logged rather
than stored.

**A value that can never be right is refused too.** The answer names the element, counted from
0 - `.nodes[1]` is the second node - and nothing of that body is taken:

- a node without an `id`, an edge without a `from` or a `to`;
- a flag, such as `internet_exposed` or `crown_jewel`, that is not `true` or `false`. In quotes,
  `"true"` is a text;
- an `exploit_probability` below 0 or above 1. Write `0.5` for 50%;
- an event with neither `nodes` nor `edges`, but with a field that nothing reads: a misspelt
  name, or another document.

**What may be a slip is taken, and `warnings` in the answer names it**: a field that nothing
reads, and an edge without an `exploit_probability`, or with 0, which counts as 0.01. For a note
of your own, begin the name of the field with `_`, as in `"_comment"`. An `observed_at` that is
still to come counts as the time at which the engine takes the event.

---

## 6. Verify a path formed

Wait one analyzer interval (`ANALYZER_INTERVAL`, default 30s) after ingest, then:

```bash
curl -s -X POST "$API_URL/graphql" -H 'Content-Type: application/json' -d '{
  "query": "{ posture { criticalPaths kevOnPaths runtimeConfirmed } attackPaths { score nodes { name label } } remediationPlan { title coveragePct } }"
}' | jq
```

`criticalPaths > 0` means correlation worked. Open the dashboard: **Attack paths** has each
route with its kill chain, its graph and its fixes, and **Today** the fixes that cut the most
risk. (The [Postman collection](../perspectivegraph.postman_collection.json) has ready-made
queries.)

### Quantify risk, simulate fixes, export for compliance

Once paths exist, four analyses turn "here are the routes" into decisions.

**Monte Carlo**: the probability that a sensitive asset is compromised, with a 95% interval, over
the whole graph:

```bash
curl -s -X POST "$API_URL/graphql" -H 'Content-Type: application/json' -d '{
  "query": "{ riskSimulation(iterations: 5000) { anyCompromiseProbability expectedCompromised crownJewels { name compromiseProbability ciLow ciHigh } } }"
}' | jq
```

**K-shortest**: the top routes to one sensitive asset, by id or name, best first. A name that several
assets have is refused, and the error lists their ids:

```bash
curl -s -X POST "$API_URL/graphql" -H 'Content-Type: application/json' -d '{
  "query": "{ kShortestPaths(target: \"customers-db (PII)\", k: 5) { score nodes { name } } }"
}' | jq
```

**What-if**: cut an edge and see the risk that is left. `from` and `to` take an id or a name, with the
same rule. `removedEdges` is 0 when there is no such edge:

```bash
curl -s -X POST "$API_URL/graphql" -H 'Content-Type: application/json' -d '{
  "query": "{ whatIf(cuts: [{from: \"public-deployer\", to: \"account-admin (effective)\", type: \"CAN_ESCALATE_TO\"}]) { removedEdges riskReduction expectedReduction afterRisk { anyCompromiseProbability } } }"
}' | jq
```

**OSCAL**: the posture as a NIST 800-53 assessment-results document, for GRC tools:

```bash
curl -s "$API_URL/export/oscal" | jq '.["assessment-results"].results[0].findings[].title'
```

It answers 503, with the reason, until the first analysis of your data has finished.

`riskSimulation` is reproducible per `seed`; what-if runs the same trials
before and after, so the delta is the cut's effect, not Monte Carlo noise.

Each path also reports the **provenance** of its score so it isn't false
precision: `confidence` + `confidenceLabel` (high/medium/low) summarize how its
hops were weighted, and each `steps { weightBasis }` is `kev`/`runtime` (observed),
`epss` (a forecast) or `cvss`/`severity`/`heuristic` (an estimate). Turn on
`THREATINTEL=on` to upgrade CVE hops from severity guesses to KEV/EPSS evidence -
which raises the confidence of paths that rest on really-exploited CVEs. (Caveat:
EPSS is a *marginal* exploitation rate, not a per-edge traversal probability - fed
as-is on purpose so calibration corrects the bias; see
[Honest probabilities](scoring.md#honest-probabilities-provenance-not-false-precision).)
`steps { reason unverified }` says what gives a hop - the IAM technique, the RBAC rule, what lets a
container reach its host - and what its source could not settle.

The bare product `∏p` is only the baseline; each path also exposes **three honest
uncertainty views**: the correlation band `[score, scoreUpperBound]` (the
independence assumption), a 90% Bayesian credible interval `[scoreCiLow, scoreCiHigh]`
(how well we know the inputs), and an **attacker-profile mixture** `profileScores`
(`Σ P(c)·∏ p(e|c)` over commodity/criminal/apt, anchored on each hop's own
probability, retunable via `ATTACKER_PROFILE_PRIORS`). The headline `riskSimulation` carries a Wilson CI plus a
Beta-resampled credible band. Point estimates are unchanged; what's added is how much
to trust them.

### Close the loop: verify a fix, then own it

A remediation you can't trust is a scaffold. Each generated fix records the edges
it cuts, so the API *verifies* it by simulating the graph without them - `remediationPlan` answers
`verification { verified pathsEliminated riskReductionPct expectedReduction }`, i.e.
"without this hop N paths are gone and the risk drops by X%", not just "here's a YAML". Each proof is a
full what-if over the graph, so ask for them one fix at a time -
`remediationPlan(title: "…") { verification { … } }` - rather than across the whole
plan: one request may run at most 20 such analyses (what-ifs, verifications, custom
risk simulations, k-shortest searches), and the rest of its heavy fields answer with an
error. Then turn a path into an **owned, tracked ticket** so it actually gets done. A path has one
open ticket at a time: opened again, it is the same one, and the answer says `"existing": true`. With
`TICKET_WEBHOOK_URL` set, the ticket also goes to [your tracker](working-the-findings.md#what-becomes-of-a-ticket).
The answer has `sent_at` when the tracker took it, and `send_error` when it did not. Then the same
request sends it again. In the list, `route_state` says of each open ticket what became of its path:
`open`, `resolved`, or `unlisted` when it is no attack path now and the history does not know it. It is
missing while the history cannot be read. A ticket stays open until somebody closes it. When auth is
on, opening and closing a ticket needs `admin`. Here one is opened, all of them are listed, and one is
closed:

```bash
curl -s -X POST "$API_URL/tickets" -H 'Content-Type: application/json' \
  -d '{"pathId":"ap-1a2b-3c4d","owner":"secops@acme"}' | jq
curl -s "$API_URL/tickets" | jq
curl -s -X POST "$API_URL/tickets/tk-abc123/close"
```

### Validate against reality (red-team / BAS)

A modeled path is a hypothesis. Feed the verdict back so the engine earns trust
with evidence - wire your BAS platform (Caldera, AttackIQ, SafeBreach…) or a
human to post the result of testing a path. `outcome` is `confirmed`, `refuted` or `partial`, with
the id of the path, or `missed` for a real path the engine did not find, described in `route`.
`source` is required. The second command shows the precision and the recall over what was tested:

```bash
curl -s -X POST "$API_URL/validations" -H 'Content-Type: application/json' -d '{
  "pathId":"ap-1a2b-3c4d","outcome":"confirmed","source":"caldera","evidence":"atomic T1190"}' | jq
curl -s "$API_URL/validations" | jq .metrics
```

Each tested path then says **Proven by** or **Refuted by** and the source, and the
**Accuracy** page shows the precision and the recall. It's evidence on what was *actually*
tested - not a global precision/recall claim. Set `VALIDATIONS_PATH` to persist
(the calibration report flags an `in-memory` dataset otherwise).

Those verdicts also feed **probability calibration** (`{ calibration { … } }`): each
captures the path's predicted score, so the report grades it (Brier/ECE + a reliability
diagram), cross-validates a recalibration map, segments by path structure, tracks a
detection axis, and folds it all into one **diagnosis** -
`recalibrate-first | structural (#6) | detection-axis (#7) | per-basis (P1) | low-resolution | inverted-order` -
the answer to "and therefore what should we build?". You don't need real infra to exercise
it: `make calibration-selftest SCENARIO=…` draws verdicts from a known reality and the
gate must name the cause (also a deterministic CI test). The **Accuracy** page draws the
Brier score over time, under *Calibration details*, so you can watch the evidence accumulate.

### Triage a path you've decided about

Not every path is a fire to fight - some you accept, some are false positives,
some a control outside the graph already covers. Record that decision so the
board reflects reality (and so the next analyst sees *who* decided and *why*). `reason` is
`accept-risk`, `false-positive`, `mitigating-control` or `duplicate`, and `owner` is required. When
auth is on, it needs `admin`:

```bash
curl -s -X POST "$API_URL/suppressions" -H 'Content-Type: application/json' -d '{
  "pathId": "ap-1a2b-3c4d", "reason": "mitigating-control",
  "owner": "secops@acme", "note": "WAF blocks this", "ttlDays": 30 }' | jq
```

To list the decisions, the expired ones included, and to take one back:

```bash
curl -s "$API_URL/suppressions" | jq
curl -s -X DELETE "$API_URL/suppressions/ap-1a2b-3c4d"
```

`pathId` is the `attackPaths { id }` value. It names one route, asset by asset: when an asset on
it changes it is another route, with another id, and it is on the board until you decide about it.
A pod counts as the workload that runs it, so a rollout does not change the id.
Suppressed paths drop out of the number of routes on **Today**, and the
`riskSimulation` doesn't change - suppression is a *view* decision, not a graph
edit. [The merge gate still counts them](working-the-findings.md#triage--suppression-close-the-false-positive-loop).
Set `SUPPRESSIONS_PATH` so decisions survive a restart (otherwise they are
in-memory only). In the dashboard, use **⊘ Suppress / triage** on any path and
the **Show suppressed** box above the list.

From the keyboard, on the attack paths list: `j` and `k` move down and up the routes,
Enter opens one, and `t` and `a` open the selected route's Triage and Assign. Those
still take a second step: the key shows the options, and nothing is saved until you
choose one. `?` lists every key, anywhere in the dashboard. In that window you can also switch
these keys off, if you speak to the computer or press keys by mistake. The browser remembers it,
and the link above the list of routes opens the window again.

> Tip: when a kill chain shows an **inferred link · N%** badge, the link was
> *inferred* (e.g. container→image by tag/name, not digest) - verify it before
> acting, or mark the path **false-positive** if the correlation is wrong.

---

## 7. Troubleshooting - "I see no attack paths"

**Today** says which of the first two it is. In GraphQL, `posture { entryPoints crownJewels }` counts
both, and `notAllClear` gives the reason. Work down this list; it is almost always one of these:

1. **No seed** - nothing is `internet_exposed`: Today says *Nothing is exposed to the internet, as far
   as the engine knows*. Check §3; mark an entry point.
2. **No target** - nothing is `crown_jewel`: Today says *No answer yet: no asset is marked sensitive*.
   Tag a sensitive store (§3).
3. **Seed and target exist but aren't connected** - the topology edge between
   them is missing (the §5 gap). Add the `EXPOSES`/`ROUTES_TO` edge.
4. **Ids don't match across sources** - the image ref or repo name differs. Use
   `pgid` to compare; align Trivy/build/Falco image refs and Semgrep `repo`.
5. **Ingest returns 5xx** - check the backend logs; a malformed payload is
   rejected per-source, an unknown collector name 404s.
6. **Data is in but stale** - give it one `ANALYZER_INTERVAL`; the analyzer only
   recomputes when the graph changed.
7. **Ingest returns 400, or takes 0 nodes** - look at the file you sent. One with none of the
   fields its source reads is refused, and the message names them: a SARIF file sent as a
   Semgrep report, `aws iam list-roles` sent to `/ingest/iam`, a proxy's error. With
   `"nodes": 0` the shape was right, and it held nothing this source reads.

---

## 8. Run it continuously

A pilot is a few manual POSTs; production is the scanners wired to fire on their
own cadence:

- **CI (per PR / per build):** after you build the image, send the Trivy, build-provenance
  and Semgrep reports with `perspectivegraph ingest -slug … -pr … -sha …`, taking the
  values from the CI context. PR comments then land only on findings that sit on a real
  path.
- **Cloud:** the AWS connector reads the account on its own schedule (`CONNECTORS_ENABLED=aws`)
  with a read-only role - [the role, ready to deploy](integrations.md#the-read-only-role).
  For Custodian, run it on a cron and send the bundle with `perspectivegraph ingest custodian`.
  Re-sending is idempotent (deterministic ids + upserts).
- **Kubernetes:** the cluster the engine runs in is read by the Kubernetes connector
  (`connectors.enabled={kubernetes}`). Any other cluster sends its dump from cron, every 30
  minutes say, with [this line](connect-your-own.md#on-one-machine). Each re-send is
  idempotent, so drift in exposure surfaces as new/closed paths between runs.
- **Runtime (continuous):** point falcosidekick's HTTP output at
  `/ingest/falco?cluster=<name>`, with the name of that cluster's dump.

Start narrow - one app with a known internet entry point and a known sensitive
store - confirm a path end-to-end, *then* widen the scanners' scope.

**Deploying it on Kubernetes.** The Helm chart in `deploy/helm/perspectivegraph`
brings up backend + dashboard + Postgres+AGE + NATS in one command (or point it at an
external Postgres/NATS with `postgres.enabled=false`/`nats.enabled=false` - see
[the database matrix](../OPERATIONS.md#3-the-database-postgresql--apache-age): any
PostgreSQL holds the graph in plain tables). The
default install is *authenticated, with in-memory governance*: the chart won't render
until the credentials have a source - `--set secrets.generate=true` generates them, or
`--set auth.apiTokens="$(openssl rand -hex 16):admin"` (bearer auth) with
`--set ingest.hmacSecret=…` (signed ingestion) sets them - and `backend.env=demo` is the
unauthenticated trial, for a cluster you trust. For anything reachable beyond one, add
`--set persistence.enabled=true`
so suppressions, tickets, validations, MTTR history and the **audit log** persist
across restarts, in files that one replica writes: the chart refuses to render with
`backend.replicas > 1` while persistence is on. For more replicas, leave persistence off and
keep all of them in Postgres (`governanceBackend: postgres`), where every replica shares
them. The post-install notes flag any control you left off. The full recipe is in
[Hardening a real deployment](kubernetes.md#hardening-a-real-deployment-beyond-a-trusted-cluster).

### Keep it fresh (so it can't drift into fiction)

Complete snapshots (`GRAPH_SWEEP`, on by default) already retract what an image scan or
an account pull no longer lists; feeds that cannot vouch for a whole scope - the container of a
Falco alert, a Custodian filter, a pull request's scan, a report sent without a scope - need a TTL.
Once feeds run on a cadence, set **`GRAPH_TTL`** to a few feed-cycles (e.g.
`168h`). Each observation stamps `last_seen`; the analyzer then removes anything
not re-seen within the window, so a deleted pod or torn-down security group stops
producing a **phantom path** instead of lingering forever. Make the TTL
comfortably longer than your slowest feed's interval, so one briefly-missed scan
doesn't evict a still-present asset. Watch it via `status { prunedNodes
prunedEdges lastPrunedAt }`, the dashboard's status line at the top (*“pruned N stale”*), or
`perspectivegraph_graph_pruned_{nodes,edges}_total`. The graph is **derived**
state: re-ingesting the feeds rebuilds it. Suppressions, tickets, verdicts, history and the
audit log are not, so back up where they are kept: the database with
`GOVERNANCE_BACKEND=postgres`, the backend's volume with files.

### Manage on trends, not snapshots

Once it runs continuously, the temporal layer turns passes into a history. Set
**`HISTORY_PATH`** so it survives restarts, then track exposure over time:

```bash
curl -s -X POST "$API_URL/graphql" -H 'Content-Type: application/json' -d '{
  "query": "{ history { openPaths resolvedPaths mttrSeconds oldestOpenSince trend { at criticalPaths riskPct } } }"
}' | jq
```

Each path also exposes `openForSeconds` (the dashboard's *“open 5d”* badge) and
`reopens` (*“⟳ reopened N×”* - a path that came back after being fixed, i.e. a
deploy reintroduced it). **MTTR** is the mean *resolved − first_seen* over every time a path
closed, and `resolvedPaths` counts those: a path that came back and was fixed again counts
twice. It is the accountability number for management reporting. The dashboard draws
neither the MTTR nor the trend, so read them here: `trend` holds the last 2,000 samples,
at most one a minute, about 33 hours.
