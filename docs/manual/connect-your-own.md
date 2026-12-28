# Connect your own infrastructure

*Part of the [PerspectiveGraph manual](../MANUAL.md).* Where to run the engine for the AWS accounts and Kubernetes clusters you have, and how each of them reaches it.

The engine learns an estate in two ways. It **reads** some of it itself, read-only and on a
schedule: the AWS connector reads accounts, and the Kubernetes connector reads the cluster the
engine is installed in. Everything else is **sent** to it: other clusters, scanner reports and
the merge gate's pull requests, posted by `perspectivegraph ingest` or the GitHub Action. Where
the engine runs decides which of the two each source takes, so this page goes by place:

| | [On a laptop](#on-a-laptop) | [On one machine](#on-one-machine) | [On Kubernetes](#on-kubernetes) |
|---|---|---|---|
| **For** | a look at your own account, this afternoon | a team's instance, without a cluster | production beside your workloads |
| **Install** | `make up-aws` | `make prod-init DOMAIN=<name>` | the Helm chart |
| **AWS accounts** | read with your profile | read with the instance's role, or a profile | read with the pod's role (EKS Pod Identity or IRSA) |
| **The cluster it runs in** | - | - | read by the Kubernetes connector |
| **Other clusters** | a dump sent from the laptop | a dump sent by cron or CI | a dump sent by cron or CI |
| **Database** | bundled, throwaway | bundled, dumped daily, restore tested | CloudNativePG: replicas, failover, point-in-time recovery |

Whatever the place, the account is read through **one role**: [`deploy/aws`](../../deploy/aws/readonly-role.cfn.yaml)
has it as CloudFormation and as Terraform - the AWS-managed `SecurityAudit` policy, two EKS
Pod Identity reads, nothing that writes - and [the read-only role](integrations.md#the-read-only-role)
says who may assume it in each case. Deploy it in every account you want read.

The engine does not scan anything. Image and code findings come from the scanners you already
run (Trivy, Semgrep, Falco, Cloud Custodian), sent as they are: the
[onboarding runbook](onboarding.md) has a recipe for each, and the order that builds a correct
graph.

## On a laptop

For your own account, today, with nothing deployed: Docker, a clone of the repository at the
release, and an AWS profile. If you ran `make demo` in the same clone, run `make down-data`
first, or the sample's routes stay beside yours.

<!-- x-release-please-start-version -->
```bash
git clone --branch v1.44.1 https://github.com/luiacuaniello/perspectivegraph.git
cd perspectivegraph
AWS_PROFILE=my-profile AWS_REGION=eu-west-1 make up-aws
```
<!-- x-release-please-end -->

`make up-aws` runs the published images with your `~/.aws` mounted read-only, checks first
that the backend can read it, and waits for the first pull of the account. Better still, read
as the role rather than as yourself: deploy it with `TrustedPrincipalArn` set to your user or
role, and add `AWS_ROLE_ARN=<the role's ARN>` to the command. The details, SSO profiles and
Linux included, are in [From your own machine](integrations.md#from-your-own-machine-make-up-aws).
The dashboard is on http://localhost:3000.

**A cluster**, from the same laptop: dump it with `kubectl` and send the dump. The CLI is a
single binary from the [releases page](https://github.com/luiacuaniello/perspectivegraph/releases/latest),
and it posts to the local stack by default:

```bash
kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding,node -A -o json > cluster.json &&
  jq -c . cluster.json |
  perspectivegraph ingest -cluster prod-eu -account 111111111111 -snapshot cluster:prod-eu k8s -
```

Keep the `&&`. When kubectl may not read a kind, or gets no answer, it writes what it has and ends
with an error: the dump is then not sent, and the graph keeps what it knew. The engine checks the
dump as well. One without any pod, or without another kind that every cluster has, adds what it
holds and removes nothing, and `ingest` ends with an error that names what is missing.

On EKS, name the cluster by its EKS name: that is how its pods meet the Pod Identity
associations and access entries the AWS connector reads, so a route can run from a pod into
the account. `-account` is the account its nodes run in: with it, a pod that can escape to its
node reaches the instance the connector reads, and that instance's role. Leave it out for a
cluster outside AWS. `-snapshot` says the dump is the whole cluster, so what it no longer
holds next time leaves the graph. A cluster that maps IAM roles in `aws-auth` needs that map in
the same dump: [the command](onboarding.md#kubernetes-topology-auto-discovered-exposure).

`jq` takes out kubectl's indentation, two thirds of the dump. A report may weigh 32 MiB at most:
1,500 pods of two containers come close to that as kubectl prints them, 5,000 after `jq`. A larger
cluster has to be read from the inside: install the engine [in it](#on-kubernetes), and its
Kubernetes connector reads it page by page.

This stack is the demo profile: no credentials, and nothing published beyond `127.0.0.1`. It
holds your account's attack paths, so keep it there, and erase it when you are done:
`make down-data`.

## On one machine

`make prod-init DOMAIN=<name>` on a VM with Docker sets up the rest: TLS that renews itself,
every credential generated into files, the backend refusing to start without them, an event
bus with no port, a daily backup and a restore tested in CI on every change. [Production on one
machine](single-vm.md) is the whole procedure. Then connect the estate:

**AWS, from an EC2 instance.** The backend reads the account with the instance's own role: add
the read-only policy to that role, or deploy the read-only role trusting it and set
`AWS_ROLE_ARN`. Add to `.env`, the last line only for a role of its own, then
`docker compose up -d`:

```bash
CONNECTORS_ENABLED=aws
AWS_CONNECTOR_MODE=sdk
AWS_REGION=eu-west-1
AWS_ROLE_ARN=arn:aws:iam::111111111111:role/PerspectiveGraphReadOnly
```

The backend is a container, one network hop further from the instance metadata service than
the instance itself, and IMDSv2's default hop limit of 1 drops its answers. Raise it to 2,
keeping tokens required, with your instance's id:

```bash
aws ec2 modify-instance-metadata-options --instance-id i-0123456789abcdef0 \
  --http-tokens required --http-put-response-hop-limit 2
```

**AWS, from a machine elsewhere** - another cloud, a server of your own. In `.env`, append
`:docker-compose.aws.yml` to `COMPOSE_FILE` and add `AWS_PROFILE=<profile>` and `AWS_REGION`. The
backend then reads with that profile from the `~/.aws` of the user who runs `docker compose`,
mounted read-only. It runs as uid 65532, and on Linux it cannot open files that only you may
read, which is how `aws configure` writes the credentials. Let that one uid read them (`setfacl`
is in the package `acl`), then `docker compose up -d`:

```bash
setfacl -m u:65532:x ~/.aws
setfacl -m u:65532:r ~/.aws/config ~/.aws/credentials
```

**Clusters** are sent, from wherever `kubectl` reaches them - a CI job, or cron on a bastion.
The address is the machine's, `/ingest` behind Caddy, and the secret is the one `prod-init`
generated (`secrets/ingest_hmac_secret`). In a crontab, `PATH` has to name the folders of
`kubectl`, `jq` and the CLI, because cron searches few of its own. Every 30 minutes:

```text
PATH=/usr/local/bin:/usr/bin:/bin
*/30 * * * * umask 077; kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding,node -A -o json > cluster.json && jq -c . cluster.json | INGEST_HMAC_SECRET_FILE=/etc/perspectivegraph/ingest_hmac_secret perspectivegraph ingest -url https://perspectivegraph.example.com -cluster prod-eu -account 111111111111 -snapshot cluster:prod-eu k8s -
```

The dump stays in the home directory of the job's user. `umask 077` makes a new file readable by
that user alone.

**Pull requests** get their verdict from the [merge gate](ci-gate.md), pointed at the same
address.

## On Kubernetes

### On EKS, with its AWS account

The engine runs beside the workloads it reads: the Kubernetes connector reads the cluster, the
AWS connector reads the account with a role bound to the backend alone, and the database is
run by CloudNativePG with replicas and continuous backups. Four steps, the first two once per
cluster.

**1. The CloudNativePG operator** - and, for backups, its Barman Cloud plugin and a bucket:
[A production database](kubernetes.md#a-production-database-cloudnativepg) has both.

```bash
kubectl apply --server-side -f \
  https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v1.30.1/cnpg-1.30.1.yaml
```

**2. The read-only role, for the backend's service account.** EKS Pod Identity needs its
agent on the cluster. The association names the service account the chart creates,
`<release>-perspectivegraph-backend`, and can be made before the install:

```bash
aws eks create-addon --cluster-name prod-eu --addon-name eks-pod-identity-agent
aws cloudformation deploy --stack-name perspectivegraph-readonly \
  --template-file deploy/aws/readonly-role.cfn.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides TrustEksPodIdentity=true
role=$(aws cloudformation describe-stacks --stack-name perspectivegraph-readonly \
  --query "Stacks[0].Outputs[?OutputKey=='RoleArn'].OutputValue" --output text)
aws eks create-pod-identity-association --cluster-name prod-eu \
  --namespace perspectivegraph --service-account perspective-perspectivegraph-backend \
  --role-arn "$role"
```

IRSA works too: let the role trust the cluster's OIDC provider instead, and put its ARN in
`serviceAccount.annotations`. Either way, leave `connectors.aws.roleArn` empty until you read
[more than this account](#more-clusters-and-more-accounts).

**3. The chart**, from the production profile it ships with. Pull it, which leaves it in the
folder `perspectivegraph`:

<!-- x-release-please-start-version -->
```bash
helm pull oci://ghcr.io/luiacuaniello/charts/perspectivegraph --version 1.44.1 --untar
```
<!-- x-release-please-end -->

Then install it from there:

```bash
helm install perspective ./perspectivegraph \
  --namespace perspectivegraph --create-namespace \
  -f perspectivegraph/values-production.yaml \
  --set secrets.existingSecret= --set secrets.generate=true \
  --set postgres.cloudnativepg.enabled=true \
  --set governanceBackend=postgres --set persistence.enabled=false \
  --set 'connectors.enabled={aws,kubernetes}' \
  --set connectors.aws.mode=sdk --set connectors.aws.region=eu-west-1 \
  --set connectors.kubernetes.clusterName=prod-eu \
  --set-string connectors.kubernetes.awsAccount=111111111111 \
  --set ingress.enabled=true --set ingress.host=perspectivegraph.example.com \
  --set ingress.tls.enabled=true \
  --set-string 'ingress.annotations.cert-manager\.io/cluster-issuer=letsencrypt-prod' \
  --set backend.trustedProxyCidrs=10.0.0.0/16
```

What each line does:

- `values-production.yaml` is the hardened profile: `PG_ENV=production`, network policies, a
  verified TLS connection to the database. `secrets.generate` fills every credential it needs -
  an admin token, the ingest secret, the at-rest encryption key - and keeps them across
  upgrades; the notes Helm prints say how to read the token and the ingest secret back. Back the
  Secret up: its encryption key is the only key to the encrypted stores. Under Argo CD, which
  renders without the cluster, bring the Secret yourself instead
  ([why](kubernetes.md#hardening-a-real-deployment-beyond-a-trusted-cluster)).
- `postgres.cloudnativepg.enabled` hands the database to the operator, and
  `governanceBackend=postgres` puts triage, tickets, verdicts and the audit chain in it, so
  they have its replicas and backups too. The volume the profile keeps them on would stay
  empty, so `persistence.enabled=false` leaves it out. Add
  `postgres.cloudnativepg.backup.objectStore` once the bucket exists - without it there are no
  backups, and the notes Helm prints say so.
- `connectors.kubernetes.clusterName` is the EKS cluster's name, and `awsAccount` the
  account its nodes run in. It is a string: `--set` would read the account id as a number,
  which the chart's schema refuses.
- `connectors.aws` reads the account with the role from step 2, with no keys anywhere.
- The ingress publishes the dashboard, the API and `/ingest` - the chart refuses to publish
  them without credentials. `backend.trustedProxyCidrs` is where the ingress controller and
  the dashboard connect from (on EKS, pod addresses come from the VPC), so rate limits and
  lockouts count each client rather than the proxies.

**4. Check it reads.** Forward the ingest port, which stays open until you press Ctrl-C:

```bash
kubectl -n perspectivegraph port-forward svc/perspective-perspectivegraph-backend 8081:8081
```

and ask it from another terminal:

```bash
curl -s localhost:8081/connectors
```

Each connector reports its last run, whether it succeeded, the error if not, and how many
events it produced. A Pod Identity that is not working shows here as a credentials error from
the AWS connector, not as an empty board.

With several replicas, one of them runs the connectors. The others answer
`"readBy":"another replica"`: what they say of the runs is old, or there is none. The forward
above goes to one pod. When you get such an answer, forward to another pod, with
`pod/<its name>` in the place of `svc/…`.

### Any other Kubernetes

GKE, AKS, a cluster of your own: the same chart. The Kubernetes connector reads any cluster,
and CloudNativePG runs on any of them - leave out the AWS lines, and keep the operator for the
database, or point the chart at a managed PostgreSQL, where the graph goes into plain tables
([the database matrix](../OPERATIONS.md#3-the-database-postgresql--apache-age)). Of the clouds
themselves, only AWS is read today: the Azure connector reads nothing but the project's own
sample file, and there is no GCP connector.

### More clusters and more accounts

**Clusters.** The connector reads the cluster the engine runs in. Every other cluster sends
its dump, from a job that can read it - the same `kubectl get` and `perspectivegraph ingest`
as above, with `-url https://perspectivegraph.example.com`, its own `-cluster` name and
`-account`, and the ingest secret from the chart's Secret.

**Accounts.** One role in each other account, all trusting the backend's own role; on that
role, `AssumableRoleArns` lists them ([the role's table](integrations.md#the-read-only-role)).
Then name them all, the backend's own role first, because only the accounts of the roles you
name are read. They are comma-separated - escaped, because `--set` splits on commas:

```bash
--set 'connectors.aws.roleArn=arn:aws:iam::111111111111:role/PerspectiveGraphReadOnly\,arn:aws:iam::222222222222:role/PerspectiveGraphReadOnly'
```

Each account's assets are qualified with its id, so two accounts that reuse an identifier stay
two, and one account whose role fails costs that account alone.

**Regions.** The AWS connector reads one Region of each account, the one in `AWS_REGION`
(`connectors.aws.region`), and IAM, which has none. What runs in another Region is sent, by a job
whose credentials may assume the same read-only role:

```bash
export INGEST_HMAC_SECRET_FILE=/etc/perspectivegraph/ingest_hmac_secret
perspectivegraph awscollect -region us-east-1 -json \
  -role arn:aws:iam::111111111111:role/PerspectiveGraphReadOnly |
  jq -c 'map(select(.source != "iam"))' |
  perspectivegraph ingest -url https://perspectivegraph.example.com events -
```

Run it as often as the connector reads, every 15 minutes at the default. The `jq` line leaves IAM
to the connector, which takes a deleted role out of the graph at its next read. What is gone from
the other Region leaves it only through
[`GRAPH_TTL`](running.md#operating-it-freshness-backup--dr), so set that: a report sent this way
does not say that it is complete.

## Is it connected?

Two questions, and an empty board answers neither.

**Did each connector read?** `GET /connectors` on the ingest port, as above - on one machine,
`docker compose exec frontend wget -qO- http://backend:8081/connectors`.

**What has been fed, and how recently?** `ingestCoverage`, with any API token:

```bash
curl -s https://perspectivegraph.example.com/graphql -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $API_TOKEN" \
  -d '{"query":"{ ingestCoverage { source events nodes lastSeen stale failing } }"}'
```

The list covers the time since the engine started, and your connectors are in it too. After a
restart a source is back with its next report or run. `failing` is a connector whose last run
failed or read only a part: ask for `lastError` to see why. Falco is never `stale`, because it is
silent while nothing happens.

With several replicas, each lists the reports it received itself, and only the one that runs the
connectors has them in its list. So a source that is missing from one answer may be in the next: ask
a few times before you look for a fault. The same goes for `GET /connectors`, and for the line on the
dashboard's first page that says how many sources report.

What is missing, `stale` or `failing` is a feed to fix, not a finding. The first attack paths
appear after the next analyzer pass once a scanner report and the topology it sits in have both
arrived - [the order that builds a correct graph](onboarding.md#1-the-order-that-builds-a-correct-graph)
says which is which.
