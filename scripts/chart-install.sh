#!/usr/bin/env bash
# Install the chart on a throwaway kind cluster and wait for every pod to be ready.
#
# This exists because `helm lint` and `helm template` cannot see the failure they were
# supposed to prevent. The chart set `runAsNonRoot: true` on the Postgres and NATS pods
# without a runAsUser, and every image it deployed left USER empty - so the kubelet
# refused both containers with "container has runAsNonRoot and image will run as root",
# the backend sat in Init:0/2 behind them forever, and `helm install` with the DEFAULT
# values could never have worked on any cluster. CI was green throughout: it rendered the
# templates and checked them against the restricted Pod Security Standard, which they
# passed, because the missing piece was in the images and not in the YAML.
#
# A render is not an install. This installs.
#
# It installs what a default install is: the production profile, with the credentials the
# chart generates - a default install has to say where they come from, and
# secrets.generate is the shortest answer - and the NetworkPolicies on. Then it checks
# that the API and ingest refuse a caller without credentials and accept the generated
# ones, and that the bus admits no pod but the backend, and the backend only with its
# password.
#
# Without the two variables below it goes on to what comes after an install: an upgrade that
# changes nothing leaves the pods alone, a new API token reaches the backend, and a triage
# decision on the volume is still there after persistence was turned off, after HTTPS was
# turned on inside the pod, and after the release was uninstalled and installed again. And an
# install of an older chart can be upgraded to this one.
#
#   NODE_IMAGE=kindest/node:v1.33.12  bash scripts/chart-install.sh
#   DATABASE=cloudnativepg            the database run by the CloudNativePG operator
#   CONNECTOR=kubernetes              the backend reads the cluster it runs in
#   KEEP=1                            leaves the cluster up for inspection
#
# DATABASE=cloudnativepg installs the operator, lets it run a primary and a replica, and
# then does the one thing a production database is for: it deletes the primary and checks
# that a write still reaches the graph, through the replica the operator promoted.
#
# CONNECTOR=kubernetes deploys a workload behind an Ingress whose service account is bound
# to cluster-admin, posts nothing, and checks that the backend's own pulls of the cluster
# find the route - then deletes the binding and checks the route is retracted, and that the
# backend's account could list pods but neither read secrets nor create pods.
set -euo pipefail

CLUSTER="${CLUSTER:-perspectivegraph-chart}"
# Node images are coupled to the kind binary, not free to pick: kind v0.31 writes a
# kubeadm config in the v1beta3 API, and a v1.37 node refuses it outright ("your
# configuration file uses an old API spec"); a v1.36.4 node ships a containerd whose
# config version `kind load` cannot parse ("unknown containerd config version: 4").
# v1.36.1 is what this kind ships and boots. Bump kind before bumping this.
NODE_IMAGE="${NODE_IMAGE:-kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5}"
CHART="deploy/helm/perspectivegraph"
RELEASE="${RELEASE:-chartprobe}"
KEEP="${KEEP:-0}"
DATABASE="${DATABASE:-bundled}"
CONNECTOR="${CONNECTOR:-}"
case "$CONNECTOR" in
  ""|kubernetes) ;;
  *) echo "chart-install: CONNECTOR must be empty or kubernetes, not '$CONNECTOR'" >&2; exit 2 ;;
esac
# The operator, pinned to a release and to the bytes of its manifest: a checksum, not just
# a version, because the manifest is cluster-admin YAML fetched from a release CDN.
CNPG_VERSION=1.30.1
CNPG_SHA256=37237f145d8138256ea25ae830f87759255665ff08f8d552fdd8224a5ec032fb

case "$DATABASE" in
  bundled|cloudnativepg) ;;
  *) echo "chart-install: DATABASE must be bundled or cloudnativepg, not '$DATABASE'" >&2; exit 2 ;;
esac
# One database image either way: the operator runs the same one the chart bundles.
PG_IMAGE=perspectivegraph-postgres
PG_CONTEXT=deploy/postgres

die() { printf 'chart-install: %b\n' "$*" >&2; exit 1; }
ok()  { echo "chart-install: $*"; }

for tool in kind kubectl helm docker curl openssl; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "chart-install: KEEP=1, leaving cluster '$CLUSTER' up (kind delete cluster --name $CLUSTER)"
    return
  fi
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
ok "creating cluster on ${NODE_IMAGE%%@*}"
# In CI, Docker Hub's images come through a mirror (scripts/ci-docker-mirror.sh sets
# REGISTRY_MIRROR), and the node needs it as much as the runner: NATS and the chart's wait
# image are pulled by the node's own containerd, not by the runner's daemon. containerd reads
# a registry's hosts.toml from config_path, which kind leaves unset, so the cluster is
# created with it. Without REGISTRY_MIRROR, as on a laptop, the cluster is kind's default.
kind_config=()
if [ -n "${REGISTRY_MIRROR:-}" ]; then
  cfg="$(mktemp)"
  printf '%s\n' 'kind: Cluster' 'apiVersion: kind.x-k8s.io/v1alpha4' 'containerdConfigPatches:' \
    '  - |-' '    [plugins."io.containerd.grpc.v1.cri".registry]' \
    '      config_path = "/etc/containerd/certs.d"' >"$cfg"
  kind_config=(--config "$cfg")
fi
kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" ${kind_config[@]+"${kind_config[@]}"} --wait 180s >/dev/null
if [ -n "${REGISTRY_MIRROR:-}" ]; then
  printf 'server = "https://registry-1.docker.io"\n\n[host."%s"]\n  capabilities = ["pull", "resolve"]\n' "$REGISTRY_MIRROR" |
    docker exec -i "${CLUSTER}-control-plane" sh -c \
      'mkdir -p /etc/containerd/certs.d/docker.io && cat >/etc/containerd/certs.d/docker.io/hosts.toml'
  ok "the node pulls Docker Hub's images through $REGISTRY_MIRROR"
fi

# The chart points at the published database image for the release it belongs to, which
# does not exist yet for the commit under test. Build it and hand it to the node.
# ALL THREE images are built here, not just the database, and that is not thoroughness -
# it is the only thing that works. The chart points every image at its own appVersion, and
# on a release branch appVersion is the version BEING released: `perspectivegraph:v1.12.7`
# does not exist while the release PR is open, because publish-images runs after it merges.
# Pulling would sit in ImagePullBackOff until the timeout. Building instead also tests the
# chart against the code under review rather than against the last release.
ok "building the three images the chart deploys"
docker build -q -t "${PG_IMAGE}:charttest" "$PG_CONTEXT" >/dev/null
docker build -q -t perspectivegraph-backend:charttest backend >/dev/null
docker build -q -t perspectivegraph-dashboard:charttest frontend >/dev/null

# `kind load docker-image` would be the obvious call and it is avoided on purpose: on a
# host whose Docker keeps a containerd image store it dies with "unknown containerd config
# version: 4 (supported versions: 2 and 3)" before it copies anything, while the node's own
# containerd is quite happy on version 2. Piping the archive straight into the node's
# containerd skips kind's loader and behaves the same on a laptop and on a CI runner.
for img in "$PG_IMAGE" perspectivegraph-backend perspectivegraph-dashboard; do
  docker save "${img}:charttest" \
    | docker exec -i "${CLUSTER}-control-plane" ctr --namespace=k8s.io images import - >/dev/null \
    || die "could not import ${img} into the node"
done

kc() { kubectl --context "kind-$CLUSTER" "$@"; }
probe_image=$(helm show values "$CHART" | awk '/^  waitImage:/ {print $2; exit}')

if [ "$DATABASE" = "cloudnativepg" ]; then
  ok "installing the CloudNativePG operator ${CNPG_VERSION}"
  manifest="$(mktemp)"
  curl -fsSL --retry 4 --retry-all-errors --retry-delay 3 --connect-timeout 20 -o "$manifest" \
    "https://github.com/cloudnative-pg/cloudnative-pg/releases/download/v${CNPG_VERSION}/cnpg-${CNPG_VERSION}.yaml" \
    || die "could not download the operator manifest"
  echo "${CNPG_SHA256}  ${manifest}" | shasum -a 256 -c - >/dev/null \
    || die "the operator manifest does not match its pinned checksum"
  kc apply --server-side -f "$manifest" >/dev/null
  kc -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=180s >/dev/null \
    || die "the operator did not become ready"
  # Ready is not the same as admitting: the operator validates every Cluster through a
  # webhook, which answers a moment after the pod does. Ask it, rather than sleep.
  admitted=0
  for _ in $(seq 1 30); do
    if printf '%s\n' 'apiVersion: postgresql.cnpg.io/v1' 'kind: Cluster' 'metadata: {name: webhook-probe}' \
         'spec: {instances: 1, storage: {size: 1Gi}}' | kc apply --dry-run=server -f - >/dev/null 2>&1; then
      admitted=1; break
    fi
    sleep 2
  done
  [ "$admitted" = 1 ] || die "the operator's webhook never answered"
  # graphStrict: the backend refuses to start without Apache AGE instead of falling back to
  # an in-memory graph - so its readiness below means the database works, not just that a
  # process is up.
  DB_ARGS=(--set postgres.cloudnativepg.enabled=true
           --set postgres.image.repository="$PG_IMAGE"
           --set postgres.image.tag=charttest
           --set postgres.cloudnativepg.storage.size=1Gi
           --set backend.graphStrict=true)
else
  DB_ARGS=(--set postgres.image.repository="$PG_IMAGE"
           --set postgres.image.tag=charttest)
fi

# Never empty: bash 3.2, macOS's, refuses "${CONN_ARGS[@]}" on an empty array under set -u.
# The placeholder sets the default it already has.
CONN_ARGS=(--set backend.logLevel=info)
if [ "$CONNECTOR" = "kubernetes" ]; then
  ok "a workload behind an Ingress whose service account is bound to cluster-admin"
  kc apply -f - >/dev/null <<'YAML'
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: web-sa, namespace: shop}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: web-sa-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: web-sa, namespace: shop}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      serviceAccountName: web-sa
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 65534, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: web
          image: busybox:1.37@sha256:9532d8c39891ca2ecde4d30d7710e01fb739c87a8b9299685c63704296b16028
          command: ["sh", "-c", "sleep 3600"]
          securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec: {selector: {app: web}, ports: [{port: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: shop}
spec:
  rules:
    - host: shop.example.com
      http:
        paths:
          - {path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}
YAML
  kc -n shop rollout status deploy/web --timeout=180s >/dev/null || die "the workload never ran"
  CONN_ARGS=(--set 'connectors.enabled={kubernetes}' --set connectors.kubernetes.clusterName=chartprobe
             --set connectors.interval=20s --set backend.analyzerInterval=10s)
fi

install_chart() { # install_chart [helm flags]
  helm install "$RELEASE" "$CHART" \
    --kube-context "kind-$CLUSTER" \
    --set secrets.generate=true \
    "${DB_ARGS[@]}" \
    "${CONN_ARGS[@]}" \
    --set backend.image.repository=perspectivegraph-backend \
    --set backend.image.tag=charttest \
    --set frontend.image.repository=perspectivegraph-dashboard \
    --set frontend.image.tag=charttest \
    "$@" --wait --timeout 360s >/dev/null
}
ok "helm install with default values and generated credentials (database: $DATABASE${CONNECTOR:+, connector: $CONNECTOR})"
if ! install_chart; then
  echo "--- pods ---"
  kubectl --context "kind-$CLUSTER" get pods
  echo "--- container states ---"
  kubectl --context "kind-$CLUSTER" get pods -o json \
    | python3 -c 'import json,sys
for p in json.load(sys.stdin)["items"]:
    for s in (p["status"].get("containerStatuses") or []) + (p["status"].get("initContainerStatuses") or []):
        print(p["metadata"]["name"], s["name"], json.dumps(s["state"]))'
  die "helm install failed"
fi

# Helm cannot wait for what the operator creates: its pods are not part of the release. So
# under CloudNativePG wait for the cluster itself first, or a replica still joining reads as
# a failure here.
if [ "$DATABASE" = "cloudnativepg" ]; then
  kc wait --for=condition=Ready "cluster/${RELEASE}-perspectivegraph-pg" --timeout=300s >/dev/null \
    || die "the CloudNativePG cluster never became ready"
fi

# --wait already gates on readiness; assert it separately so a chart that stops declaring
# probes cannot make this pass by having nothing to wait for. Succeeded is a finished Job -
# the operator initialises the database and joins each replica with one - not a pod that
# failed to run.
not_ready=$(kc get pods \
  -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{"\n"}{end}' \
  | grep -v -E ' (Running|Succeeded)$' || true)
[ -z "$not_ready" ] || die "pods not Running:\n$not_ready"

# The production profile is the default, so the release runs on the credentials the chart
# generated. Read them back the way NOTES tells an operator to.
secret="${RELEASE}-perspectivegraph-secrets"
field() { kc get secret "$secret" -o "jsonpath={.data.$1}" | base64 --decode; }
API_TOKEN=$(field API_TOKENS | cut -d: -f1)
INGEST_SECRET=$(field INGEST_HMAC_SECRET)
{ [ -n "$API_TOKEN" ] && [ -n "$INGEST_SECRET" ]; } || die "the chart generated no API token or no ingest secret"

# The v2 signature internal/auth.SignV2 verifies, as the header carries it ("v2=<hex>"):
# HMAC-SHA256, under the ingest secret, of the timestamp, the method, the path, the
# canonical query and the body's SHA-256.
sign_v2() { # sign_v2 <unix seconds> <path> <canonical query> <body>
  local sum
  sum=$(printf '%s' "$4" | shasum -a 256 | cut -d' ' -f1)
  printf 'v2\n%s\nPOST\n%s\n%s\n%s' "$1" "$2" "$3" "$sum" \
    | openssl dgst -sha256 -hmac "$INGEST_SECRET" | sed 's/^.* /v2=/'
}

# Both halves of what the production profile refuses to start without, from the outside:
# a caller with nothing is turned away, and one with the generated credentials is let in.
ok "checking that the API and ingest refuse a caller without credentials"
# kubectl itself, not kc: of a function in the background, kill stops the shell alone, and
# kubectl goes on holding the ports.
kubectl --context "kind-$CLUSTER" port-forward "svc/${RELEASE}-perspectivegraph-backend" 18090:8080 18091:8081 >/dev/null 2>&1 &
authpf=$!
trap 'kill $authpf 2>/dev/null || true; wait $authpf 2>/dev/null || true; cleanup' EXIT
for _ in $(seq 1 30); do curl -s -o /dev/null http://localhost:18090/healthz && break; sleep 1; done
status() { curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' "$@"; }
query='{"query":"{ __typename }"}'
got=$(status http://localhost:18090/graphql -d "$query")
[ "$got" = 401 ] || die "the API answered a caller with no token (HTTP $got, want 401)"
got=$(status http://localhost:18090/graphql -H "Authorization: Bearer $API_TOKEN" -d "$query")
[ "$got" = 200 ] || die "the API refused the token the chart generated (HTTP $got)"
report='{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"auth-probe","namespace":"probe"}}]}'
url='http://localhost:18091/ingest/k8s?cluster=authprobe'
got=$(status "$url" --data-binary "$report")
[ "$got" = 401 ] || die "ingest accepted an unsigned report (HTTP $got, want 401)"
ts=$(date +%s)
got=$(status "$url" --data-binary "$report" -H "X-PerspectiveGraph-Timestamp: $ts" \
  -H "X-PerspectiveGraph-Signature-V2: $(sign_v2 "$ts" /ingest/k8s cluster=authprobe "$report")")
[ "$got" = 202 ] || die "ingest refused a report signed with the generated secret (HTTP $got, want 202)"
# Reaped here, or bash reports the killed job ("Terminated: 15") in the middle of the log.
kill "$authpf" 2>/dev/null || true
wait "$authpf" 2>/dev/null || true
trap cleanup EXIT
ok "they do, and they accept the credentials the chart generated"

# The database is the reason this image is built here at all: prove the extension is
# actually loadable, not merely that the container started.
ok "checking Apache AGE inside the cluster"
if [ "$DATABASE" = "bundled" ]; then
  version=$(kc exec "${RELEASE}-perspectivegraph-postgres-0" -- \
    psql -U perspective -d perspectivegraph -tAc \
    "SELECT extversion FROM pg_extension WHERE extname='age'" 2>/dev/null | tr -d '[:space:]')
  [ -n "$version" ] || die "the age extension is not installed in the bundled database"
  ok "apache age $version loaded"
else
  CL="${RELEASE}-perspectivegraph-pg"
  kc wait --for=condition=Ready "cluster/$CL" --timeout=300s >/dev/null || die "cluster $CL never became ready"
  ready=$(kc get cluster "$CL" -o jsonpath='{.status.readyInstances}')
  [ "$ready" = 2 ] || die "cluster $CL has $ready ready instance(s), not 2"
  primary=$(kc get cluster "$CL" -o jsonpath='{.status.currentPrimary}')
  # The superuser over the pod's local socket: the operator keeps it off the network. -q
  # keeps psql from printing a command tag for each statement before the result, which the
  # whitespace stripping would otherwise glue onto it ("LOADSET1" is not a count).
  sql() { kc exec "$1" -c postgres -- psql -q -U postgres -d perspectivegraph -tAc "$2" 2>/dev/null | tr -d '[:space:]'; }

  version=$(sql "$primary" "SELECT extversion FROM pg_extension WHERE extname='age'")
  [ -n "$version" ] || die "the age extension is not installed on the primary"
  ok "apache age $version loaded on $primary, with a replica beside it"

  # verify-full is the chart's default here, so a session that exists at all was checked
  # against the operator's CA and the Service's name. Check that it is encrypted too, from
  # the server's side - and that the graph's schema is the backend's, which it must create
  # itself to be able to write to. A new install keeps its graph in plain tables, AGE
  # installed or not (1.44.0), so the schema is tables_<graph>, and no AGE graph is made.
  tls=""
  for _ in $(seq 1 30); do
    tls=$(sql "$primary" "SELECT bool_and(s.ssl) FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.usename = 'perspective'")
    [ -n "$tls" ] && break
    sleep 2
  done
  [ "$tls" = t ] || die "the backend's sessions are not all encrypted (ssl: '${tls:-no session}')"
  owner=$(sql "$primary" "SELECT nspowner::regrole FROM pg_namespace WHERE nspname = 'tables_perspective'")
  [ "$owner" = perspective ] || die "the graph schema is owned by '${owner:-nobody}', not by the backend's role"
  graphs=$(sql "$primary" "SELECT count(*) FROM ag_catalog.ag_graph")
  [ "$graphs" = 0 ] || die "a new install made ${graphs:-an unknown number of} Apache AGE graph(s): its graph belongs in plain tables"
  ok "the backend connects over verified TLS as a role that is not a superuser, and owns its graph, in plain tables"

  restarts_before=$(kc get pods -l app.kubernetes.io/component=backend -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
  # Killed, not deleted. A graceful delete is maintenance: the instance manager runs a
  # smart shutdown that waits up to three minutes for clients to disconnect - and the
  # backend's pool never does - before it lets go. A primary whose node dies gets no such
  # grace, and that is the case a replica exists for. Measured on kind: the replica was
  # promoted 21s after the kill, and the next write landed 4s later.
  ok "failing over: killing the primary, $primary"
  kc delete pod "$primary" --grace-period=0 --force >/dev/null 2>&1
  promoted="$primary"
  for _ in $(seq 1 90); do
    promoted=$(kc get cluster "$CL" -o jsonpath='{.status.currentPrimary}')
    [ -n "$promoted" ] && [ "$promoted" != "$primary" ] && break
    sleep 3
  done
  [ "$promoted" != "$primary" ] || die "no replica was promoted"
  role=$(kc get pod "$promoted" -o jsonpath='{.metadata.labels.cnpg\.io/instanceRole}')
  [ "$role" = primary ] || die "$promoted was named primary but its pod says '$role'"
  ok "$promoted promoted"

  # A write after the failover must land on the new primary: the backend reaches the
  # database through the -rw Service, which the operator moved, and reconnects on its own.
  payload='{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"failover-probe","namespace":"probe"}}]}'
  written=0
  for _ in $(seq 1 30); do
    # Signed afresh each time: a v2 signature is accepted once.
    ts=$(date +%s)
    kc run "ingestprobe-$RANDOM" --rm -i --restart=Never --quiet --image="$probe_image" --command -- \
      wget -q -O /dev/null --header 'Content-Type: application/json' \
      --header "X-PerspectiveGraph-Timestamp: $ts" \
      --header "X-PerspectiveGraph-Signature-V2: $(sign_v2 "$ts" /ingest/k8s cluster=failover "$payload")" \
      --post-data "$payload" \
      "http://${RELEASE}-perspectivegraph-backend:8081/ingest/k8s?cluster=failover" >/dev/null 2>&1 || true
    n=$(sql "$promoted" "SELECT count(*) FROM tables_perspective.nodes WHERE name = 'probe/failover-probe'")
    if [ "${n:-0}" -gt 0 ]; then written=1; break; fi
    sleep 4
  done
  [ "$written" = 1 ] || die "nothing written after the failover reached the new primary"
  restarts_after=$(kc get pods -l app.kubernetes.io/component=backend -o jsonpath='{.items[0].status.containerStatuses[0].restartCount}')
  [ "$restarts_after" = "$restarts_before" ] || die "the backend restarted during the failover ($restarts_before -> $restarts_after)"
  ok "a write after the failover reached $promoted, and the backend did not restart"
fi

if [ "$CONNECTOR" = "kubernetes" ]; then
  as="system:serviceaccount:default:${RELEASE}-perspectivegraph-backend"
  [ "$(kc auth can-i list pods --all-namespaces --as "$as")" = yes ] || die "the backend's account cannot list pods"
  [ "$(kc auth can-i get secrets --all-namespaces --as "$as" || true)" = no ] || die "the backend's account can read secrets"
  [ "$(kc auth can-i create pods --all-namespaces --as "$as" || true)" = no ] || die "the backend's account can create pods"
  ok "the backend's account lists pods, and can neither read secrets nor create pods"

  kubectl --context "kind-$CLUSTER" port-forward "svc/${RELEASE}-perspectivegraph-backend" 18080:8080 >/dev/null 2>&1 &
  pf=$!
  trap 'kill $pf 2>/dev/null || true; wait $pf 2>/dev/null || true; cleanup' EXIT
  for _ in $(seq 1 30); do curl -s -o /dev/null http://localhost:18080/healthz && break; sleep 1; done
  # The routes through the workload to cluster-admin, one per line. Fails when the API gives no
  # list of paths: that prints nothing too, and must not be taken for a list without the route.
  admin_routes() {
    curl -sSf -m 10 -X POST http://localhost:18080/graphql -H 'Content-Type: application/json' \
      -H "Authorization: Bearer $API_TOKEN" \
      -d '{"query":"{ attackPaths(limit:200){ nodes { name } } }"}' |
      jq -rs '.[0].data.attackPaths[] | [.nodes[].name]
              | select(index("cluster-admin") and index("shop/web-sa")) | join(" -> ")'
  }
  route=""
  for _ in $(seq 1 36); do route=$(admin_routes) || true; [ -n "$route" ] && break; sleep 5; done
  [ -n "$route" ] || die "the connector's pulls never produced the route through shop/web-sa to cluster-admin"
  ok "found with nothing posted: $(echo "$route" | head -1)"
  kc delete clusterrolebinding web-sa-admin >/dev/null
  gone=""
  for _ in $(seq 1 36); do route=$(admin_routes) && [ -z "$route" ] && { gone=1; break; }; sleep 5; done
  [ -n "$gone" ] || die "the route outlived the binding it ran through, or the API stopped answering: ${route:-no list of paths}"
  ok "binding deleted: the next pull retracted the route"
fi

# The bus must refuse a client without credentials: events on it are trusted, and the
# ingest webhook's signature check runs before them, not after. The backend reaching it at
# all (--wait above) proves the password works; this proves it is required - asked from a
# pod wearing the backend's labels, which the NetworkPolicy admits. A pod without them
# tests the policy itself: on by default, it keeps every pod but the backend off the bus.
#
# The answer is read from the finished pod's log. `kubectl run -i` attaches to the running pod
# instead, and can lose what it prints while the attach is being set up: a refusal NATS had
# sent was lost that way and failed the job, about once in 170 runs. A probe that did not run
# to its last line stops the script, so that it is never taken for a bus that stayed silent.
nats_probe() { # nats_probe <pod name> [kubectl run flags]
  local name=$1 out
  shift
  kc run "$name" --restart=Never "$@" --image="$probe_image" --command -- sh -c \
    "printf 'CONNECT {\"verbose\":true}\r\nPING\r\n' | nc -w 5 ${RELEASE}-perspectivegraph-nats 4222; echo 'probe: asked'" >/dev/null || true
  kc wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$name" --timeout=60s >/dev/null || true
  out=$(kc logs "$name" 2>&1 || true)
  kc delete pod "$name" >/dev/null || true
  case "$out" in
    *"probe: asked"*) printf '%s\n' "$out" ;;
    *) die "the probe $name did not run to its end:\n$out" ;;
  esac
}
ok "checking that NATS refuses an unauthenticated client, even one the NetworkPolicy admits"
reply=$(nats_probe natsprobe --labels="app.kubernetes.io/instance=${RELEASE},app.kubernetes.io/component=backend")
case "$reply" in
  *"Authorization Violation"*) ok "nats refused it" ;;
  *) die "nats did not refuse an unauthenticated client:\n$reply" ;;
esac
ok "checking that the NetworkPolicy keeps every other pod off the bus"
reply=$(nats_probe natsprobe-outsider)
case "$reply" in
  "probe: asked") ok "the connection never got through" ;;
  *) die "a pod that is not the backend got an answer from NATS, or could not ask:\n$reply" ;;
esac

# What comes after the install. The render checks in ci.yml see one set of values at a time;
# what a changed value does to running pods, and to a volume with records on it, only a
# cluster can show.
if [ "$DATABASE" = "bundled" ] && [ -z "$CONNECTOR" ]; then
  upgrade() { # upgrade [helm flags]: with the values the release has, and these
    if ! helm upgrade "$RELEASE" "$CHART" --kube-context "kind-$CLUSTER" --reuse-values "$@" --wait --timeout 300s >/dev/null; then
      kc get pods
      die "helm upgrade failed: $*"
    fi
  }
  pf=""
  hang_up() { kill "$pf" 2>/dev/null || true; wait "$pf" 2>/dev/null || true; }
  trap 'hang_up; cleanup' EXIT
  # The newest pod and not the Service, which may still have one that is on its way out.
  reach() { # reach <component>: on localhost:18092, until the next call
    local pod
    hang_up
    pod=$(kc get pods -l "app.kubernetes.io/component=$1" --sort-by=.metadata.creationTimestamp -o name | tail -1)
    kubectl --context "kind-$CLUSTER" port-forward "$pod" 18092:8080 >/dev/null 2>&1 &
    pf=$!
    for _ in $(seq 1 30); do curl -s -o /dev/null http://localhost:18092/healthz && break; sleep 1; done
  }
  # Dies when the API, called as `reach` was, does not list the decision written below.
  still_decided() { # still_decided <after what>
    local list
    list=$(curl -sS -m 10 http://localhost:18092/suppressions -H "Authorization: Bearer $API_TOKEN" 2>&1 || true)
    case "$list" in
      *kept-by-chart-install*) ok "the decision is still there after $1" ;;
      *) die "the triage decision is not listed after $1:\n$list" ;;
    esac
  }

  ok "upgrading without a change"
  uids() { kc get pods -l "app.kubernetes.io/instance=$RELEASE" -o jsonpath='{.items[*].metadata.uid}'; }
  before=$(uids)
  upgrade
  [ "$(uids)" = "$before" ] || die "an upgrade that changes nothing replaced a pod"

  ok "changing the API token"
  upgrade --set auth.apiTokens=chartprobe-new:admin
  reach backend
  got=$(status http://localhost:18092/graphql -H "Authorization: Bearer $API_TOKEN" -d "$query")
  [ "$got" = 401 ] || die "the API still takes the old token (HTTP $got, want 401)"
  API_TOKEN=chartprobe-new
  got=$(status http://localhost:18092/graphql -H "Authorization: Bearer $API_TOKEN" -d "$query")
  [ "$got" = 200 ] || die "the API does not take the new token (HTTP $got, want 200)"
  ok "the API takes the new one, and no longer the old one"

  ok "writing a triage decision to the volume"
  upgrade --set persistence.enabled=true --set persistence.size=1Gi
  reach backend
  got=$(status http://localhost:18092/suppressions -H "Authorization: Bearer $API_TOKEN" \
    -d '{"pathId":"kept-by-chart-install","reason":"accept-risk","owner":"chart-install"}')
  [ "$got" = 200 ] || die "the API did not take a triage decision (HTTP $got)"
  upgrade --set persistence.enabled=false
  # Back on, and HTTPS inside the pod with it, under an authority nobody knows: the
  # certificate itself. Asked through the dashboard, which has to check it against that.
  certs=$(mktemp -d)
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=chart-install \
    -addext "subjectAltName=DNS:${RELEASE}-perspectivegraph-backend" -keyout "$certs/tls.key" -out "$certs/tls.crt" 2>/dev/null
  kc create secret generic backend-tls --from-file="$certs/tls.key" --from-file="$certs/tls.crt" --from-file="ca.crt=$certs/tls.crt" >/dev/null
  rm -r "$certs"
  upgrade --set persistence.enabled=true --set backend.tls.enabled=true --set backend.tls.secretName=backend-tls
  reach frontend
  still_decided "persistence was off, asked through HTTPS in the pod"

  # An install by an older chart, which named no strategy for the backend and put no mark on its
  # Secret, comes to this one and moves to a Secret of the operator's own in one upgrade. Its pod
  # waits for a database that is not there: what counts is what Helm and Kubernetes make of the
  # objects. Helm 4 applies on the server, where the chart has to stop and name the command that
  # lets the next try through.
  ok "upgrading an install of the chart 1.44.1 with Helm $(helm version --short)"
  old=$(mktemp -d)
  for _ in 1 2 3; do
    helm pull oci://ghcr.io/luiacuaniello/charts/perspectivegraph --version 1.44.1 --destination "$old" >/dev/null 2>&1 && break
    sleep 5
  done
  older=(--kube-context "kind-$CLUSTER" --namespace older
         --set persistence.enabled=true --set frontend.enabled=false
         --set nats.enabled=false --set nats.externalUrl=nats://nats:4222
         --set postgres.enabled=false --set postgres.externalHost=db --set postgres.auth.password=x)
  helm install older "$old/perspectivegraph-1.44.1.tgz" --create-namespace "${older[@]}" --set secrets.generate=true >/dev/null ||
    die "could not install the chart 1.44.1"
  rm -r "$old"
  kept() { kc -n older get secret older-perspectivegraph-secrets -o jsonpath='{.data.STORE_ENCRYPTION_KEY}'; }
  key=$(kept)
  move() { helm upgrade older "$CHART" "${older[@]}" --set secrets.existingSecret=mine 2>&1; }
  if ! said=$(move); then
    fix=$(grep '^kubectl ' <<<"$said") || die "the upgrade failed, and nothing says what to do:\n$said"
    ok "the chart stopped, and said: $fix"
    bash -c "${fix/kubectl /kubectl --context kind-$CLUSTER }" >/dev/null || die "what the chart said to run failed: $fix"
    said=$(move) || die "the upgrade failed after what the chart said to run:\n$said"
  fi
  got=$(kc -n older get deployment older-perspectivegraph-backend -o jsonpath='{.spec.strategy}')
  [ "$got" = '{"type":"Recreate"}' ] || die "after the upgrade the backend's strategy is $got"
  { [ -n "$key" ] && [ "$(kept)" = "$key" ]; } || die "the move to another Secret took the chart's own away, and the encryption key with it"
  helm uninstall older --kube-context "kind-$CLUSTER" --namespace older >/dev/null
  kc delete namespace older --wait=false >/dev/null
  ok "the old pod now stops first, and the chart's Secret is still there with its key"

  # An uninstall leaves the volume, and the chart's Secret with it: that holds the key which
  # opens the records, and the password of the database, whose own volume stays as well.
  ok "uninstalling, and installing again under the same name"
  helm uninstall "$RELEASE" --kube-context "kind-$CLUSTER" --wait --timeout 180s >/dev/null || die "helm uninstall failed"
  install_chart --set persistence.enabled=true --set persistence.size=1Gi || { kc get pods; die "the second install failed"; }
  reach backend
  still_decided "an uninstall and a second install"
  hang_up
  trap cleanup EXIT
fi

count=$(kubectl --context "kind-$CLUSTER" get pods --no-headers | wc -l | tr -d ' ')
ok "PASS - $count pod(s) running on ${NODE_IMAGE%%@*}"
