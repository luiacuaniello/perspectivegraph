#!/usr/bin/env bash
#
# kubehound-lab.sh - put the Kubernetes collector to KubeHound's test cluster, with
# KubeHound's own expectations as the referee.
#
# KubeHound (DataDog/KubeHound, Apache-2.0) ships the attacks its system tests check its
# attack graph against: one manifest per attack - container escapes, host mounts, RBAC
# escalation, role binding including the cases built to fail - and tests saying which edge
# each must produce. This applies them to a kind cluster, dumps the cluster the way an
# operator feeds the collector, compacts the dump into backend/testdata/kubehound/cluster.json,
# grades it with the case table in backend/internal/ingestion/k8s/kubehound_test.go, and writes
# the record the dashboard's Accuracy page shows (backend/internal/labrecord/records/kubehound-lab.json).
#
# Nothing in it runs. The node is cordoned before anything is applied, so the attack pods stay
# Pending - and the collector reads specs, not processes. The manifests are checked first: only
# the kinds the test cluster is made of, and no pod pinned to a node, since a DaemonSet or a
# nodeName would run despite the cordon.
#
#   make kubehound-lab
#   KEEP=1 make kubehound-lab     # leave the kind cluster up to look at it
#
# Free and local, about two minutes. Needs docker, kind, kubectl, python3 and go.
set -euo pipefail

KUBEHOUND_REF=${KUBEHOUND_REF:-2a0de2661bd3db5e1dc6117efec47fe3995f6752}
NODE_IMAGE=${NODE_IMAGE:-kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5}
CLUSTER=${CLUSTER:-pg-kubehound}
KEEP=${KEEP:-}
GO=${GO:-go}; export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.27.4}
ATTACKS="CE_MODULE_LOAD CE_NET_MITM CE_NSENTER CE_PRIV_MOUNT CE_SYS_PTRACE CE_UMH_CORE_PATTERN
CE_VAR_LOG_SYMLINK CONTROL_POD ENDPOINT_EXPLOIT EXPLOIT_HOST_READ_TRAVERSE EXPLOIT_HOST_WRITE
IDENTITY_ASSUME IDENTITY_IMPERSONATE POD_CREATE POD_EXEC POD_PATCH ROLE_BIND_ALL ROLE_BIND_CRB_CR
ROLE_BIND_RB_CR-SA ROLE_BIND_RB_R-SA ROLE_BIND_RB_R-UG SHARE_PS_NAMESPACE TOKEN_BRUTEFORCE TOKEN_LIST"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
# A kubeconfig of its own: creating the cluster must not change the operator's current context.
export KUBECONFIG="$TMP/kubeconfig"
say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m %s\n' "$*"; }
die()  { printf '  \033[31mx\033[0m  %s\n' "$*" >&2; exit 1; }
cleanup() {
  if [ -z "$KEEP" ]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

say "0. preconditions"
for b in docker kind kubectl python3 curl "$GO"; do command -v "$b" >/dev/null 2>&1 || die "$b not found"; done
docker info >/dev/null 2>&1 || die "docker is not running"
ok "tools found"

say "1. KubeHound's attack manifests at ${KUBEHOUND_REF:0:12}"
mkdir -p "$TMP/attacks"
for a in $ATTACKS; do
  curl -fsSL "https://raw.githubusercontent.com/DataDog/KubeHound/$KUBEHOUND_REF/test/setup/test-cluster/attacks/$a.yaml" \
    -o "$TMP/attacks/$a.yaml" || die "could not fetch $a.yaml"
done
unexpected=$(grep -hE '^kind:' "$TMP"/attacks/*.yaml | awk '{print $2}' | sort -u \
  | grep -vxE 'Pod|ServiceAccount|Role|RoleBinding|ClusterRole|ClusterRoleBinding|Service' || true)
[ -z "$unexpected" ] || die "the manifests now create $(echo $unexpected) - not the test cluster this lab was written for"
if grep -qE '^[[:space:]]*nodeName:' "$TMP"/attacks/*.yaml; then die "a manifest pins a pod to a node, which the cordon would not stop"; fi
ok "$(echo $ATTACKS | wc -w | tr -d ' ') manifests, only the expected kinds, no pod pinned to a node"

say "2. a kind cluster whose node takes no pods"
kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --wait 180s >/dev/null 2>&1 || die "kind create failed"
kubectl cordon "$CLUSTER-control-plane" >/dev/null
kubectl create namespace vault >/dev/null   # ROLE_BIND_ALL's second namespace; no manifest creates it
kubectl apply -f "$TMP/attacks/" >/dev/null || die "kubectl apply failed"
running=$(kubectl get pods -A --no-headers | awk '($1 == "default" || $1 == "vault") && $4 != "Pending"' | wc -l | tr -d ' ')
[ "$running" = 0 ] || die "$running attack pods left Pending - the cordon did not hold"
ok "applied; every attack pod is Pending"

say "3. the dump the collector reads, compacted into the fixture"
kubectl get ingress,service,pod,serviceaccount,role,clusterrole,rolebinding,clusterrolebinding,node -A -o json > "$TMP/dump.json"
python3 -I "$ROOT/scripts/compact-k8s-dump.py" "$TMP/dump.json" > "$ROOT/backend/testdata/kubehound/cluster.json"
ok "backend/testdata/kubehound/cluster.json"

say "4. grade it: KubeHound's answer against the engine's, case by case"
graded=0
(cd "$ROOT/backend" && KUBEHOUND_ROWS="$TMP/rows.jsonl" "$GO" test ./internal/ingestion/k8s -run TestKubeHoundTestCluster -count=1 -v) \
  > "$TMP/grade.log" 2>&1 || graded=$?
grep -E 'found [0-9]+ of|wrote [0-9]+ rows|knownMiss' "$TMP/grade.log" | sed 's/^ */  /' || true
[ -s "$TMP/rows.jsonl" ] || { cat "$TMP/grade.log" >&2; die "the grading wrote no rows"; }

say "5. the record the Accuracy page shows"
python3 -I "$ROOT/scripts/lab-record.py" --lab kubehound-lab --authority KubeHound \
  --title "Kubernetes attacks: KubeHound's test cluster, including the cases built to fail" \
  --command "make kubehound-lab" --region "a local kind cluster" --cost free --rows "$TMP/rows.jsonl"
if [ -n "$KEEP" ]; then ok "cluster left up: kind get kubeconfig --name $CLUSTER"; fi
# The record is written either way - it says what the engine answered. A failed grading
# means the case table no longer matches the engine: a miss was fixed, or a new one appeared.
[ "$graded" = 0 ] || die "the engine's answers no longer match the case table in kubehound_test.go - update it (and its knownMiss marks), then run this again"
