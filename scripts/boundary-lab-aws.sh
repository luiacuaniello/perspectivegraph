#!/usr/bin/env bash
#
# boundary-lab-aws.sh - the engine's first genuine FALSE POSITIVE, and the check that it
# stays closed.
#
# This lab was built to EXPOSE a bug: the engine read identity policies and reported a
# principal as able to escalate whenever it held a known privesc primitive, without
# evaluating permission boundaries. `GetAccountAuthorizationDetails` returns the
# boundary; the connector's role struct dropped it. So a role whose policy granted
# `iam:AttachUserPolicy` but whose boundary forbade it was, to the engine, an
# escalation - and to AWS, nothing of the kind.
#
# That is fixed: the connector now carries `PermissionsBoundary` through (fetching the
# boundary document when the bundle does not include it), and the evaluator intersects
# it. The lab is now the REGRESSION TEST for that fix, run against real AWS.
#
# It is one variable wide, on purpose:
#
#   TWO roles, byte-identical inline policy granting real privesc primitives.
#   unbounded -> no permissions boundary          -> AWS: ALLOWED,  engine: ESCALATES
#   bounded   -> permissions boundary (s3:Get*)   -> AWS: DENIED,   engine: no privesc
#
# So the only difference is the boundary. The unbounded role is the control, and it is
# what makes the result mean anything: without a role both sides ALLOW, an engine that
# had simply stopped emitting escalation edges would look equally convincing.
#
# Both verdicts are produced here for real - the engine by running the live connector
# over the account, AWS by `iam:SimulatePrincipalPolicy` - and the script FAILS if they
# disagree on either role.
#
# Cost: ZERO, and not merely free-tier. IAM roles, inline policies and managed policies
# are free on every AWS account, with no time limit and no metered dimension. Nothing
# here launches compute, allocates an address or stores data. Every check is
# `iam:SimulatePrincipalPolicy`, a dry run that evaluates policy without performing
# anything. An EXIT trap tears the lab down even if this script dies, and asks AWS whether it
# is gone: when it is not, or AWS does not say, the last lines tell and the exit code is 1.
#
#   PROFILE=pg-admin REGION=eu-north-1 ./scripts/boundary-lab-aws.sh
#   KEEP=1 ... ./scripts/boundary-lab-aws.sh    # leave the lab up to inspect it
#
# Tear a leaked lab down by hand at any time:
#   ./scripts/boundary-lab-aws.sh --teardown

set -euo pipefail

PROFILE="${PROFILE:-${AWS_PROFILE:-pg-admin}}"
REGION="${REGION:-eu-north-1}"
PREFIX="${PREFIX:-pg-boundary-lab}"
KEEP="${KEEP:-0}"

BOUNDED="${PREFIX}-bounded"
UNBOUNDED="${PREFIX}-unbounded"
BOUNDARY="${PREFIX}-boundary"

aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }
say() { printf '%s\n' "$*" >&2; }
. "$(dirname "$0")/lab-teardown.sh"
AGAIN="PROFILE=$PROFILE PREFIX=$PREFIX ./scripts/boundary-lab-aws.sh --teardown"

ACCOUNT="$(aws_ sts get-caller-identity --query Account --output text)"
BOUNDARY_ARN="arn:aws:iam::${ACCOUNT}:policy/${BOUNDARY}"

# The privesc grant. Account-wide on purpose: the engine's detector distinguishes broad
# from resource-scoped grants, and a broad one is the unambiguous claim to put to AWS.
PRIVESC_POLICY='{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreateAccessKey"],
    "Resource": "*"
  }]
}'

# The boundary. A boundary caps effective permissions to the INTERSECTION of itself and
# the identity policy, so omitting the iam:* actions is what neutralises the grant - no
# explicit Deny needed, which is exactly how boundaries are used in the wild and exactly
# the case a policy reader that ignores boundaries gets wrong.
BOUNDARY_POLICY='{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:Get*", "ec2:Describe*"],
    "Resource": "*"
  }]
}'

# EC2 as the trust principal keeps the lab shaped like the real finding: an instance role.
TRUST_POLICY='{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "ec2.amazonaws.com"},
    "Action": "sts:AssumeRole"
  }]
}'

# ── Teardown ────────────────────────────────────────────────────────────────
# Ordered by dependency: the inline policies and the roles that reference the boundary,
# then the boundary policy itself. Every step tolerates "already gone" so the trap is
# safe to run twice.
teardown() {
  local role v left=0
  say ""
  say "── tearing down ──────────────────────────────────────────────"
  for role in "$BOUNDED" "$UNBOUNDED"; do
    aws_ iam delete-role-policy --role-name "$role" --policy-name privesc >/dev/null 2>&1 || true
    aws_ iam delete-role --role-name "$role" >/dev/null 2>&1 \
      && say "  deleted role $role" || true
  done
  # Non-default versions block a policy delete; we never create any, but be defensive.
  for v in $(aws_ iam list-policy-versions --policy-arn "$BOUNDARY_ARN" \
               --query 'Versions[?!IsDefaultVersion].VersionId' --output text 2>/dev/null || true); do
    aws_ iam delete-policy-version --policy-arn "$BOUNDARY_ARN" --version-id "$v" >/dev/null 2>&1 || true
  done
  aws_ iam delete-policy --policy-arn "$BOUNDARY_ARN" >/dev/null 2>&1 \
    && say "  deleted policy $BOUNDARY" || true
  gone "role $BOUNDED" aws_ iam get-role --role-name "$BOUNDED" --query Role.Arn --output text || left=1
  gone "role $UNBOUNDED" aws_ iam get-role --role-name "$UNBOUNDED" --query Role.Arn --output text || left=1
  gone "policy $BOUNDARY" aws_ iam get-policy --policy-arn "$BOUNDARY_ARN" --query Policy.Arn --output text || left=1
  if [ "$left" = 1 ]; then
    say "  NOT CLEANED UP: what is named above may still be in the account, and $UNBOUNDED"
    say "  can make access keys for any user. Run this again, with credentials that work:"
    say "    $AGAIN"
    return 1
  fi
  say "  verified: the lab's two roles and its policy are gone (profile $PROFILE)"
}

if [ "${1:-}" = "--teardown" ]; then
  teardown || exit 1
  exit 0
fi

# Never leave IAM entities behind, even on failure or Ctrl-C.
if [ "$KEEP" != "1" ]; then
  trap 'code=$?; teardown || code=1; exit "$code"' EXIT
fi

# ── Build ───────────────────────────────────────────────────────────────────
say "── building the boundary lab in account ${ACCOUNT} ───────────"

# Start from a clean slate in case a previous run leaked.
teardown >/dev/null 2>&1 || true

aws_ iam create-policy \
  --policy-name "$BOUNDARY" \
  --policy-document "$BOUNDARY_POLICY" \
  --description "PerspectiveGraph boundary lab - caps effective permissions to s3:Get*/ec2:Describe*" \
  >/dev/null
say "  created boundary policy $BOUNDARY (allows only s3:Get*, ec2:Describe*)"

for role in "$UNBOUNDED" "$BOUNDED"; do
  if [ "$role" = "$BOUNDED" ]; then
    aws_ iam create-role --role-name "$role" \
      --assume-role-policy-document "$TRUST_POLICY" \
      --permissions-boundary "$BOUNDARY_ARN" \
      --tags Key=pg-lab,Value=boundary >/dev/null
    say "  created role $role           WITH the boundary"
  else
    aws_ iam create-role --role-name "$role" \
      --assume-role-policy-document "$TRUST_POLICY" \
      --tags Key=pg-lab,Value=boundary >/dev/null
    say "  created role $role         (no boundary - the control)"
  fi
  # Identical grant on both roles: the boundary is the only difference.
  aws_ iam put-role-policy --role-name "$role" \
    --policy-name privesc --policy-document "$PRIVESC_POLICY" >/dev/null
done
say "  both roles granted the SAME policy: iam:AttachUserPolicy, iam:PutUserPolicy, iam:CreateAccessKey on *"
# The first two are user techniques a role cannot turn on itself, so neither side counts them
# for a role; the control escalates through iam:CreateAccessKey.

# IAM is eventually consistent; a simulation run immediately after creation can still
# read the pre-creation state and would report a misleading answer.
say ""
say "  waiting for IAM to converge…"
sleep 12

say ""
say "── ENGINE vs AWS ────────────────────────────────────────────"
say "  Both roles hold iam:CreateAccessKey on * - a textbook privesc primitive - and"
say "  differ only in the boundary. The engine is run over this very account (live"
say "  connector, read-only) and AWS is asked with SimulatePrincipalPolicy; the two"
say "  verdicts go side by side. Before the boundary fix the engine called BOTH roles"
say "  escalating and this comparison failed on the bounded one."
say ""

cd "$(dirname "$0")/../backend"
ROWS=$(mktemp)
AWS_PROFILE="$PROFILE" CGO_ENABLED=0 go run ./cmd/perspectivegraph redteam \
  -region "$REGION" -compare -record "$ROWS" \
  -principal "arn:aws:iam::${ACCOUNT}:role/${UNBOUNDED},arn:aws:iam::${ACCOUNT}:role/${BOUNDED}" \
  2>&1 | sed 's/^/  /' || true
# The rows decide, not the comparison's exit code: two sides that both read nothing do not
# disagree either.
result=$(python3 - "$ROWS" "role/$UNBOUNDED" "role/$BOUNDED" <<'PY'
import json, sys
path, control, bounded = sys.argv[1:4]
rows = {r["case"]: (r["engine"], r["aws"]) for r in map(json.loads, open(path))}
said = [rows.get(control, ("", "")), rows.get(bounded, ("", ""))]
if said == [("ESCALATES", "ESCALATES"), ("no privesc", "no privesc")]:
    print("pass")
elif all(answer in ("ESCALATES", "no privesc") for pair in said for answer in pair):
    print("fail")
else:
    print("unsettled")
PY
)
# The record the dashboard's Accuracy page shows, disagreements included. A run in which one
# side gave no answer checked nothing, and leaves the last record as it is.
if [ "$result" != "unsettled" ]; then
  python3 ../scripts/lab-record.py --lab boundary-lab-aws \
    --title "IAM permissions boundaries: an escalation the boundary blocks, and its control" \
    --command "make boundary-lab-aws" --region "$REGION" --cost "free" --rows "$ROWS"
fi
rm -f "$ROWS"

say ""
say "─────────────────────────────────────────────────────────────"
status=1
case "$result" in
pass)
  status=0
  say "  PASS: the engine and AWS agree on BOTH roles - the control escalates, the"
  say "  bounded one does not. The permission-boundary false positive is closed, and"
  say "  proven closed against real AWS with a dry run and no exploitation."
  ;;
fail)
  say "  FAIL: the engine and AWS must both say ESCALATES for the control and no privesc"
  say "  for the bounded role, and one of them did not. Where they disagree, it is a false"
  say "  positive (the engine over-reporting) or a miss (the engine failing to report a"
  say "  real escalation). See the table above."
  ;;
*)
  say "  NOT SETTLED: the engine or AWS gave no yes or no for one of the roles, so this run"
  say "  proves nothing. The output above says which, and why."
  ;;
esac
say ""
if [ "$KEEP" = "1" ]; then
  say "  KEEP=1: the lab is still up. Tear it down with:"
  say "    $AGAIN"
fi
exit "$status"
