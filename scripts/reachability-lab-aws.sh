#!/usr/bin/env bash
#
# reachability-lab-aws.sh - prove the reachability-precision claim on a REAL account.
#
# The engine's sharpest claim against every "open security group = exposed" scanner is
# that an open SG is necessary but NOT sufficient: the traffic also needs a route to an
# internet gateway. That claim is covered by a CI benchmark scenario today, but only
# against fixtures - JSON someone wrote. This stands up the smallest possible AWS
# topology that settles it against AWS itself.
#
# The lab is one variable wide, on purpose:
#
#   ONE security group, open 0.0.0.0/0, attached to BOTH instances.
#   A public address on BOTH, because without one nothing is reached whatever the route.
#   Public subnet   -> route table with 0.0.0.0/0 -> internet gateway
#   Private subnet  -> route table with no default route at all
#
# So the only difference between the two boxes is the route table. If the engine marks
# both exposed it is doing SG-only reachability and the claim is false; if it marks only
# the public one, the claim holds on real data. The script reads the account with the live
# connector, compares, and FAILS when the engine says anything else.
#
# Cost: the VPC, subnets, route tables, gateway and security group are free. The two
# t3.micro instances and their addresses are free-tier eligible and live for the few minutes
# this takes; outside the free tier they are worth well under a cent. There is deliberately
# NO NAT gateway - a private subnet needs no route at all, and a NAT would quietly cost ~$30
# a month. Nothing listens on the open port. Everything is tagged, and an EXIT trap tears it
# down even if this script dies, and asks AWS whether it is gone: when it is not, or AWS does
# not say, the last lines tell and the exit code is 1.
#
#   PROFILE=pg-admin REGION=eu-north-1 ./scripts/reachability-lab-aws.sh
#   KEEP=1 ... ./scripts/reachability-lab-aws.sh   # leave the lab up to inspect it
#
# Tear a leaked lab down by hand at any time:
#   ./scripts/reachability-lab-aws.sh --teardown

set -euo pipefail

PROFILE="${PROFILE:-${AWS_PROFILE:-pg-admin}}"
REGION="${REGION:-eu-north-1}"
TAG="${TAG:-pg-reach-test}"
CIDR="${CIDR:-10.42.0.0/16}"
KEEP="${KEEP:-0}"

aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }
say() { printf '%s\n' "$*" >&2; }
. "$(dirname "$0")/lab-teardown.sh"
AGAIN="PROFILE=$PROFILE REGION=$REGION TAG=$TAG ./scripts/reachability-lab-aws.sh --teardown"

lab_instances() {
  aws_ ec2 describe-instances \
    --filters "Name=tag:Project,Values=$TAG" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[].InstanceId' --output text
}
lab_vpcs() {
  aws_ ec2 describe-vpcs --filters "Name=tag:Project,Values=$TAG" --query "$1" --output text
}
lab_gateways() {
  aws_ ec2 describe-internet-gateways --filters "Name=tag:Project,Values=$TAG" \
    --query 'InternetGateways[].InternetGatewayId' --output text
}

# ── Teardown ────────────────────────────────────────────────────────────────
# Ordered by dependency: instances, then the networking that references them.
# Every step tolerates "already gone" so a partial lab still cleans up fully.
teardown() {
  say ""
  say "── tearing down (tag: $TAG) ──"

  local ids
  ids=$(lab_instances 2>/dev/null || true)
  if [ -n "${ids:-}" ]; then
    say "  terminating: $ids"
    aws_ ec2 terminate-instances --instance-ids $ids >/dev/null 2>&1 || true
    aws_ ec2 wait instance-terminated --instance-ids $ids 2>/dev/null || true
  fi

  local vpc
  vpc=$(lab_vpcs 'Vpcs[0].VpcId' 2>/dev/null || true)
  if [ -n "${vpc:-}" ] && [ "$vpc" != "None" ]; then
    say "  deleting VPC $vpc and everything in it"
    delete_vpc "$vpc"
  fi
  # A build that stopped between the two calls left a gateway that no VPC leads to.
  local igw
  for igw in $(lab_gateways 2>/dev/null || true); do
    aws_ ec2 delete-internet-gateway --internet-gateway-id "$igw" >/dev/null 2>&1 || true
  done

  local left=0
  gone "instances" lab_instances || left=1
  gone "VPC" lab_vpcs 'Vpcs[].VpcId' || left=1
  gone "internet gateway" lab_gateways || left=1
  if [ "$left" = 1 ]; then
    say "  NOT CLEANED UP: what is named above may still be in the account, and an instance goes"
    say "  on costing. Run this again, with credentials that work:"
    say "    $AGAIN"
    return 1
  fi
  say "  verified: no instance, VPC or internet gateway of the lab is left in $REGION (profile $PROFILE)"
}

delete_vpc() {
  local vpc="$1" sg sn rt igw
  # Security groups (skip the VPC's default, which cannot be deleted).
  for sg in $(aws_ ec2 describe-security-groups --filters "Name=vpc-id,Values=$vpc" \
      --query 'SecurityGroups[?GroupName!=`default`].GroupId' --output text 2>/dev/null || true); do
    aws_ ec2 delete-security-group --group-id "$sg" >/dev/null 2>&1 || true
  done
  for sn in $(aws_ ec2 describe-subnets --filters "Name=vpc-id,Values=$vpc" \
      --query 'Subnets[].SubnetId' --output text 2>/dev/null || true); do
    aws_ ec2 delete-subnet --subnet-id "$sn" >/dev/null 2>&1 || true
  done
  for rt in $(aws_ ec2 describe-route-tables --filters "Name=vpc-id,Values=$vpc" \
      --query 'RouteTables[?length(Associations[?Main==`true`])==`0`].RouteTableId' --output text 2>/dev/null || true); do
    aws_ ec2 delete-route-table --route-table-id "$rt" >/dev/null 2>&1 || true
  done
  for igw in $(aws_ ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" \
      --query 'InternetGateways[].InternetGatewayId' --output text 2>/dev/null || true); do
    aws_ ec2 detach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc" >/dev/null 2>&1 || true
    aws_ ec2 delete-internet-gateway --internet-gateway-id "$igw" >/dev/null 2>&1 || true
  done
  aws_ ec2 delete-vpc --vpc-id "$vpc" >/dev/null 2>&1 || true
}

if [ "${1:-}" = "--teardown" ]; then
  teardown || exit 1
  exit 0
fi

# ── Build ───────────────────────────────────────────────────────────────────
WORK=$(mktemp -d)
finish() {
  local code=$?
  rm -rf "$WORK"
  if [ "$KEEP" = "1" ]; then
    say ""
    say "KEEP=1: the lab is still up, and its two instances go on costing. Tear it down with:"
    say "  $AGAIN"
  else
    teardown || code=1
  fi
  exit "$code"
}
trap finish EXIT

say "── building the lab in $REGION (profile: $PROFILE) ──"
tag_spec() { echo "ResourceType=$1,Tags=[{Key=Project,Value=$TAG},{Key=Name,Value=$2}]"; }

VPC=$(aws_ ec2 create-vpc --cidr-block "$CIDR" \
  --tag-specifications "$(tag_spec vpc "$TAG")" --query Vpc.VpcId --output text)
say "  vpc            $VPC"

IGW=$(aws_ ec2 create-internet-gateway \
  --tag-specifications "$(tag_spec internet-gateway "$TAG-igw")" \
  --query InternetGateway.InternetGatewayId --output text)
aws_ ec2 attach-internet-gateway --internet-gateway-id "$IGW" --vpc-id "$VPC"
say "  igw            $IGW"

AZ=$(aws_ ec2 describe-availability-zones --query 'AvailabilityZones[0].ZoneName' --output text)
PUB_SN=$(aws_ ec2 create-subnet --vpc-id "$VPC" --cidr-block 10.42.1.0/24 --availability-zone "$AZ" \
  --tag-specifications "$(tag_spec subnet "$TAG-public")" --query Subnet.SubnetId --output text)
PRI_SN=$(aws_ ec2 create-subnet --vpc-id "$VPC" --cidr-block 10.42.2.0/24 --availability-zone "$AZ" \
  --tag-specifications "$(tag_spec subnet "$TAG-private")" --query Subnet.SubnetId --output text)
say "  public subnet  $PUB_SN"
say "  private subnet $PRI_SN"

# The public subnet gets a default route to the gateway. The private one gets its own
# route table with LOCAL ROUTES ONLY - no default route, and deliberately no NAT.
PUB_RT=$(aws_ ec2 create-route-table --vpc-id "$VPC" \
  --tag-specifications "$(tag_spec route-table "$TAG-public-rt")" --query RouteTable.RouteTableId --output text)
aws_ ec2 create-route --route-table-id "$PUB_RT" --destination-cidr-block 0.0.0.0/0 --gateway-id "$IGW" >/dev/null
aws_ ec2 associate-route-table --route-table-id "$PUB_RT" --subnet-id "$PUB_SN" >/dev/null
PRI_RT=$(aws_ ec2 create-route-table --vpc-id "$VPC" \
  --tag-specifications "$(tag_spec route-table "$TAG-private-rt")" --query RouteTable.RouteTableId --output text)
aws_ ec2 associate-route-table --route-table-id "$PRI_RT" --subnet-id "$PRI_SN" >/dev/null
say "  routes         public -> igw, private -> local only (no NAT)"

# ONE group, wide open, shared by both instances: the variable under test is the route
# table, so everything else has to be identical.
SG=$(aws_ ec2 create-security-group --vpc-id "$VPC" --group-name "$TAG-open" \
  --description "Deliberately open to 0.0.0.0/0 for the reachability test" \
  --tag-specifications "$(tag_spec security-group "$TAG-open")" --query GroupId --output text)
aws_ ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 80 --cidr 0.0.0.0/0 >/dev/null
say "  security group $SG (open 0.0.0.0/0:80, on BOTH instances)"

AMI=$(aws_ ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --query Parameter.Value --output text)
launch() { # subnet name -> instance id
  aws_ ec2 run-instances --image-id "$AMI" --instance-type t3.micro --count 1 \
    --subnet-id "$1" --security-group-ids "$SG" --associate-public-ip-address \
    --tag-specifications "$(tag_spec instance "$2")" \
    --query 'Instances[0].InstanceId' --output text
}
PUB_I=$(launch "$PUB_SN" "$TAG-public-box")
PRI_I=$(launch "$PRI_SN" "$TAG-private-box")
say "  instances      $PUB_I (public), $PRI_I (private)"

say ""
say "── waiting for both instances to register ──"
aws_ ec2 wait instance-running --instance-ids "$PUB_I" "$PRI_I"
say "  running"

# ── The engine ──────────────────────────────────────────────────────────────
say ""
say "── what the engine says of the two ──"
cd "$(dirname "$0")/../backend"
AWS_PROFILE="$PROFILE" CGO_ENABLED=0 go run ./cmd/perspectivegraph awscollect -region "$REGION" -json >"$WORK/events.json"
status=0
python3 - "$WORK/events.json" "$TAG-public-box" "$TAG-private-box" >&2 <<'PY' || status=1
import json, sys
events, public, private = sys.argv[1:4]
boxes = {}
for event in json.load(open(events)) or []:
    for node in event.get("nodes") or []:
        if node["label"] == "VirtualMachine" and node["name"] in (public, private):
            boxes[node["name"]] = node.get("properties") or {}
bad = 0
for name in (public, private):
    if name not in boxes:
        said, why, ok = "not read", "", False
    else:
        exposed, why = boxes[name].get("network_exposed") is True, boxes[name].get("net_reachability", "")
        said = "internet-exposed" if exposed else "not exposed"
        # Held back by the route and by nothing else: it is the only thing the two differ in.
        ok = exposed if name == public else not exposed and "no internet-gateway route" in why
    bad += not ok
    print("  %s  %-24s %-16s  %s" % ("PASS" if ok else "FAIL", name, said, why))
sys.exit(1 if bad else 0)
PY

say ""
if [ "$status" -eq 0 ]; then
  say "  PASS: behind one open security group, the engine calls exposed the instance whose"
  say "  subnet has a route to the internet gateway, and not the one whose subnet has none."
else
  say "  FAIL: the engine must call the first exposed, and the second held back for want of a"
  say "  route. An instance it did not read is no answer: the errors above say why."
fi
exit "$status"
