#!/usr/bin/env bash
# Run the single-VM recipe end to end, the way an operator would, and check what it promises:
#
#   bash scripts/prod-smoke.sh        (make prod-smoke)
#   KEEP=1                            leave the stack and its directory up for inspection
#   PG_CLI=<path>                     a Linux build of the CLI, instead of building one with Go
#
# It copies this working tree to a scratch directory - prod-init writes .env, ./secrets and
# ./backups, none of which belongs in a checkout - and runs scripts/prod-init.sh there with
# DOMAIN=localhost, for which Caddy issues a certificate from a CA of its own. Then:
#
#   * only Caddy publishes a port;
#   * the dashboard answers over TLS that verifies against Caddy's CA, with HSTS;
#   * the API refuses a request without the generated admin token and accepts one with it;
#   * the bus runs inside the backend: no NATS container, nothing answers on the NATS ports,
#     and its stream is on the backend's volume, the backend's alone;
#   * an unsigned report is refused at https://localhost/ingest/, and one signed with the
#     generated secret is applied, through Caddy, by the release's CLI;
#   * the backup service writes a dump as the operator, mode 600;
#   * a restore of that dump brings back the graph as it was when the dump was taken, after
#     more was ingested;
#   * running prod-init again changes no credential, brings the COMPOSE_FILE of an older
#     .env up to date, and removes the NATS container an older release ran.
#
# Linux is where it matters: a bind mount keeps the host's owners and modes, which Docker
# Desktop papers over, so CI runs this on Linux.
set -euo pipefail

die() { echo "prod-smoke: FAIL: $*" >&2; exit 1; }
ok()  { echo "prod-smoke: $*"; }

repo=$(cd "$(dirname "$0")/.." && pwd)
KEEP="${KEEP:-0}"

if docker ps -a --format '{{.Names}}' | grep -q '^perspective-'; then
  die "containers named perspective-* exist (docker ps -a); the recipe uses those names - stop that stack first"
fi

W="${WORKDIR:-$(mktemp -d)}"
mkdir -p "$W/.smoke"
cleanup() {
  status=$?
  if [ "$KEEP" = 1 ]; then
    ok "kept: cd $W && docker compose ps"
  else
    (cd "$W" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
    rm -rf "$W"
  fi
  exit "$status"
}
trap cleanup EXIT

# The working tree as it is - committed or not, minus what git ignores (.env, secrets/).
ok "copying the working tree to $W"
(cd "$repo" && git ls-files -co --exclude-standard | while IFS= read -r f; do
  [ -e "$f" ] && printf '%s\0' "$f"
done | tar --null -T - -cf -) | tar -xf - -C "$W"

# On some of GitHub's machines a proxy of GitHub's own holds 127.0.0.2:443 from boot
# (actions/runner-images#15496), and Linux refuses 0.0.0.0:443 while any one address has the
# port, so Caddy could not start there. On GitHub this copy publishes on 127.0.0.1 instead,
# where the checks below ask for it: on every machine, held or not, so that a run does not
# depend on the machine it drew.
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  grep -q '^ *- "443:443"' "$repo/docker-compose.vm.yml" ||
    die "docker-compose.vm.yml no longer publishes 443 on every address"
  sed 's/^\( *- "\)\([0-9][0-9]*:[0-9]\)/\1127.0.0.1:\2/' "$repo/docker-compose.vm.yml" > "$W/docker-compose.vm.yml"
  held=$( (ss -Hltn 'sport = :443' || true) 2>/dev/null | awk '{printf "%s%s", sep, $4; sep = " "}')
  ok "on GitHub: publishing on 127.0.0.1 alone (443 was held on: ${held:-no address})"
fi

arch=$(docker version --format '{{.Server.Arch}}')
if [ -z "${PG_CLI:-}" ]; then
  ok "building the CLI for linux/$arch"
  (cd "$repo/backend" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$W/.smoke/pg" ./cmd/perspectivegraph)
else
  cp "$PG_CLI" "$W/.smoke/pg"
fi

cd "$W"
bash scripts/prod-init.sh localhost
TOKEN=$(cut -d: -f1 secrets/api_tokens)

# ── Exposure ────────────────────────────────────────────────────────────────────────────
published=$(docker ps --filter name=perspective- --format '{{.Names}} {{.Ports}}' | grep -e '->' | cut -d' ' -f1 | sort)
[ "$published" = perspective-caddy ] || die "want only perspective-caddy publishing ports, got: $(echo "$published" | tr '\n' ' ')"
ok "only Caddy publishes a port"

# ── TLS ─────────────────────────────────────────────────────────────────────────────────
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .smoke/ca.crt >/dev/null
CA=.smoke/ca.crt
headers=$(curl -fsS --cacert "$CA" -D - -o /dev/null https://localhost/) || die "the dashboard does not answer over verified TLS"
echo "$headers" | grep -qi '^strict-transport-security: max-age=' || die "no HSTS header"
echo "$headers" | grep -qi '^server:' && die "the Server header is still sent"
ok "the dashboard answers over TLS verified against Caddy's CA, with HSTS"

# ── API authentication ──────────────────────────────────────────────────────────────────
gql() {
  curl -sS --cacert "$CA" -H 'Content-Type: application/json' "$@" \
    -d '{"query":"{ graph { nodes { id } } }"}' -o .smoke/gql.json -w '%{http_code}' https://localhost/graphql
}
code=$(gql)
[ "$code" = 401 ] || die "the API answered $code without a token, want 401"
code=$(gql -H "Authorization: Bearer $TOKEN")
[ "$code" = 200 ] || die "the API answered $code with the admin token, want 200"
role=$(curl -fsS --cacert "$CA" -H "Authorization: Bearer $TOKEN" https://localhost/auth/me)
case "$role" in *'"admin"'*) ;; *) die "/auth/me with the admin token: $role" ;; esac
ok "the API refuses a request without the generated token and accepts the token as admin"

# ── The bus ─────────────────────────────────────────────────────────────────────────────
# Inside the backend: no container of its own, nothing to connect to, and its stream on the
# backend's volume - where it outlives the container, and only the backend's user reads it.
if docker ps -a --format '{{.Names}}' | grep -qx perspective-nats; then
  die "a NATS container runs beside the backend"
fi
net=$(docker inspect perspective-backend --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}')
reach() {
  docker run --rm --network "$net" busybox:1.37@sha256:9532d8c39891ca2ecde4d30d7710e01fb739c87a8b9299685c63704296b16028 \
    nc -z -w 3 backend "$1"
}
# nc fails the same way on a name it cannot resolve: the API's port answering is what makes
# the silence on the bus's ports mean something.
reach 8080 || die "the backend's API port does not answer on its network, so the bus's ports cannot be checked"
for port in 4222 8222; do
  if reach "$port"; then
    die "something answers on the backend's port $port: the bus inside it should listen on none"
  fi
done
store=$(docker run --rm --volumes-from perspective-backend busybox:1.37@sha256:9532d8c39891ca2ecde4d30d7710e01fb739c87a8b9299685c63704296b16028 \
  stat -c '%a %u' /var/lib/perspectivegraph/nats) || die "the bus keeps no stream on the backend's volume"
[ "$store" = "700 65532" ] || die "the bus's store is '$store' (mode owner), want '700 65532'"
ok "the bus runs inside the backend: no NATS container, no port, its stream on the backend's volume"

# ── Ingest through Caddy ────────────────────────────────────────────────────────────────
code=$(curl -sS --cacert "$CA" -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data-binary @backend/testdata/trivy-sample.json https://localhost/ingest/trivy)
[ "$code" = 401 ] || die "an unsigned report got $code at https://localhost/ingest/trivy, want 401"

# The CLI runs in Caddy's network namespace, where "localhost" is Caddy and the name on its
# certificate, and verifies against Caddy's CA - the same request a CI job makes.
ingest() {
  docker run --rm --network container:perspective-caddy \
    -v "$W/.smoke/pg:/pg:ro" -v "$W/$CA:/ca.crt:ro" -v "$W/secrets/ingest_hmac_secret:/hmac:ro" \
    -v "$W/backend/testdata/$2:/report.json:ro" \
    -e SSL_CERT_FILE=/ca.crt -e INGEST_HMAC_SECRET_FILE=/hmac -e API_TOKEN="$TOKEN" \
    busybox:1.37@sha256:9532d8c39891ca2ecde4d30d7710e01fb739c87a8b9299685c63704296b16028 \
    /pg ingest -url https://localhost -api https://localhost -wait "$1" /report.json
}
nodes() { gql -H "Authorization: Bearer $TOKEN" >/dev/null; grep -o '"id"' .smoke/gql.json | wc -l | tr -d ' '; }

ingest trivy trivy-sample.json || die "a signed report was not applied through Caddy"
before=$(nodes)
[ "$before" -gt 0 ] || die "the graph is empty after a signed report was applied"
ok "an unsigned report is refused at /ingest/; a signed one is applied through Caddy ($before nodes)"

# ── Backup ──────────────────────────────────────────────────────────────────────────────
docker compose run --rm backup once >/dev/null || die "the backup service could not write a dump"
dump=$(find backups -name 'pg-graph-*.dump' | sort | tail -1)   # the names sort by time
mode=$(stat -c '%a %u' "$dump" 2>/dev/null || stat -f '%Lp %u' "$dump")
[ "$mode" = "600 $(id -u)" ] || die "$dump is '$mode' (mode owner), want '600 $(id -u)'"
docker compose exec -T backup sh /usr/local/bin/pg-backup.sh check || die "the backup healthcheck fails with a fresh dump"
ok "the backup service wrote $dump, 600 and owned by the operator"

# ── Restore ─────────────────────────────────────────────────────────────────────────────
ingest custodian custodian-sample.json || die "the second report was not applied"
after=$(nodes)
[ "$after" -gt "$before" ] || die "the second report added nothing ($before -> $after nodes); the restore would prove nothing"
PG_RESTORE_YES=1 bash scripts/prod-restore.sh "$dump"
restored=
for _ in $(seq 1 40); do
  restored=$(nodes 2>/dev/null || true)
  [ "$restored" = "$before" ] && break
  sleep 3
done
[ "$restored" = "$before" ] || die "after the restore the graph has $restored nodes, want $before (the dump's)"
ok "the restore brought back the graph as dumped: $after -> $restored nodes"
newest=$(find backups -name 'pg-graph-*.dump' | sort | tail -1)
[ "$newest" != "$dump" ] || die "the restore made no backup of what it restored"
ok "and the newest dump, $newest, was made after it"

# ── Idempotence, and the upgrade of an older install ────────────────────────────────────
# Run again as an upgrade is, on what an older prod-init left: an .env whose COMPOSE_FILE
# still names docker-compose.secrets.yml, which is part of docker-compose.vm.yml now, and a
# NATS server beside the backend, which the bus inside the backend replaced - started as
# Compose started it, a service of this project (a container that only carries the
# project's labels is not one Compose counts as its own).
project=$(docker inspect perspective-backend --format '{{index .Config.Labels "com.docker.compose.project"}}')
printf 'services:\n  nats:\n    image: %s\n    container_name: perspective-nats\n    command: ["sleep", "3600"]\n' \
  busybox:1.37@sha256:9532d8c39891ca2ecde4d30d7710e01fb739c87a8b9299685c63704296b16028 >.smoke/older-nats.yml
docker compose -p "$project" -f .smoke/older-nats.yml up -d >/dev/null 2>&1 ||
  die "could not start a stand-in for the NATS container an older release ran"
sed -i.bak 's/^COMPOSE_FILE=.*/COMPOSE_FILE=docker-compose.yml:docker-compose.demo.yml:docker-compose.secrets.yml:docker-compose.vm.yml/' .env
rm -f .env.bak
sum=$(cat secrets/* | cksum)
bash scripts/prod-init.sh >/dev/null
[ "$(cat secrets/* | cksum)" = "$sum" ] || die "running prod-init again changed a credential"
grep -q '^COMPOSE_FILE=docker-compose.yml:docker-compose.demo.yml:docker-compose.vm.yml$' .env ||
  die "prod-init left COMPOSE_FILE as $(grep '^COMPOSE_FILE=' .env), want the older .env brought up to date"
if docker ps -a --format '{{.Names}}' | grep -qx perspective-nats; then
  die "prod-init left the NATS container an older release ran"
fi
code=$(gql -H "Authorization: Bearer $TOKEN")
[ "$code" = 200 ] || die "after prod-init upgraded the older install, the API answered $code, want 200"
ok "running prod-init again kept every credential, brought an older .env up to date, and removed the older NATS container"

ok "PASS"
