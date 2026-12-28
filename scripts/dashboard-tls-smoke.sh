#!/usr/bin/env bash
# Runs the dashboard's image in front of a backend that serves HTTPS itself, and asks it for
# what the page needs before a sign-in. The backend's answer has to come through, and nothing
# when its certificate is another authority's or for another name: otherwise anybody who takes
# the backend's address would be handed the tokens of whoever signs in. The Go test
# TestDashboardCallsAnHTTPSBackendOverHTTPS compares the texts; this is nginx itself.
#
#   scripts/dashboard-tls-smoke.sh [dashboard image] [backend image]    needs docker, curl and openssl
set -euo pipefail

dashboard=${1:-perspectivegraph-dashboard:local}
backend=${2:-perspectivegraph-backend:local}
id=pg-dashboard-tls-$$
dir=$(mktemp -d)
cleanup() {
  docker rm -f "$id-web" "$id-api" >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

fail() {
  echo "dashboard-tls: $*" >&2
  docker logs "$id-web" 2>&1 | tail -20 >&2 || true
  docker logs "$id-api" 2>&1 | tail -20 >&2 || true
  exit 1
}

# Two authorities, and a certificate of the first for the name the image calls: backend.
for ca in ours other; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$ca" -keyout "$dir/$ca.key" -out "$dir/$ca.crt" 2>/dev/null
done
openssl req -newkey rsa:2048 -nodes -subj /CN=backend -keyout "$dir/tls.key" -out "$dir/tls.csr" 2>/dev/null
echo subjectAltName=DNS:backend >"$dir/tls.ext"
openssl x509 -req -in "$dir/tls.csr" -CA "$dir/ours.crt" -CAkey "$dir/ours.key" -CAcreateserial \
  -days 2 -extfile "$dir/tls.ext" -out "$dir/tls.crt" 2>/dev/null
# The containers read them as users of their own.
chmod 755 "$dir"
chmod 644 "$dir"/*

docker network create "$id" >/dev/null
docker run -d --name "$id-api" --network "$id" --network-alias backend -v "$dir:/tls:ro" \
  -e TLS_CERT_FILE=/tls/tls.crt -e TLS_KEY_FILE=/tls/tls.key -e NATS_EMBEDDED_DIR=/tmp/nats "$backend" >/dev/null
for _ in $(seq 1 60); do
  docker exec "$id-api" /perspectivegraph healthz >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$id-api" /perspectivegraph healthz >/dev/null || fail "the backend does not answer over HTTPS"

ask() { # ask <the status it must answer with> <what is tried> [docker run options]
  docker rm -f "$id-web" >/dev/null 2>&1 || true
  docker run -d --name "$id-web" --network "$id" -p 127.0.0.1::80 -v "$dir:/tls:ro" -e BACKEND_SCHEME=https "${@:3}" "$dashboard" >/dev/null
  local at got
  at=$(docker port "$id-web" 80/tcp)
  curl -fsS --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null "http://$at/" || fail "$2: no page"
  got=$(curl -sS -o "$dir/answer" -w '%{http_code}' "http://$at/auth/config")
  [ "$got" = "$1" ] || fail "$2: the dashboard answers $got for /auth/config, not $1"
  echo "dashboard-tls: $2 -> $got"
}

ask 200 "its own authority" -e BACKEND_CA_FILE=/tls/ours.crt
grep -q '"mode":' "$dir/answer" || fail "that answer is not the backend's: $(head -c 200 "$dir/answer")"
ask 502 "another authority" -e BACKEND_CA_FILE=/tls/other.crt
ask 502 "another name" -e BACKEND_CA_FILE=/tls/ours.crt -e BACKEND_TLS_NAME=elsewhere.example
ask 502 "the public authorities"
echo "dashboard-tls: PASS"
