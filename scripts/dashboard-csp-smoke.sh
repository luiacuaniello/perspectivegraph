#!/usr/bin/env bash
# Runs the dashboard's image and reads the policy it serves. An SSO sign-in ends with a call
# from the page to the identity provider's token endpoint: with OIDC_TOKEN_URL set, the page
# must be allowed to call that address and no other, and an address a policy cannot name must
# stop the container, not leave a dashboard nobody can sign in to. A config somebody mounted
# must not stop it. csp-check.py compares the texts; this is the image itself, entrypoint and all.
#
#   scripts/dashboard-csp-smoke.sh [image]        needs docker and curl
set -euo pipefail

image=${1:-perspectivegraph-dashboard:local}
name=pg-dashboard-csp-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

fail() {
  echo "dashboard-csp: $*" >&2
  docker logs "$name" 2>&1 | tail -20 >&2 || true
  exit 1
}

start() { # start <OIDC_TOKEN_URL> [docker run options]
  local url=$1
  shift
  docker rm -f "$name" >/dev/null 2>&1 || true
  # nginx wants to know its upstream before it starts; nothing here asks it for anything.
  docker run -d --name "$name" --add-host backend:127.0.0.1 -p 127.0.0.1::80 -e "OIDC_TOKEN_URL=$url" "$@" "$image" >/dev/null
}

allows() { # allows <OIDC_TOKEN_URL> <what connect-src must say> [docker run options]
  start "$1" "${@:3}"
  local at page asset path got
  at=$(docker port "$name" 80/tcp)
  page=$(curl -fsS --retry 20 --retry-delay 1 --retry-all-errors "http://$at/") || fail "no page with OIDC_TOKEN_URL='$1'"
  [[ $page =~ /assets/[^\"]+\.js ]] || fail "the page names no script"
  asset=${BASH_REMATCH[0]}
  for path in / "$asset"; do
    got=$(curl -fsS -o /dev/null -D - "http://$at$path" | tr -d '\r' | grep -i '^content-security-policy:' | grep -oE 'connect-src [^;]*') ||
      fail "$path carries no policy with a connect-src"
    [ "$got" = "connect-src $2" ] || fail "with OIDC_TOKEN_URL='$1', $path says '$got', not 'connect-src $2'"
  done
  echo "dashboard-csp: OIDC_TOKEN_URL='$1' -> connect-src $2"
}

refuses() { # refuses <OIDC_TOKEN_URL>
  start "$1"
  for _ in $(seq 1 30); do
    case $(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$name") in
      "exited 0") fail "the container ended well with OIDC_TOKEN_URL='$1'" ;;
      exited*)
        docker logs "$name" 2>&1 | grep 'cannot name this address' >/dev/null || fail "it stopped without saying why"
        echo "dashboard-csp: OIDC_TOKEN_URL='$1' -> refused"
        return ;;
    esac
    sleep 0.5
  done
  fail "it runs with OIDC_TOKEN_URL='$1'"
}

allows '' "'self'"
allows 'https://idp.example/realms/ci/token' "'self' https://idp.example/realms/ci/token"
allows 'http://localhost:8088/token?p=policy1' "'self' http://localhost:8088/token"
allows '/realms/ci/token' "'self'"
refuses 'https://idp.example/token; script-src *'
refuses 'idp.example/token'

own=$(cd "$(dirname "$0")/.." && pwd)/frontend/nginx.conf
allows 'https://idp.example/token' "'self'" -v "$own:/etc/nginx/conf.d/default.conf:ro"
docker logs "$name" 2>&1 | grep 'does not name https://idp.example/token' >/dev/null ||
  fail "it does not say that a mounted config lacks the address"
echo "dashboard-csp: PASS"
