#!/bin/sh
# Adds the identity provider's token endpoint to what the dashboard's page may call.
#
# An SSO sign-in ends in the browser: the page sends the provider the code it came back
# with, and the policy in nginx.conf lets the page call this server alone. OIDC_TOKEN_URL is
# the setting the engine hands the page that same address from. Without it nothing changes.
#
# The nginx image runs this before it starts the server, and it changes only a config whose
# policies are the ones the image ships. The Helm chart mounts one of its own, with the
# address already in it (perspectivegraph.connectSrc), and sets no variable here.
set -eu

conf=${1:-/etc/nginx/conf.d/default.conf}
given=${OIDC_TOKEN_URL:-}
[ -n "$given" ] || exit 0

# A provider behind the dashboard's own address, given as a path: 'self' covers it.
case $given in
  //*) ;;
  /*) exit 0 ;;
esac
stops="every SSO sign-in stops at its last step"
if [ ! -f "$conf" ]; then
  echo "$conf is not there: unless the policy of the config in its place allows $given, $stops." >&2
  exit 0
fi

# A policy names an address without its query.
url=${given%%[?#]*}

# The address lands inside an nginx directive and a header, so whatever could end either is
# refused rather than escaped - and with it what a policy cannot name, like an IPv6 literal.
case $url in
  *[!A-Za-z0-9.:/_~%+@=-]*) url= ;;
esac
if ! printf '%s\n' "$url" | grep -Eq '^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/.*)?$'; then
  echo "OIDC_TOKEN_URL=$given: the dashboard's Content-Security-Policy cannot name this address, so every SSO sign-in would stop at its last step. It has to be http(s)://host[:port]/path, with a host name or an IPv4 address." >&2
  exit 1
fi

# The page has a policy and so do its files. Where somebody edited either, the config holds
# addresses of their own, and a dashboard that ran with it goes on running.
policies() { grep -E '^[[:space:]]*add_header[[:space:]]+Content-Security-Policy[[:space:]]' "$conf"; }
if policies | grep -Fq "connect-src 'self';" && ! policies | grep -Fqv "connect-src 'self';"; then
  allowed=$(sed "s|connect-src 'self';|connect-src 'self' $url;|" "$conf")
  if { printf '%s\n' "$allowed" >"$conf"; } 2>/dev/null; then
    exit 0
  fi
fi
if policies | grep -Fqv "$url"; then
  echo "$conf was left as it is, and a policy in it does not name $url: unless it allows that address some other way, $stops." >&2
fi
