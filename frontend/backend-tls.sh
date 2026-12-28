#!/bin/sh
# Has the dashboard's nginx call the backend over HTTPS, for a backend that serves it itself
# (TLS_CERT_FILE and TLS_KEY_FILE).
#
#   BACKEND_SCHEME    http, the default, or https
#   BACKEND_CA_FILE   a PEM file in this container: the authority that issued the backend's
#                     certificate. Empty: a public one.
#   BACKEND_TLS_NAME  the name that certificate is for. Empty: backend.
#
# The nginx image runs this before it starts the server. Like sign-in-csp.sh it changes the
# config the image ships and no other: one that somebody mounted is theirs, and the Helm
# chart's has the scheme in it already.
set -eu

conf=${1:-/etc/nginx/conf.d/default.conf}
ca=${BACKEND_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}
name=${BACKEND_TLS_NAME:-backend}

case ${BACKEND_SCHEME:-http} in
  http) exit 0 ;;
  https) ;;
  *)
    echo "BACKEND_SCHEME=$BACKEND_SCHEME: it has to be http or https." >&2
    exit 1
    ;;
esac

# Both land in an nginx directive, so whatever could end one is refused rather than escaped.
case $ca$name in
  *[!A-Za-z0-9./_@:+-]*)
    echo "BACKEND_CA_FILE=$ca, BACKEND_TLS_NAME=$name: a path and a host name, without spaces, quotes or semicolons." >&2
    exit 1
    ;;
esac
if [ -n "${BACKEND_CA_FILE:-}" ] && [ ! -r "$ca" ]; then
  echo "BACKEND_CA_FILE=$ca: no such file in the dashboard's container. Mount it into the frontend service." >&2
  exit 1
fi

shipped() {
  grep -Eq '^ *proxy_ssl_trusted_certificate +/etc/ssl/certs/ca-certificates\.crt;' "$conf" &&
    grep -Eq '^ *proxy_ssl_name +backend;' "$conf" &&
    ! grep -E '^ *proxy_pass ' "$conf" | grep -Fqv ' http://backend:8080/'
}
if [ -f "$conf" ] && shipped; then
  https=$(sed -e 's|\(proxy_pass *\)http://backend:8080/|\1https://backend:8080/|' \
    -e "s|\(proxy_ssl_trusted_certificate *\)[^;]*;|\1$ca;|" \
    -e "s|\(proxy_ssl_name *\)[^;]*;|\1$name;|" "$conf")
  if { printf '%s\n' "$https" >"$conf"; } 2>/dev/null; then
    exit 0
  fi
fi
if ! grep -Eq '^ *proxy_pass +https://' "$conf" 2>/dev/null; then
  echo "BACKEND_SCHEME=https, but $conf is not the image's own or cannot be written, and it calls no https:// address: a backend that serves HTTPS answers the dashboard with 400 until it does." >&2
fi
