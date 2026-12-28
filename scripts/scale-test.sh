#!/usr/bin/env bash
#
# scale-test.sh - characterize the analyzer at a target graph size. It generates a large
# synthetic graph with genload, waits for the analyzer to complete a full pass over it,
# then reports the graph size and the per-pass timing measured from GET /metrics.
#
#   make scale-test                                   # default target size
#   SEEDS=128 WIDTH=1200 LAYERS=12 make scale-test    # bigger
#   ANALYZER_WORKERS=8 make scale-test                # (set on the backend) parallel pathfinding
#   METRICS_URL=http://localhost:9090/metrics make scale-test    # a backend with METRICS_ADDR set
#   WAIT=1800 make scale-test                         # wait half an hour for the pass, not ten minutes
#
# Requires the stack up (make up-full). An engine that checks signatures needs
# INGEST_HMAC_SECRET (or INGEST_HMAC_SECRET_FILE) in the environment here too: genload signs
# with it. See docs/SCALE.md for the methodology and knobs.
set -euo pipefail
export LC_ALL=C   # a decimal point: with a comma, awk and printf cannot read each other's numbers

SEEDS=${SEEDS:-64}
JEWELS=${JEWELS:-32}
LAYERS=${LAYERS:-10}
WIDTH=${WIDTH:-800}
FANOUT=${FANOUT:-4}
INGEST_URL=${INGEST_URL:-http://localhost:8081/ingest/events}
API_URL=${API_URL:-http://localhost:8080}
METRICS_URL=${METRICS_URL:-$API_URL/metrics}
WAIT=${WAIT:-600}                         # seconds to wait for the pass
GO=${GO:-go}; export GOTOOLCHAIN=${GOTOOLCHAIN:-go1.27.5}
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
die() { echo "ERROR: $*" >&2; exit 1; }

command -v curl >/dev/null 2>&1 || die "curl not found"
curl -sf "$API_URL/healthz" >/dev/null 2>&1 || die "backend unreachable at $API_URL (run: make up-full)"
SCRAPE=$(curl -sf "$METRICS_URL") ||
  die "no metrics at $METRICS_URL. A backend with METRICS_ADDR set serves them there: give that address as METRICS_URL=http://<host>:<port>/metrics"

# The counters are compared with each other, so they are taken from one copy of /metrics. When
# the backend does not answer, the last copy stays.
read_metrics() { local now; if now=$(curl -sf "$METRICS_URL"); then SCRAPE=$now; fi; }
# Sum a metric's series (over labels) from the Prometheus text exposition, or read the one
# series named with its labels.
metric() { awk -v m="$1" '$1 == m || index($1, m "{") == 1 {s+=$2} END{printf "%.3f", s+0}' <<<"$SCRAPE"; }
int()    { printf "%.0f" "$1"; }
avg()    { awk -v s="$1" -v c="$2" 'BEGIN{ if (c+0>0) printf "%.2f s", s/c; else printf "n/a" }'; }

echo "==> generating graph: seeds=$SEEDS jewels=$JEWELS layers=$LAYERS width=$WIDTH fanout=$FANOUT"
before_passes=$(int "$(metric perspectivegraph_analyzer_passes_total)")
before_pass_sum=$(metric perspectivegraph_analyzer_pass_seconds_sum)
before_pass_cnt=$(metric perspectivegraph_analyzer_pass_seconds_count)
before_pf_sum=$(metric perspectivegraph_analyzer_pathfind_seconds_sum)
before_pf_cnt=$(metric perspectivegraph_analyzer_pathfind_seconds_count)
before_accepted=$(int "$(metric perspectivegraph_ingest_events_total)")
before_applied=$(int "$(metric 'perspectivegraph_normalize_events_total{result="ok"}')")

t0=$(date +%s)
( cd "$ROOT/backend" && $GO run ./cmd/perspectivegraph genload \
    --url "$INGEST_URL" --seeds "$SEEDS" --jewels "$JEWELS" --layers "$LAYERS" --width "$WIDTH" --fanout "$FANOUT" ) \
  || die "genload failed"
read_metrics
load=$(($(int "$(metric perspectivegraph_ingest_events_total)") - before_accepted))

echo "==> waiting for the analyzer to complete a full pass over the new graph (at most ${WAIT}s)..."
# The load is in the graph once as many events were applied as the webhook accepted: a pass
# before that saw a part of it. The engine runs no pass when the graph did not change since the
# last one, and counts the check. So when, with the load applied, checks go up and passes do
# not, the last pass saw all of it.
passes=$before_passes checks=0 t1=$t0 applied=""
while :; do
  now_passes=$(int "$(metric perspectivegraph_analyzer_passes_total)")
  now_checks=$(int "$(metric 'perspectivegraph_analyzer_checks_total{tenant="default"}')")
  [ "$now_passes" -ge "$passes" ] || die "the backend restarted during the test. Its log says why: a graph too big for its memory is one reason."
  if [ "$now_passes" -ne "$passes" ]; then
    t1=$(date +%s)
  elif [ -n "$applied" ] && [ "$now_checks" -gt "$checks" ]; then
    break
  fi
  passes=$now_passes checks=$now_checks
  now_applied=$(int "$(metric 'perspectivegraph_normalize_events_total{result="ok"}')")
  [ "$((now_applied - before_applied))" -lt "$load" ] || applied=1
  [ "$(($(date +%s) - t0))" -lt "$WAIT" ] ||
    die "no full pass over the new graph after ${WAIT}s ($((passes - before_passes)) pass(es) since the load). A bigger graph or a longer ANALYZER_INTERVAL needs more: WAIT=$((WAIT * 3)) make scale-test. The backend's log says what it is doing."
  sleep 3
  read_metrics
done

since="the load" ready="$((t1 - t0)) s wall" note=""
if [ "$passes" -eq "$before_passes" ]; then
  # The same load a second time writes nothing, so there is no pass to time but the earlier ones.
  before_pass_sum=0 before_pass_cnt=0 before_pf_sum=0 before_pf_cnt=0
  since="the backend started" ready="n/a"
  note="  The graph had this load already, so the engine ran no new pass. The times are those of
  every pass since the backend started: right when it started with this graph. If it did not,
  restart it and run this again."
fi

nodes=$(int "$(metric perspectivegraph_analyzer_graph_nodes)")
edges=$(int "$(metric perspectivegraph_analyzer_graph_edges)")
paths=$(int "$(metric perspectivegraph_analyzer_critical_paths)")
pass_dsum=$(awk -v a="$(metric perspectivegraph_analyzer_pass_seconds_sum)" -v b="$before_pass_sum" 'BEGIN{printf "%.3f", a-b}')
pass_dcnt=$(awk -v a="$(metric perspectivegraph_analyzer_pass_seconds_count)" -v b="$before_pass_cnt" 'BEGIN{printf "%.0f", a-b}')
pf_dsum=$(awk -v a="$(metric perspectivegraph_analyzer_pathfind_seconds_sum)" -v b="$before_pf_sum" 'BEGIN{printf "%.3f", a-b}')
pf_dcnt=$(awk -v a="$(metric perspectivegraph_analyzer_pathfind_seconds_count)" -v b="$before_pf_cnt" 'BEGIN{printf "%.0f", a-b}')

cat <<EOF

  -- scale result --------------------------------
  graph:            $nodes nodes, $edges edges
  critical paths:   $paths
  avg pass time:    $(avg "$pass_dsum" "$pass_dcnt")   (over $pass_dcnt passes since $since)
  avg pathfind:     $(avg "$pf_dsum" "$pf_dcnt")
  ingest -> ready:  $ready
  knobs:            ANALYZER_WORKERS=${ANALYZER_WORKERS:-auto}  ANALYZER_INCREMENTAL=${ANALYZER_INCREMENTAL:-false}
  ------------------------------------------------
EOF
[ -z "$note" ] || printf '%s\n' "$note"
