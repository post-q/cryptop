#!/bin/sh
# Runs the embedded-Zeek ingest throughput bench. Usage:
#   tools/smoke/bench.sh [pps] [secs]    # defaults: 2000, 60
#
# Shape: a throwaway docker bridge with two containers.
#   cpt-srv: TLS+SSH servers; tcpdump records real handshakes once into
#            bench.pcap (per WORK dir).
#   cpt-cpt: cryptop (stats feature) sharing cpt-srv's netns, capturing
#            eth0 through the production af_packet path; CRYPTOPI_STATS
#            lines go to stats.txt.
#   cpt-gen: one burst of real handshakes (record phase, when the WORK dir
#            has no pcap yet), then a timed tcpreplay-edit at BENCH_PPS
#            that maps the recorded flows onto a dead IP so replayed
#            sessions never touch the live servers.
# Summary: records/s avg + peak and the dropped count from stats.txt.
#
# Requires: docker, and a binary built with
#   CRYPTOPI_ZEEK_PREBUILT=/tmp/zeek-prebuilt cargo build --features stats
# No sudo needed (NET_RAW suffices; no netns tricks inside the container).
set -eu
cd "$(dirname "$0")/../.."
BIN=${CRYPTOP_BIN:-target/debug/cryptop}
[ -x "$BIN" ] || { echo "missing $BIN — build with: cargo build --features stats" >&2; exit 1; }
PPS=${1:-2000}
SECS=${2:-60}
WARMUP=${BENCH_WARMUP:-25}

# Same locate-the-zeek-install dance as run.sh.
ZEEK_INSTALL=$({ ls -dt target/debug/build/cryptotop-*/out/zeek-install 2>/dev/null || true; ls -dt ${CRYPTOP_TARGET_DIR:-/tmp}/cryptop-target/debug/build/cryptotop-*/out/zeek-install 2>/dev/null || true; } | head -1)
[ -n "$ZEEK_INSTALL" ] || { echo "no zeek-install dir found" >&2; exit 1; }
case $BIN in /*) MNT_BIN=$BIN ;; *) MNT_BIN=$PWD/$BIN ;; esac
case $ZEEK_INSTALL in /*) MNT_ZEEK=$ZEEK_INSTALL ;; *) MNT_ZEEK=$PWD/$ZEEK_INSTALL ;; esac

docker image inspect cryptop-smoke:latest >/dev/null 2>&1 \
  || docker build --load -t cryptop-smoke:latest tools/smoke

WORK=$(mktemp -d /tmp/cpt-bench-XXXX)
for s in bench-srv.sh bench-gen.sh bench-replay.sh bench-cryptop.sh; do
  cp "tools/smoke/$s" "$WORK/$s"
done
trap 'docker rm -f cpt-srv cpt-cpt cpt-gen 2>/dev/null; docker network rm cpt-bench 2>/dev/null; echo work: $WORK' EXIT
# Pinned subnet: bench-replay.sh's tcpreplay-edit srcipmap/dstipmap rules
# map the recorded server IP (172.21.0.2) onto a dead IP during replay;
# the rules only match if the bridge actually hands out this subnet.
docker network create --subnet=172.21.0.0/16 cpt-bench >/dev/null

# Server container: hosts the servers, records bench.pcap once, then naps.
docker run -d --cap-add NET_ADMIN --name cpt-srv --net cpt-bench \
  -v "$WORK:/out" cryptop-smoke:latest /out/bench-srv.sh >/dev/null

# Record phase: burst real handshakes, then let the server finish the pcap.
if [ ! -s "$WORK/bench.pcap" ]; then
  echo "record phase: generating handshakes …"
  docker run --rm --cap-add NET_ADMIN --net cpt-bench -v "$WORK:/out" \
    cryptop-smoke:latest /out/bench-gen.sh >/dev/null
  docker exec cpt-srv touch /out/record-done
  i=0
  while [ ! -s "$WORK/bench.pcap" ] && [ "$i" -lt 15 ]; do sleep 1; i=$((i + 1)); done
  [ -s "$WORK/bench.pcap" ] || { echo "pcap recording failed" >&2; exit 1; }
  echo "bench.pcap ready: $(tcpdump -nn -r "$WORK/bench.pcap" 2>/dev/null | wc -l) packets"
fi

# cryptop shares the server's netns; captures eth0 during the replay.
docker run --rm -t --name cpt-cpt --network container:cpt-srv \
  -v "$WORK:/out" -v "$MNT_BIN:/usr/local/bin/cryptop:ro" \
  -v "$MNT_ZEEK:$MNT_ZEEK:ro" \
  -e BENCH_SECS=$SECS -e BENCH_WARMUP=$WARMUP \
  ${CRYPTOPI_REPORT:+-e CRYPTOPI_REPORT=1} \
  ${CRYPTOPI_TRACE:+-e CRYPTOPI_TRACE=1} \
  cryptop-smoke:latest /out/bench-cryptop.sh >/dev/null &
CPT=$!
sleep "$WARMUP"

# Replay phase: the generator shares cpt-srv's netns because raw
# AF_PACKET injection bypasses the bridge's netfilter (replayed
# server-direction frames would be dropped as conntrack INVALID
# otherwise).
echo "replay phase: $PPS pps for ${SECS}s …"
docker run --rm --name cpt-gen --network container:cpt-srv -v "$WORK:/out:ro" \
  -e BENCH_PPS=$PPS -e BENCH_SECS=$SECS \
  cryptop-smoke:latest /out/bench-replay.sh
wait $CPT || true

# Summary from the per-tick stats deltas.
# Only ticks inside the replay window count: stats tick every 5 s from
# cryptop start, replay runs BENCH_WARMUP..WARMUP+SECS (zeek's scriptland
# init makes the first replay ticks sparse; they are excluded).
awk -F'=' -v pps=$PPS -v lo=$WARMUP -v hi=$((WARMUP + SECS)) '/^stats/ {
    up = $2 + 0
    if (up >= lo && up <= hi && $3 > 0) {
      sum += $3; n++; if ($3 > max) max = $3
    }
    if ($4 > 0) drops += $4
  }
  END {
    if (n == 0) { print "no records ingested"; exit 1 }
    printf "load: %s pps | ticks: %d | records: %d | %.0f rec/s avg | %.0f rec/s peak | dropped: %d\n",
           pps, n, sum, sum / n / 5, max / 5, drops
  }' "$WORK/stats.txt"
