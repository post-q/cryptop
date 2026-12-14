#!/bin/sh
# Demo: five-actor compose rig with cryptop as the intermediary observer
# (see compose.yaml for the topology). Generates the server certs,
# builds the rig image if needed, brings the stack up, verifies the
# route through the observer works, then attaches the TUI.
#
# Usage (report mode is the default — the audit panel plus a Parquet
# store under /tmp/cpt-demo-report on the host; chunks flush at exit):
#   tools/smoke/demo.sh            # cryptop -c eth0 --report
#   tools/smoke/demo.sh --table    # the aggregated table instead
#   CRYPTOP_BIN=target/release/cryptop tools/smoke/demo.sh
#
# Stopping cryptop (q or Ctrl+C) also tears the stack down.
set -eu
cd "$(dirname "$0")/../.."

BIN=${CRYPTOP_BIN:-target/release/cryptop}
[ -x "$BIN" ] || { echo "missing $BIN — build with: cargo build --features embedded-zeek (CRYPTOPI_ZEEK_PREBUILT=/tmp/zeek-prebuilt for the fast path)" >&2; exit 1; }
case $BIN in /*) MNT_BIN=$BIN ;; *) MNT_BIN=$PWD/$BIN ;; esac

ZEEK_INSTALL=$({ ls -dt target/release/build/cryptotop-*/out/zeek-install target/debug/build/cryptotop-*/out/zeek-install 2>/dev/null || true; } | head -1)
[ -n "$ZEEK_INSTALL" ] || { echo "no zeek-install dir found — build once with the prebuilt bundle first" >&2; exit 1; }
case $ZEEK_INSTALL in /*) MNT_ZEEK=$ZEEK_INSTALL ;; *) MNT_ZEEK=$PWD/$ZEEK_INSTALL ;; esac

CERTS=/tmp/cpt-demo-certs
mkdir -p "$CERTS"
[ -f "$CERTS/server-a.pem" ] || openssl req -x509 -newkey rsa:2048 -keyout "$CERTS/server-a.pem" -out "$CERTS/server-a.pem" -days 2 -nodes -subj /CN=server-a.internal 2>/dev/null
[ -f "$CERTS/server-b.pem" ] || openssl req -x509 -newkey rsa:2048 -keyout "$CERTS/server-b.pem" -out "$CERTS/server-b.pem" -days 2 -nodes -subj /CN=server-b.internal 2>/dev/null

export CRYPTOP_BIN=$MNT_BIN ZEEK_INSTALL=$MNT_ZEEK CERTS=$CERTS

docker image inspect cryptop-smoke:latest >/dev/null 2>&1 \
  || docker build --load -t cryptop-smoke:latest tools/smoke

COMPOSE="docker compose -f tools/smoke/compose.yaml"
$COMPOSE up -d

# The actors must reach each other through the observer; a failed probe
# here means the static routes or forwarding did not come up.
for i in 1 2 3 4 5 6 7 8 9 10; do
  if $COMPOSE exec -T cont1 curl -sk -m3 --resolve www.example.net:4433:172.28.1.20 https://www.example.net:4433/ -o /dev/null; then
    break
  fi
  [ "$i" = 10 ] && { echo "cont3 unreachable through the observer — check the routes and ip_forward" >&2; exit 1; }
  sleep 1
done

# Wait for the first handshakes so the TUI starts populated.
sleep 4

# Foreground TUI on the client-side leg (sees every cont1→cont3 and
# cont2→cont4 connection in both directions). With --report a final
# chunk flushes at exit (exit-flush path).
# docker exec, not compose exec: compose's client swallows Ctrl+C
# (signal relay is broken there), docker exec feeds the ^C byte through
# the pty so cryptop sees it as a key event and quits cleanly.
case ${1:-} in
  --report | "") ARGS="--report -d /out/report" ;;
  --table) ARGS="" ;;
  *) echo "usage: tools/smoke/demo.sh [--report|--table]" >&2; exit 1 ;;
esac
docker exec -it cpt-observer cryptop -c eth0 $ARGS
rc=$?
echo "cryptop exited (rc=$rc) — tearing down the stack"
$COMPOSE down
exit $rc
