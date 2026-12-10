#!/bin/sh
# Builds (if needed) and runs the smoke rig against a freshly built
# debug binary. Usage:
#   tools/smoke/run.sh            # use target/debug/cryptop
# Requires: docker, a debug build with --features embedded-zeek.
# No sudo needed (the container has NET_RAW).
set -eu
cd "$(dirname "$0")/../.."
BIN=${CRYPTOP_BIN:-target/debug/cryptop}
[ -x "$BIN" ] || { echo "missing $BIN — build with: cargo build --features embedded-zeek" >&2; exit 1; }

# The baked default Zeek scripts dir is the absolute install path from
# the build; locate it via the newest build hash present.
ZEEK_INSTALL=$({ ls -dt target/debug/build/cryptotop-*/out/zeek-install 2>/dev/null || true; ls -dt ${CRYPTOP_TARGET_DIR:-/tmp}/cryptop-target/debug/build/cryptotop-*/out/zeek-install 2>/dev/null || true; } | head -1)
[ -n "$ZEEK_INSTALL" ] || { echo "no zeek-install dir found" >&2; exit 1; }

docker image inspect cryptop-smoke:latest >/dev/null 2>&1 \
  || docker build --load -t cryptop-smoke:latest tools/smoke

WORK=$(mktemp -d /tmp/cpt-smoke-XXXX)
cp tools/smoke/drive.sh "$WORK/drive.sh"
docker run --rm --cap-add NET_RAW \
  -v "$PWD/$BIN:/usr/local/bin/cryptop:ro" \
  -v "$PWD/$ZEEK_INSTALL:$PWD/$ZEEK_INSTALL:ro" \
  -v "$WORK:/out" \
  cryptop-smoke:latest /out/drive.sh >/dev/null 2>&1 || true

echo "=== status line ==="
grep -m1 'cryptop │' "$WORK/captured.txt" || echo "(no status line — capture failed)"
echo "=== hook paths seen ==="
grep -o 'path=[a-z0-9_]*' "$WORK/captured.txt" | sort | uniq -c | sort -rn
echo "=== artifacts kept in: $WORK ==="
ls "$WORK"
