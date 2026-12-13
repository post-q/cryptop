#!/bin/sh
# Bench rig, cryptop side: runs cryptop inside cpt-srv's network namespace
# (--network container:cpt-srv) so it captures on the same eth0 the traffic
# lands on, through the production af_packet path (CRYPTOPI_DEBUG unset).
# The stats feature prints one `stats up=… records=… dropped=…` stderr line
# per poll tick → /out/stats.txt (the pty capture keeps stderr out of the
# screen stream).
set -u
export CRYPTOPI_STATS=1
# Report mode is opt-in for the bench: the host sets CRYPTOPI_REPORT=1
# on `docker run` (see bench.sh), and the env inherits into this
# command. Chunks then land in the mounted /out; without it nothing is
# persisted (normal bench behaviour).
export CRYPTOPI_REPORT_DIR=/out/report
# script sizes its pty from the controlling tty; set one (see drive.sh).
stty rows 40 cols 140 2>/dev/null || true
script -qec "timeout --foreground $((BENCH_SECS + ${BENCH_WARMUP:-25} + 10)) \
  cryptop -c eth0 2>/out/stats.txt" /out/raw.txt >/dev/null 2>&1
