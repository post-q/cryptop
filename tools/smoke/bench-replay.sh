#!/bin/sh
# Bench rig, generator, replay phase (net cpt-bench): replays the recorded
# pcap into cpt-srv at BENCH_PPS packets/s with --unique-ip so every loop's
# flows are new to Zeek. Ends after BENCH_SECS (timeout).
set -u
echo "replaying at ${BENCH_PPS:-2000} pps for ${BENCH_SECS:-60}s …"
timeout "${BENCH_SECS:-60}" tcpreplay-edit --loop=0 -i eth0 --unique-ip \
  --mtu-trunc --pps="${BENCH_PPS:-2000}" /out/bench.pcap
echo "replay done (rc=$?)"
