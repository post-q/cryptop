#!/bin/sh
# Bench rig, generator, replay phase (net cpt-bench): replays the recorded
# pcap into cpt-srv at BENCH_PPS packets/s. Ends after BENCH_SECS.
#
# Default: tcpreplay-edit maps both sides of every flow onto a dead IP
# (10.10.10.10) via --srcipmap/--dstipmap. Nothing answers on that IP, so
# only the coherent recorded stream (both directions) exists — no live
# SYN-ACKs from the real s_server/sshd to desync zeek's TCP reassembly.
# (The former --unique-ip rewrites only source IPs per loop, which split
# each flow's two directions into separate one-way streams and left zeek
# unable to pair client and server KEXINIT/capabilities: kex="" and
# cipher="" on every SSH record.)
#
# BENCH_REPLAY=tcpreplay: cached, non-editing replay of the original
# 172.21.0.x addresses — higher raw rate (no per-packet rewrite), but the
# client direction still hits the live daemons, so treat it as an
# emission-rate probe, not a quality measurement.
set -u
echo "replaying at ${BENCH_PPS:-2000} pps for ${BENCH_SECS:-60}s ..."
if [ "${BENCH_REPLAY:-}" = "tcpreplay" ]; then
  timeout "${BENCH_SECS:-60}" tcpreplay --loop=0 -i eth0 \
    --pps="${BENCH_PPS:-2000}" /out/bench.pcap
else
  timeout "${BENCH_SECS:-60}" tcpreplay-edit --loop=0 -i eth0 \
    --srcipmap=172.21.0.2/32:10.10.10.10/32 \
    --dstipmap=172.21.0.2/32:10.10.10.10/32 \
    --pps="${BENCH_PPS:-2000}" /out/bench.pcap
fi
echo "replay done (rc=$?)"
