#!/bin/sh
# Bench rig, generator, record phase (net cpt-bench): bursts real TLS 1.3,
# TLS 1.2 and SSH handshakes against cpt-srv while the server's tcpdump
# writes them into /out/bench.pcap. Only the handshake jobs are waited on
# (s_server/sshd/tcpdump are daemons; a bare `wait` never returns).
set -u
r=0
while [ "$r" -lt 20 ]; do
  PIDS=""
  for k in $(seq 1 20); do
    curl -sk -m 3 https://cpt-srv:4433/ -o /dev/null &
    PIDS="$PIDS $!"
    curl -sk -m 3 --tlsv1.2 https://cpt-srv:4434/ -o /dev/null &
    PIDS="$PIDS $!"
    sshpass -p '' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      root@cpt-srv true >/dev/null 2>&1 &
    PIDS="$PIDS $!"
  done
  wait $PIDS
  r=$((r + 1))
done
