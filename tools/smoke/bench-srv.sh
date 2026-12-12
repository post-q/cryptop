#!/bin/sh
# Bench rig, server side (container cpt-srv): TLS 1.3 + TLS 1.2 + SSH
# servers, and during the record phase a tcpdump writing /out/bench.pcap.
# The record phase ends when the host touches /out/record-done; the
# container then sleeps (stays up as cryptop's netns host and traffic
# target) until the host stops it.
set -u
cd /out

openssl req -x509 -newkey rsa:2048 -keyout server.pem -out server.pem \
  -days 2 -nodes -subj '/CN=bench.local' >/dev/null 2>&1
mkdir -p /root/.ssh
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519 -C bench >/dev/null 2>&1
cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys

openssl s_server -accept 4433 -www -quiet -cert server.pem -key server.pem >/dev/null 2>&1 &
openssl s_server -accept 4434 -www -quiet -tls1_2 -cert server.pem -key server.pem >/dev/null 2>&1 &
/usr/sbin/sshd -e >/dev/null 2>&1 &

if [ ! -s /out/bench.pcap ]; then
  tcpdump -i eth0 -w /out/bench.pcap 'tcp' >/dev/null 2>&1 &
  TPD=$!
  while [ ! -f /out/record-done ]; do sleep 1; done
  kill $TPD 2>/dev/null
  sleep 1
  echo "bench.pcap: $(tcpdump -nn -r /out/bench.pcap 2>/dev/null | wc -l) packets"
fi
sleep infinity
