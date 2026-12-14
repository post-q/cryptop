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
# PerSourcePenalties=no matters: the generator's ssh logins fail auth on
# purpose (empty password), and sshd 9.8+ would penalize the source IP
# for those, refusing ~all later rounds' connections with
# "Not allowed at this time" before the banner — most recorded SSH
# sessions would come out one-sided and zeek could never pair their
# KEXINITs on replay.
/usr/sbin/sshd -o MaxStartups=200:30:400 -o PerSourceMaxStartups=200 \
  -o PerSourcePenalties=no -o LoginGraceTime=60 -e >/out/sshd.log 2>&1 &

if [ ! -s /out/bench.pcap ]; then
  # The veth TSO/GSO-aggregates large TLS records into 64 KB
  # super-packets; tcpdump records them oversized and tcpreplay then
  # fails them with "Message too long" (or truncates them away), so
  # zeek never sees complete handshakes and every record comes back
  # unclassified. Record real MTU-sized frames instead. The disable
  # needs CAP_NET_ADMIN — bench.sh must run this container with it.
  ethtool -K eth0 tso off gso off gro off 2>/dev/null
  if ethtool -k eth0 2>/dev/null | grep -q 'tcp-segmentation-offload: on'; then
    echo "ERROR: cannot disable TCP offloads (container needs CAP_NET_ADMIN); the recorded pcap would be corrupt" >&2
    exit 1
  fi
  tcpdump -i eth0 -w /out/bench.pcap 'tcp' >/dev/null 2>&1 &
  TPD=$!
  while [ ! -f /out/record-done ]; do sleep 1; done
  kill $TPD 2>/dev/null
  sleep 1
  echo "bench.pcap: $(tcpdump -nn -r /out/bench.pcap 2>/dev/null | wc -l) packets"
fi
sleep infinity
