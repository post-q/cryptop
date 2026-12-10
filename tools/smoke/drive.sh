#!/bin/sh
# Drives cryptop's embedded-zeek capture on loopback inside the rig
# container and captures the terminal stream for inspection.
#
# Traffic generated: TLS 1.3 + TLS 1.2 handshakes (openssl s_server on
# :4433) and SSH logins (sshd on :22). Output: /out/captured.txt (ANSI
# stripped terminal stream incl. CRYPTOPI_DEBUG hook traces) and the
# zeek log files the debug-mode default writer leaves in /out/logs.
#
# Everything below runs INSIDE the container (see run.sh).
set -u
cd /out

# Server identity used by both openssl s_server and sshd.
openssl req -x509 -newkey rsa:2048 -keyout /out/server.pem -out /out/server.pem \
  -days 2 -nodes -subj '/CN=smoke.local' >/dev/null 2>&1

# Passwordless root ssh over the local key.
mkdir -p /root/.ssh
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519 -C smoke >/dev/null 2>&1
cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys

# TLS servers: one TLS 1.3 (default) and one TLS 1.2 on a second port,
# so both protocol generations hit ssl.log (and x509.log for 1.2).
openssl s_server -accept 4433 -www -quiet -cert /out/server.pem -key /out/server.pem >/dev/null 2>&1 &
openssl s_server -accept 4434 -www -quiet -tls1_2 -cert /out/server.pem -key /out/server.pem >/dev/null 2>&1 &
/usr/sbin/sshd -e >/dev/null 2>&1 &
sleep 1

# cryptop under a pty; timeout ends it (its panic hook restores the tty).
# Debug mode: default iface source (needed for lo) + on-disk logs + hook traces.
CRYPTOPI_DEBUG=1
export CRYPTOPI_DEBUG
timeout 16 script -qec "cryptop -c lo" /out/raw.txt >/dev/null 2>&1 &
CRYPTOP_PID=$!

sleep 2
i=0
while [ "$i" -lt 5 ]; do
  curl -sk -m 3 https://127.0.0.1:4433/ -o /dev/null
  curl -sk -m 3 --tlsv1.2 https://127.0.0.1:4434/ -o /dev/null
  sshpass -p '' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    root@127.0.0.1 true >/dev/null 2>&1
  i=$((i + 1))
  sleep 0.4
done

wait "$CRYPTOP_PID"
# Strip ANSI escape sequences for greppable inspection.
sed -E 's/\x1b\[[0-9;?]*[a-zA-Z]//g' /out/raw.txt > /out/captured.txt
