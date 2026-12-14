#!/bin/sh
# Demo traffic worker (runs inside a demo compose actor). Opens repeated
# TLS handshakes with rotating SNI names so cryptop's table and the
# report panel fill with many domains at a visible rate.
#
# Usage: demo-worker.sh <role> <workers> <server_ip> <port>
#   role=web    TLS 1.3, worker-specific --curves groups: default
#               (X25519MLKEM768 hybrid), X25519, X448, P-256
#   role=legacy TLS 1.2 only
#   role=explore TLS 1.3 to a fresh synthetic SNI per connection, so
#               Known domains (all time) keeps climbing forever
# Names rotate through /usr/share/demo/names.txt, offset per worker;
# explore ignores the list.
set -u

ROLE=$1; WORKERS=$2; IP=$3; PORT=$4
NAMES=/usr/share/demo/names.txt
TOTAL=$(wc -l < "$NAMES")

worker() {
    w=$1
    i=$w
    while :; do
        # Group per connection (dash has no $RANDOM): default groups
        # (X25519MLKEM768 hybrid) twice as likely as any single
        # classical group, so the hybrid share stays visible.
        case $ROLE in
            explore)
                G=""
                ;;
            web)
                case $(shuf -i 0-5 -n 1) in
                    0 | 1) G="" ;;
                    2) G="--curves X25519" ;;
                    3) G="--curves X448" ;;
                    4) G="--curves P-256" ;;
                    5) G="--curves P-384" ;;
                esac
                ;;
            legacy)
                G="--tls-max 1.2"
                ;;
        esac
        if [ "$ROLE" = explore ]; then
            n=$(printf 'd%s-%s-%s.example.internal' "$(date +%s)" "$w" "$i")
            PAUSE=0.5
        else
            n=$(sed -n "$((i % TOTAL + 1))p" "$NAMES")
            PAUSE=0.05
        fi
        curl -sk -m 6 $G --resolve "$n:$PORT:$IP" "https://$n:$PORT/" -o /dev/null 2>/dev/null
        i=$((i + WORKERS))
        sleep "$PAUSE"
    done
}

w=1
while [ "$w" -le "$WORKERS" ]; do
    worker "$w" &
    w=$((w + 1))
done
wait
