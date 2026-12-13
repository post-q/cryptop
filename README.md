# cryptop

A TOP/HTOP/BTOP like Terminal User Interface (TUI), but focusing on observable cryptography.

Powered by Zeek, Cryptop passively monitors and visualizes cryptographic activity from network traffic.


<img width="1184" height="914" alt="image" src="https://github.com/user-attachments/assets/83da63c3-c183-4aed-9e35-0a6e0991d7c6" />


## Prereqs

You will need [`Zeek`](https://zeek.org/) for it to run.

Running Zeek:
```
IFACE=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')

sudo zeek -i "$IFACE" -C LogAscii::use_json=T
```

## Install

```sh
cargo install --path .
cryptop -l /opt/zeek/logs/current/ssl.log -i 2   # defaults: ./ssl.log, 5s; tails sibling ssh.log too
```

### Report mode

At capture scale the aggregated table is not the question; the PQ audit
is. `--report` replaces the table with counters and persists the audit
state as Apache Parquet chunks (Spark/DuckDB/pandas read the directory
directly):

```sh
cryptop -l ssl.log --report          # chunks under ~/.local/state/cryptop/pq-audit
cryptop -c eth0 --report -d /tmp/audit
CRYPTOPI_REPORT=1 cryptop -c eth0    # same via env (bench harness)
```

Storage happens only in `--report` mode. A chunk holds at most 100 000
events (first sight, class flip, throttled count refresh per domain),
flushed every 5 minutes with anything dirty; `--dir` overrides the
location. Existing chunks are replayed at startup (newest first, at
most 10 000 chunks).

## License

cryptop is licensed under the European Union Public Licence,
Version 1.2 (EUPL-1.2).

### Third-party software

cryptop uses network telemetry provided by [Zeek](https://zeek.org/),
an independent open-source project licensed under the
[BSD 3-Clause License](https://github.com/zeek/zeek/blob/master/COPYING).
