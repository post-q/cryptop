# cryptop

Passive monitoring of cryptographic usage in network traffic.

## Interactive monitoring

An htop-like TUI for observing cryptography negotiated in TLS and SSH
connections, grouped by source and destination. Table rows are sorted by
most recent activity, with a distribution bar over the observed
key-exchange configurations; `f` filters, `b` masks destination names,
`Space` shows the full values of the selected row.

<img width="1178" height="1000" alt="fast" src="https://github.com/user-attachments/assets/e6813e98-765b-4817-a026-6ce6c332a2e4" />

## Cryptographic observability at scale

Report mode collects cryptographic usage statistics over time, including
the adoption of post-quantum key exchange. Each domain's key-exchange
class, first and last seen, and connection counts are stored as
append-only Parquet chunks, so the record accumulates across runs and can
be folded and analyzed with Spark, DuckDB or pandas.

<img width="1006" height="576" alt="cut" src="https://github.com/user-attachments/assets/baebc241-c1da-43e1-b2da-7365df3c7a18" />

## Performance

Report mode sustained 732 records/s (~44,000 records/min) during a
60-second benchmark of the full capture pipeline on an Intel Core
i7-8565U. That machine's result, not a general limit. The methodology and
hardware details are in `tools/smoke/README.md`.

## Getting started

Download a release tarball from
[GitHub releases](https://github.com/post-q/cryptop/releases), or build
from source — the vendored Zeek tree is a git submodule, and the embedded
build needs a C/C++ toolchain, CMake, flex, bison, and libpcap and OpenSSL
development headers:

```sh
git clone --recurse-submodules https://github.com/post-q/cryptop
cd cryptop
cargo build --release --features embedded-zeek
```

Live capture needs raw socket access: run as root or grant `CAP_NET_RAW`.

Interactive monitoring, capturing on an interface (default: first
non-loopback):

```sh
sudo cryptop -c wlp0s20f3
```

Tail a Zeek JSON log instead of capturing:

```sh
cryptop -l /opt/zeek/logs/current/ssl.log
```

Enable report mode in either mode; `-d` overrides the storage directory
(default `~/.local/state/cryptop/pq-audit`):

```sh
sudo cryptop -c wlp0s20f3 --report
cryptop -l /opt/zeek/logs/current/ssl.log --report -d /data/pq-audit
```

Other options: `-i <secs>` refresh interval (default 5). Keys: `↑↓`
move, `PgUp`/`PgDn` page, `Home`/`End` jump, `Space` detail, `f` filter,
`b` mask, `q` quit.

## License

cryptop is licensed under the European Union Public Licence,
Version 1.2 (EUPL-1.2).

### Third-party software

cryptop uses network telemetry provided by [Zeek](https://zeek.org/),
an independent open-source project licensed under the
[BSD 3-Clause License](https://github.com/zeek/zeek/blob/master/COPYING).

The embedded build compiles SQLite, which is in the
[public domain](https://www.sqlite.org/copyright.html).
