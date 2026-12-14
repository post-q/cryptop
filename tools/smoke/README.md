# tools/smoke

Docker rigs that exercise cryptop's embedded Zeek. Both scripts build the
rig image `cryptop-smoke:latest` on first use and need nothing but docker —
no sudo, no NET_ADMIN (the containers only need NET_RAW).

## Prerequisites

A binary built with the prebuilt Zeek bundle (the fast local recipe —
see `skill://cryptop-prebuilt-zeek-bundle` if it is missing):

```sh
CRYPTOPI_ZEEK_PREBUILT=/tmp/zeek-prebuilt cargo build --features embedded-zeek
```

## Smoke test: `run.sh`

Drives cryptop on loopback inside one container: real TLS 1.3 + TLS 1.2
handshakes (openssl s_server) and SSH logins (sshd), then captures the
terminal stream so the UI and the ingested records can be inspected
without a real TTY.

```sh
tools/smoke/run.sh
# custom binary:
CRYPTOP_BIN=target/release/cryptop tools/smoke/run.sh
```

Output lands in `/tmp/cpt-smoke-*/`:

- `captured.txt` — ANSI-stripped terminal stream (grep this to verify
  the table and notices),
- `logs/ssl.log`, `logs/ssh.log` — what embedded Zeek wrote,
- `stats.txt` — stderr (build errors and hook traces land here).

## Throughput bench: `bench.sh`

Measures how many ssl records per second the full pipeline
(replayed traffic → zeek → shim queue → cryptop ingest) sustains.

```sh
tools/smoke/bench.sh [pps] [secs]        # defaults: 2000 60
CRYPTOP_BIN=target/release/cryptop tools/smoke/bench.sh 50000 30
```

`CRYPTOPI_REPORT=1` on the host runs the same bench with the audit store
enabled (report panel, chunk persistence into `<work>/report`); chunks
only appear once ≥100k dirty domains or 5 min have passed, so short
runs show `chunks this run 0` by design.

Shape (three containers on a throwaway bridge):

- `cpt-srv` — TLS/SSH servers; records real handshakes into `bench.pcap`
  once (the pcap is cached in the work dir, later runs replay it), then
  stays up as the traffic target and as cryptop's netns host.
- `cpt-cpt` — cryptop with the `stats` feature, sharing `cpt-srv`'s
  network namespace so `-c eth0` captures the production af_packet path;
  `CRYPTOPI_STATS=1` writes one `stats up=… records=… dropped=…` line per
  5 s tick to stderr → `stats.txt`.
- `cpt-gen` — bursts real handshakes during the record phase, then
  replays the pcap at `pps`. Replay maps both sides of every recorded
  flow onto a dead IP (tcpreplay-edit `--srcipmap/--dstipmap`, bridge
  pinned to 172.21.0.0/16) so replayed sessions never touch the live
  servers and zeek sees complete bidirectional handshakes.
  `BENCH_REPLAY=tcpreplay` runs a cached, non-editing replay instead —
  an emission-rate probe, not a quality measurement.

The bench binary must be built with `--features stats` (implies
embedded-zeek):

```sh
CRYPTOPI_ZEEK_PREBUILT=/tmp/zeek-prebuilt cargo build --release --features stats
```

The summary line averages over the replay window only (zeek's scriptland
init makes the first ~25 s sparse; `BENCH_WARMUP` covers that):

```
load: 50000 pps | ticks: 6 | records: 27154 | 1087 rec/s avg | 1087 rec/s peak | dropped: 0
```

Debug-build-only artifacts are cleaned up on exit; the work dir
(`/tmp/cpt-bench-*`) is kept for post-mortems and contains
`bench.pcap`, `stats.txt` and `raw.txt` (the pty capture).

### Interpreting the numbers

- The pipeline saturates at zeek's single-threaded analysis rate:
  ~730 rec/s sustained (peak ~970) on the reference machine at 20k pps,
  2 drops in a 60 s run. The rig keeps offering ~1000 conn/s (full
  TLS 1.3/1.2 + SSH handshakes at 20k pps); zeek absorbs ~75%.
- The feed is quality-checked: every recorded SSH session contains both
  sides (sshd runs with `PerSourcePenalties=no` — its default refusal
  of connections after auth failures would otherwise leave most
  sessions one-sided in the pcap), so replayed SSH records classify
  with their key exchange and the report's `other` bucket stays empty.
- `dropped` counts shim-queue overflows. Constant small values at very
  high load are burst artifacts; anything growing per tick means
  cryptop is not draining fast enough.

## Troubleshooting

- `error: live capture requires building with --features embedded-zeek`
  → the mounted binary was built without the feature; rebuild with
  `--features embedded-zeek` (or `--features stats` for the bench).
- `no zeek-install dir found` → build once with the prebuilt bundle
  first; the script mounts the newest `zeek-install` produced by the
  build script.
- `Cannot open network namespace` / netns errors → these come from old
  single-container attempts; current scripts do not use netns tricks
  inside containers. Remove stale containers (`docker ps -a | grep cpt`).
- Stale rig containers from a killed run hold the bridge or the work
  dir: `docker rm -f cpt-srv cpt-cpt cpt-gen`.
