# Changelog
## 0.8.2 - 2026-12-15

### Bug Fixes
- Tolerate absent sqlite3.c.o in BSD ar strip

### Miscellaneous Tasks
- Release cryptotop version 0.8.2

## 0.8.1 - 2026-12-14

### Bug Fixes
- Ship the SQLite amalgamation instead of requiring vendor/zeek

### Miscellaneous Tasks
- Release cryptotop version 0.8.1

### Other
- Vendor the SQLite 3.51.x amalgamation in third_party/

## 0.8.0 - 2026-12-14

### Bug Fixes
- One shared sqlite amalgamation; exclude zeek's copy at configure
- Flush pending first sights at exit
- Check out vendor/zeek submodule for the clippy job
- Make embedded zeek stop wake the poll via eventfd
- Deliver complete bidirectional handshakes in bench rig

### Documentation
- Add license section
- Run modes and audit state for the end user
- Update README.md
- Change desc
- Update README.md
- Change desc
- Rewrite README around modes, performance and getting started

### Features
- Docker throughput bench for the embedded-Zeek path
- Pq audit persistence as parquet chunks with sqlite meta
- Sqlite metadata sidecar schema migration
- Report-mode hooks in bench tooling
- Five-actor compose demo rig with scaled TLS traffic
- Show the bare interface name in the header

### Miscellaneous Tasks
- Release cryptotop version 0.8.0

## 0.7.17 - 2026-12-12

### Bug Fixes
- Masking fakes raw IP destinations too

### Miscellaneous Tasks
- Release cryptotop version 0.7.16
- Release cryptotop version 0.7.17

### Other
- Gate crates.io publish on the GitHub release

## 0.7.15 - 2026-12-12

### Features
- SRC column with full-IP view for the selected row, htop-style text filter

### Miscellaneous Tasks
- Release cryptotop version 0.7.15

## 0.7.14 - 2026-12-12

### Bug Fixes
- Drop ssh geo-data load from the embedded site config

### Miscellaneous Tasks
- Release cryptotop version 0.7.14

## 0.7.13 - 2026-12-12

### Miscellaneous Tasks
- Release cryptotop version 0.7.13

### Styling
- Cargo fmt

## 0.7.12 - 2026-12-12

### Bug Fixes
- Embed the zeek scripts tree in the binary

### Miscellaneous Tasks
- Release cryptotop version 0.7.11
- Release cryptotop version 0.7.12

## 0.7.10 - 2026-12-12

### Bug Fixes
- Find the zeek install dir across cargo build-script layouts

### Miscellaneous Tasks
- Release cryptotop version 0.7.10

## 0.7.9 - 2026-12-12

### Bug Fixes
- Disable redis backend and kerberos analyzer in the zeek build

### Miscellaneous Tasks
- Release cryptotop version 0.7.9

## 0.7.8 - 2026-12-12

### Bug Fixes
- Drop zeekjs and pin mac link to openssl@3

### Miscellaneous Tasks
- Release cryptotop version 0.7.8

## 0.7.7 - 2026-12-12

### Bug Fixes
- Link the zeek bundle on Apple ld64

### Miscellaneous Tasks
- Release cryptotop version 0.7.7

## 0.7.6 - 2026-12-11

### Bug Fixes
- Build the zeek shim on macOS

### Miscellaneous Tasks
- Release cryptotop version 0.7.6

## 0.7.5 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.7.5

### Other
- Switch the zeek submodule URL to HTTPS

## 0.7.4 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.7.3
- Release cryptotop version 0.7.4

### Other
- Build macOS releases with embedded zeek via cached source builds

## 0.7.2 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.7.2

### Other
- Install libpcap-dev and libmaxminddb-dev for the release bundle link
- Make the zeek bundle self-contained for pcap and maxminddb

## 0.7.1 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.7.1

### Other
- Derive the bundle tag from the pinned submodule sha

## 0.7.0 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.7.0

### Other
- Build the linux-x86_64 binary with embedded Zeek

## 0.5.0 - 2026-12-11

### Miscellaneous Tasks
- Release cryptotop version 0.5.0

### Other
- Pass a command to docker create for the scratch bundle image
- Gate crates.io publish on a successful release build

## 0.4.0 - 2026-12-11

### Bug Fixes
- Install libmaxminddb-dev for the embedded-zeek link
- Re-arm SIGTERM/SIGINT handlers after zeek setup
- Parallelize embedded-zeek cmake and drop pybind11

### Features
- Aggregate ssh.log key exchanges alongside ssl

### Miscellaneous Tasks
- Route hook traces to a file outside the captured pty
- Release cryptotop version 0.4.0

### Other
- Install libfl-dev for spicy's FlexLexer.h
- Persist ccache across embedded-zeek builds
- Build a prebuilt Zeek bundle image once per submodule sha
- Link embedded zeek from the prebuilt bundle with source fallback
- Trigger the bundle build autonomously on master pushes
- Build the zeek bundle image in docker with shared cmake flags
- Lean bundle image final stage and cached apt layer
- Publish the zeek bundle as cryptop/deps/zeek

### Styling
- Satisfy clippy -D warnings in test targets
- Reformat committed sources with rustfmt

### Testing
- Add docker smoke rig for embedded capture

## 0.3.0 - 2026-12-10

### Documentation
- Update README.md
- Update readme
- Finish the embedded-zeek rename in the sensor module doc

### Features
- Mask domains with deterministic fake names
- Responsive detail modal, Space toggle, mouse click/double-click
- Embedded Zeek capture via FFI behind zeek-embed

### Miscellaneous Tasks
- Vendor Zeek at 98e0626d as a git submodule
- Release cryptotop version 0.3.0

### Other
- Fetch the vendored Zeek submodule over HTTPS on runners
- Use ccache for the vendored Zeek C++ compilation when available

### Refactoring
- Rename the feature to embedded-zeek and tidy the FFI layer

### Styling
- Cargo fmt

## 0.2.1 - 2026-12-09

### Documentation
- Desc fix

### Miscellaneous Tasks
- Crates.io description follows the README
- Release cryptotop version 0.2.1

## 0.2.0 - 2026-12-09

### Documentation
- README and gitignore
- Update README.md

### Features
- Cryptop TUI for TLS key exchanges from Zeek ssl.log

### Miscellaneous Tasks
- Publish as cryptotop (cryptop taken on crates.io)
- Release cryptotop version 0.2.0

<!-- generated by git-cliff -->
