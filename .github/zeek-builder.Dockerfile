# Builds the vendored Zeek static library and delivers the prebuilt bundle
# (specs/prebuilt-zeek-ci.md): /opt/zeek-prebuilt/build with the build tree's
# static archives and /opt/zeek-prebuilt/zeek-install with headers plus the
# base .zeek scripts tree. The final image carries only the bundle; the whole
# toolchain stays in the discarded builder stage.
#
# Cmake flags come verbatim from tools/zeek-cmake.defs — the same source
# build.rs consumes — so the bundle cannot drift from a fallback source
# build. Keep the procedure in sync with build.rs: configure, build, install,
# then strip broker's sqlite3.c.o (duplicate SQLite symbols; zeek's copy
# wins). Build context is the repository root (see .dockerignore).
# ubuntu:24.04 is the leanest glibc base that carries the full toolchain via
# apt; the install layer is cached between runs (cache-from/to: type=gha) and
# only rebuilds when the base digest moves or the cache is evicted.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake flex bison libfl-dev libpcap-dev libssl-dev \
    zlib1g-dev libmaxminddb-dev python3 \
    && rm -rf /var/lib/apt/lists/*
COPY tools/zeek-cmake.defs /src/tools/zeek-cmake.defs
COPY vendor/zeek/ /src/vendor/zeek/
# No git in the build context: zeek's cmake runs the sanctioned tarball flow
# (ci/collect-repo-info.py falls back to repo-info.json). The JSON is only
# baked into the zeek_build_info string; version comes from the real VERSION
# file. Do not set --only-git.
WORKDIR /src
RUN printf '{"name": "zeek", "version": "%s", "source": "repo-info.json", "commit": "", "describe": "", "dirty": false, "branch": "", "submodules": []}' \
      "$(tr -d '[:space:]' < vendor/zeek/VERSION)" > vendor/zeek/repo-info.json
RUN cmake vendor/zeek -B build \
      $(sed '/^[[:space:]]*#/d;/^[[:space:]]*$/d;s/^/-D/' tools/zeek-cmake.defs) \
      -DCMAKE_INSTALL_PREFIX=/opt/zeek-prebuilt/zeek-install \
    && cmake --build build -j"$(nproc)" \
    && cmake --install build \
    && ar d "$(find build -name libbroker.a | head -1)" sqlite3.c.o
# Only the archives matter; relative layout preserved for the archive walk.
RUN mkdir -p /opt/zeek-prebuilt/build \
    && find build -name '*.a' -exec cp --parents '{}' /opt/zeek-prebuilt/ ';'

# The published image is never executed: Pipeline B extracts /opt/zeek-prebuilt
# via docker create + docker cp. No base image is needed, so the bundle ships
# bare — about 78 MB less per pull.
FROM scratch
COPY --from=build /opt/zeek-prebuilt /opt/zeek-prebuilt
