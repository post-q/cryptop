# Builds the vendored Zeek static library and delivers the prebuilt bundle
# (specs/prebuilt-zeek-ci.md): /opt/zeek-prebuilt/build with the build tree's
# static archives and /opt/zeek-prebuilt/zeek-install with headers plus the
# base .zeek scripts tree. The final image carries only the bundle; the whole
# toolchain stays in the discarded builder stage.
#
# Cmake flags come verbatim from tools/zeek-cmake.defs — the same source
# build.rs consumes — so the bundle cannot drift from a fallback source
# build. Keep the procedure in sync with build.rs: apply the USE_SQLITE
# genex patch (configure-time exclusion of zeek's sqlite amalgamation;
# broken upstream), configure, build, install, then strip broker's
# sqlite3.c.o (duplicate SQLite symbols; the consumer's amalgamation
# wins). Build context is the repository root (see .dockerignore).
# ubuntu:24.04 is the leanest glibc base that carries the full toolchain via
# apt; the install layer is cached between runs (cache-from/to: type=gha) and
# only rebuilds when the base digest moves or the cache is evicted.
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake flex bison libfl-dev libpcap-dev libssl-dev \
    zlib1g-dev libmaxminddb-dev python3 patch \
    && rm -rf /var/lib/apt/lists/*
COPY tools/zeek-cmake.defs /src/tools/zeek-cmake.defs
COPY patches/zeek/0001-fix-USE_SQLITE-genex.patch /src/patches/zeek/0001-fix-USE_SQLITE-genex.patch
COPY vendor/zeek/ /src/vendor/zeek/
# No git in the build context: zeek's cmake runs the sanctioned tarball flow
# (ci/collect-repo-info.py falls back to repo-info.json). The JSON is only
# baked into the zeek_build_info string; version comes from the real VERSION
# file. Do not set --only-git.
WORKDIR /src
RUN printf '{"name": "zeek", "version": "%s", "source": "repo-info.json", "commit": "", "describe": "", "dirty": false, "branch": "", "submodules": []}' \
      "$(tr -d '[:space:]' < vendor/zeek/VERSION)" > vendor/zeek/repo-info.json
RUN patch -d vendor/zeek -p1 -i /src/patches/zeek/0001-fix-USE_SQLITE-genex.patch \
    && cmake vendor/zeek -B build \
      $(sed '/^[[:space:]]*#/d;/^[[:space:]]*$/d;s/^/-D/' tools/zeek-cmake.defs) \
      -DCMAKE_INSTALL_PREFIX=/opt/zeek-prebuilt/zeek-install \
    && cmake --build build -j"$(nproc)" \
    && cmake --install build \
    && ar d "$(find build -name libbroker.a | head -1)" sqlite3.c.o
# Only the archives matter; relative layout preserved for the archive walk.
# Zeek links libpcap/libmaxminddb dynamically, so their symbols stay
# unresolved inside libzeek_lib.a and every consumer would need the dev
# packages at link time. Copying static archives into build/ makes the
# bundle self-contained: build.rs' archive walk picks them up into the
# linker group and skips the matching dylib flags (specs/prebuilt-zeek-ci.md).
#
# libmaxminddb.a (Debian) needs nothing beyond libc. The distro libpcap.a
# cannot be used as-is: its dbus/rdma/systemd objects drag in libdbus,
# libibverbs, libnl-route and libsystemd — the distro's build features, not
# capture features cryptop uses. So a minimal libpcap (same 1.10.4 as the
# builder's libpcap0.8) is compiled with those transports disabled; only
# libc remains in its contract.
RUN git clone -q --depth 1 --branch libpcap-1.10.4 \
      https://github.com/the-tcpdump-group/libpcap /src/libpcap \
    && cd /src/libpcap \
    && ./configure --disable-dbus --disable-rdma --without-libnl --disable-shared >/dev/null \
    && make -j"$(nproc)" >/dev/null \
    && mkdir -p /opt/zeek-prebuilt/build \
    && find build -name '*.a' -exec cp --parents '{}' /opt/zeek-prebuilt/ ';' \
    && cp /src/libpcap/libpcap.a /usr/lib/x86_64-linux-gnu/libmaxminddb.a /opt/zeek-prebuilt/build/

# The published image is never executed: Pipeline B extracts /opt/zeek-prebuilt
# via docker create + docker cp. No base image is needed, so the bundle ships
# bare — about 78 MB less per pull.
FROM scratch
COPY --from=build /opt/zeek-prebuilt /opt/zeek-prebuilt
