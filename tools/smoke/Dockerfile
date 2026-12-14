# Smoke-test rig for cryptop's embedded Zeek capture (feature `embedded-zeek`).
#
# The debug binary is mounted in at /usr/local/bin/cryptop and the built
# Zeek install tree at its absolute OUT_DIR path (see run.sh). This image
# only provides the runtime environment:
#   - glibc >= 2.39 (the binary's requirement; trixie has 2.41)
#   - capture/traffic tools: curl, openssl, openssh (server + client, sshpass)
#   - every shared lib the binary needs, all from apt (verified via ldd)
#
# Rebuild only when the apt set changes; otherwise the image is reused.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      curl \
      openssl \
      libpcap0.8 \
      libssl3t64 \
      openssh-server \
      openssh-client \
      sshpass \
      tcpreplay \
      tcpdump \
      iproute2 \
      ethtool \
      libmaxminddb0 \
      libdbus-1-3 \
      libibverbs1 \
      libnl-3-200 \
      libnl-genl-3-200 \
      libnl-route-3-200 \
      librdmacm1 \
 && rm -rf /var/lib/apt/lists/*


# openssh-server needs its privilege-separation dir and host keys.
RUN mkdir -p /run/sshd && ssh-keygen -A

# Demo compose actors: parallel TLS traffic worker + rotating SNI names.
COPY demo-worker.sh /usr/local/bin/demo-worker.sh
COPY demo-names.txt /usr/share/demo/names.txt

WORKDIR /out
