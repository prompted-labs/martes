# martes derived Qdrant image (plan S18; design §B.9.1; O-IO-1, Q-5).
#
# Why a derived image: the `martes-qdrant` named volume is root-owned when Docker first creates
# it, while the service runs as 10001:10001 with a read-only root filesystem. This image
# pre-creates /qdrant/storage and /qdrant/snapshots at that uid/gid, so Docker copies the
# ownership into a fresh named volume and no root init step or run-time chmod is needed. The
# 256 MiB tmpfs storage mount M0 used is gone; the snapshots directory stays a tmpfs in compose.
#
# Build (from martes/, the parent of deploy/):
#   docker build -f deploy/qdrant/Dockerfile -t martes-qdrant:m0 .
# The base is pinned by tag AND digest (S-01 item 2; RH/gatedr/S-10/image_pins.md): it is the
# compose pin, moved here verbatim. No floating tag, no `latest`. The build holds no ARG, URL
# fetch or unpinned download, and copies nothing from the context.
#
# The one unverified assumption, stated: that the build may create and own these paths. `USER
# root` makes the RUN independent of the base image's default user; the final user is
# 10001:10001. If a future base refuses the ownership change, the design's fallback is a
# rebuildable store (round 2 §C.3), not a root init step.

FROM qdrant/qdrant:v1.20.1@sha256:d18c8e5061be3eaea2f53fbee1f0bf0382dc59cbb9b7112e41ffcc937ec14220

LABEL org.opencontainers.image.title="martes-qdrant" \
      org.opencontainers.image.description="martes derived Qdrant: volume mount points owned by 10001"

# Pre-own both mount points at the runtime uid/gid. Storage is private (0700); the snapshots
# tmpfs is pre-owned for the same reason.
USER root
RUN mkdir -p /qdrant/storage /qdrant/snapshots \
 && chown -R 10001:10001 /qdrant/storage /qdrant/snapshots \
 && chmod 0700 /qdrant/storage /qdrant/snapshots

USER 10001:10001
