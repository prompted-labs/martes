# martes engine image (plan S-10; design T-2, T-7, T-8; SEC-R4-01, SEC-R4-04, SEC-R4-09).
#
# - Build: from martes/, `docker build -f deploy/engine/Dockerfile -t martes-engine:m0 .`; the
#   context is filtered by Dockerfile.dockerignore
#   beside this file: no tests, no env files, no deploy/ except uv-requirements.txt.
# - Dependencies come from uv.lock only (`uv sync --frozen`, hashes verified). uv and the build
#   backend (hatchling and its dependencies) are installed from uv-requirements.txt and
#   build-requirements.txt under --require-hashes and stay in the build stage.
# - The base image is pinned by tag AND digest (S-01 item 2; RH/gatedr/S-10/image_pins.md).
# - martes/evals/ is part of the image (plan A4, NQ-3, S-51); martes/tests/ is not.
# - Reproducible: every input is pinned or hash-verified, and the file holds no ARG, timestamp,
#   URL fetch or unpinned download. An unchanged build context rebuilds to the same layers.
#   The build entry builds with --provenance=false --sbom=false, because an attestation is a
#   per-build manifest that changes the image id of an otherwise identical rebuild.
# - The final image runs as a non-root user and starts every command under C-23's fd filter
#   (SEC-R4-04 (a); amendment 2: the filter admits martes.log/1 and martes.result/1 lines).

FROM python:3.12.15-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv

COPY deploy/engine/uv-requirements.txt deploy/engine/build-requirements.txt /tmp/
RUN pip install --only-binary=:all: --require-hashes -r /tmp/uv-requirements.txt \
 && pip install --only-binary=:all: --require-hashes -r /tmp/build-requirements.txt

WORKDIR /build
COPY pyproject.toml uv.lock ./
COPY src ./src

# 1. The locked dependencies, into the runtime venv (uv verifies the uv.lock hashes).
RUN uv sync --frozen --no-dev --no-install-project --python /usr/local/bin/python
# 2. martes itself, built by the hash-installed hatchling with build isolation OFF, so nothing is
#    resolved from the index at build time (S28-03). Build tools stay in this stage's system
#    Python; only the finished wheel goes into the runtime venv.
RUN pip wheel --no-deps --no-build-isolation --wheel-dir /wheels . \
 && uv pip install --no-deps --python /opt/venv/bin/python /wheels/martes-*.whl


FROM python:3.12.15-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS engine

LABEL org.opencontainers.image.title="martes-engine" \
      org.opencontainers.image.description="martes M0 engine: runs every command under the fd filter"

# Non-root user. /var/lib/martes is the mount point of the `martes-data` volume (the site key
# deployment.data_dir points inside it); /etc/martes holds the read-only site layer mount.
# /spool/admit and /spool/out are the parser lane's two volume mount points (design §B.7): a
# fresh named volume is root-owned, so both images pre-create and own the directories at uid
# 10001 and Docker copies that ownership up. The parser image does the same.
RUN groupadd --system --gid 10001 martes \
 && useradd --system --uid 10001 --gid 10001 --home-dir /home/martes --no-create-home \
        --shell /usr/sbin/nologin martes \
 && install -d -m 0700 -o 10001 -g 10001 /home/martes /var/lib/martes /spool/admit /spool/out \
 && install -d -m 0755 -o root -g root /etc/martes

COPY --from=build /opt/venv /opt/venv

# The eval sets behind `martes eval` (design C-26; plan A4, NQ-3): request-only texts that
# security has reviewed, under martes/evals/. Owned by root, and read-only at run time (the root
# filesystem is read-only). The context is filtered by Dockerfile.dockerignore: no martes/tests/,
# and no env or key files.
COPY evals /opt/martes/evals

ENV PATH=/opt/venv/bin:$PATH \
    HOME=/home/martes \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
WORKDIR /home/martes

# Everything the container runs goes through the fd filter: fd 1 and fd 2 pass only valid
# martes.log/1 and martes.result/1 lines and carry no registered secret.
ENTRYPOINT ["python", "-m", "martes.obs.fdfilter", "--"]
CMD ["python", "-m", "martes.cli", "help"]
