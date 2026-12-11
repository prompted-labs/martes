# martes parser image (S06; design §B.2, §B.7; Q-17).
#
# Build: from martes/, `docker build -f deploy/parser/Dockerfile -t martes-parser:m0 .`; the
# context is filtered by Dockerfile.dockerignore beside this file (no tests, no other deploy
# files, no env files). compose.yaml has no `build:` section: the guarded build entry builds
# this image, and `run`/`up` can only start an image that is already present.
#
# The base image is pinned by tag AND digest, the same bookworm image the engine uses.
# Dependencies come from deploy/parser/requirements.txt under --require-hashes --only-binary.
# PyMuPDF is installed here and nowhere else: the engine image installs from uv.lock, which has
# no pymupdf entry, and NOTICE records the AGPL-3.0 obligation that attaches to this image.
# PyMuPDF is installed --no-deps on purpose: its metadata pulls the layout/ML extras
# (onnxruntime, numpy, pymupdf-layout, pymupdf4llm), which this worker does not use. Only the
# core document API is imported (pymupdf.open / Page.get_text / Page.get_pixmap).
#
# The final image runs as uid 10001, read-only root filesystem, no capabilities, no network
# (compose sets `network_mode: none`). Both spool mount points are created and owned here so a
# fresh named volume copies up 10001-owned (design §B.7); the engine image does the same.

FROM python:3.12.15-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70 AS parser

LABEL org.opencontainers.image.title="martes-parser" \
      org.opencontainers.image.description="martes PDF parser sidecar: PyMuPDF, no network"

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system --gid 10001 martes \
 && useradd --system --uid 10001 --gid 10001 --home-dir /home/martes --no-create-home \
        --shell /usr/sbin/nologin martes \
 && install -d -m 0700 -o 10001 -g 10001 /home/martes /spool/admit /spool/out

COPY deploy/parser/requirements.txt /tmp/requirements.txt
RUN pip install --only-binary=:all: --require-hashes --no-deps -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

# The worker imports only martes.parse, martes.contracts and martes.registry (pydantic), so the
# source tree is copied rather than installed as a wheel: no build backend and no engine
# dependency enters this image.
COPY src /opt/martes/src

ENV PYTHONPATH=/opt/martes/src \
    HOME=/home/martes \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
WORKDIR /home/martes

ENTRYPOINT ["python", "-m", "martes.parse.worker"]
