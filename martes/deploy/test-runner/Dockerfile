# martes test-runner image (plan S-10, A7; closes SEC-R4-01): the ENGINE image plus the dev
# dependency group and martes/tests/. It exists only in the `proving` compose profile; the
# engine image itself never holds martes/tests/ (the image scan checks that).
#
# Build (never by `compose run` or `compose up`; compose.yaml has no `build:` sections), from
# martes/:
#   docker build -f deploy/test-runner/Dockerfile -t martes-test-runner:m0 \
#     --build-context engine_image=docker-image://martes-engine:m0 .
# `engine_image` is a named build context bound to the already-built engine image by reference, so
# building this image never builds or re-tags the engine. The context is filtered by
# ../../.dockerignore: tests/recordings and tests/staging are NOT build inputs (compose mounts
# them at run time), so committing a recording does not change this image's inputs.
# martes/evals/ is not copied here: the engine image already holds it at /opt/martes/evals, and
# this image is built FROM that image (plan A4, NQ-3, S-51).

FROM engine_image AS test-deps
USER root
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv
COPY deploy/engine/uv-requirements.txt /tmp/uv-requirements.txt
RUN pip install --only-binary=:all: --require-hashes -r /tmp/uv-requirements.txt
WORKDIR /build
COPY pyproject.toml uv.lock ./
# Add the dev group (pytest and the lint tools) to the engine's venv, from uv.lock only.
RUN uv sync --frozen --only-group dev --inexact --python /usr/local/bin/python


FROM engine_image AS test-runner

LABEL org.opencontainers.image.title="martes-test-runner" \
      org.opencontainers.image.description="martes M0 proving runner: engine image plus tests"

COPY --from=test-deps /opt/venv /opt/venv
COPY pyproject.toml /opt/martes/pyproject.toml
COPY tests /opt/martes/tests
WORKDIR /opt/martes

# The entrypoint is the engine's (the fd filter). Compose mounts martes/tests/staging read-write
# at /opt/martes/tests/staging, which is where the junit report goes.
USER 10001:10001
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "-m", "not live and not daemon_mutating", "--junitxml=/opt/martes/tests/staging/junit.xml"]
