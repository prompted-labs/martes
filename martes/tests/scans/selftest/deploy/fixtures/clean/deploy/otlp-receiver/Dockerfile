# otlp-receiver image (plan S-10): the OpenTelemetry Collector (contrib) with the fixed
# configuration beside this file. Pinned by digest (S-01 item 2; RH/gatedr/S-10/image_pins.md).
# Build: from martes/, `docker build -f deploy/otlp-receiver/Dockerfile -t martes-otlp-receiver:m0 .`;
# the context is filtered by Dockerfile.dockerignore.
FROM otel/opentelemetry-collector-contrib:0.165.0@sha256:e40d61f10c9a617cca1ffd1be4d7e2b3a4b0f0001798ff07e58cabe82e618cea

COPY deploy/otlp-receiver/config.yaml /etc/otelcol-contrib/config.yaml

# The base image is built on scratch: it has no writable directory and no shell to make one.
# /data is created here, owned by the collector's user, so the named volume that compose mounts
# on it starts out writable by that user (a new named volume copies the ownership of its mount
# point). The collector's log output is configured to carry no payload (config.yaml).
COPY --chown=10001:10001 deploy/otlp-receiver/data/ /data/

USER 10001:10001
