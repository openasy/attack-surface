# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. Attack Surface needs no
# scanner binary: DNS, TCP connects, TLS handshakes and one GET / are Node's own (ADR 0067). It needs no capability
# either, since a connect scan opens ordinary sockets and never a raw one.
FROM ghcr.io/openasy/base:0.1.0
COPY --from=build /out /
# Everything that is written goes to /data, so the root filesystem can be read-only (ADR 0022).
ENV ATTACK_SURFACE_DB=/data/attack-surface.db
VOLUME /data
EXPOSE 8080
