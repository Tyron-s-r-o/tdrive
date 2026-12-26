# syntax=docker/dockerfile:1
#
# Build from the REPOSITORY ROOT (the server uses crates of core/ by path; Dockerfile.dockerignore
# next to this file keeps the context small):
#   docker build -f server/Dockerfile -t tdrive-server .
# Run it with server/deploy/docker-compose.yml. After changing a COPY line or a dependency on core/:
# server/scripts/check-docker-context.sh builds from what is copied here, without Docker.

FROM rust:1.98-slim-trixie AS build
# aws-lc-sys (TLS, APNs signing, SSH) builds C code; cmake and clang cover its build modes.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# The core crates the server depends on, and their workspace manifest (shared package fields
# and lints are inherited from it).
COPY core/Cargo.toml core/Cargo.toml
COPY core/crates/tcore-crypto core/crates/tcore-crypto
COPY core/crates/tcore-format core/crates/tcore-format
COPY core/crates/tcore-share core/crates/tcore-share
COPY core/crates/tcore-space core/crates/tcore-space
# Build dependencies first so they are cached independently of server source changes.
COPY server/Cargo.toml server/Cargo.lock server/
RUN mkdir server/src && echo 'fn main() {}' > server/src/main.rs && touch server/src/lib.rs \
    && cd server && cargo build --release --locked \
    && rm -rf src
COPY server/migrations server/migrations
COPY server/src server/src
# Touch so cargo rebuilds the crate itself rather than reusing the placeholder.
RUN cd server && touch src/main.rs src/lib.rs && cargo build --release --locked

FROM debian:trixie-slim
# ca-certificates: outbound TLS (APNs, the push relay, SMTP). APNs moved to the USERTrust RSA
# root in 2025.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin tdrive \
    && mkdir -p /data /uploads /secrets \
    && chown tdrive:tdrive /data /uploads /secrets && chmod 0700 /uploads /secrets
COPY --from=build /src/server/target/release/tdrive-server /usr/local/bin/tdrive-server
# The static web viewer of share links (served only with TDRIVE_SHARES__ENABLED=true).
COPY server/share-viewer/index.html server/share-viewer/sw.js /usr/local/share/tdrive/share-viewer/
COPY server/share-viewer/assets /usr/local/share/tdrive/share-viewer/assets
COPY server/share-viewer/wasm/tshare.wasm /usr/local/share/tdrive/share-viewer/wasm/tshare.wasm
COPY LICENSE /usr/local/share/doc/tdrive/LICENSE-core
COPY server/LICENSE /usr/local/share/doc/tdrive/LICENSE
USER tdrive
# Secrets live in their own volume so database backups of /data never contain them. The upload
# gateway's temp files (ciphertext only) get their own volume so a full temp disk cannot block
# SQLite writes.
ENV TDRIVE_SERVER__LISTEN=0.0.0.0:8080 \
    TDRIVE_DATABASE__PATH=/data/tdrive.sqlite3 \
    TDRIVE_SECRETS__OPAQUE_SERVER_SETUP=/secrets/opaque-server-setup.bin \
    TDRIVE_SECRETS__SERVER_HMAC_KEY=/secrets/server-hmac.key \
    TDRIVE_SECRETS__GATEWAY_KEY_ENCRYPTION_KEY=/secrets/gateway-kek.key \
    TDRIVE_RELAY__SECRET_KEY_FILE=/secrets/relay-x25519.key \
    TDRIVE_GATEWAY__LISTEN=0.0.0.0:8443 \
    TDRIVE_GATEWAY__TEMP_DIR=/uploads \
    TDRIVE_SHARES__LISTEN=0.0.0.0:8092 \
    TDRIVE_SHARES__VIEWER_DIR=/usr/local/share/tdrive/share-viewer
VOLUME ["/data", "/uploads", "/secrets"]
# 8080: the API, plain HTTP. Never publish it: put the container on a private network with the
# TLS reverse proxy (README, "Install with Docker"). Binding 0.0.0.0 inside the container is refused unless
# TDRIVE_SERVER__ALLOW_PLAIN_HTTP_ON_PUBLIC_INTERFACE=true is passed at `docker run`, together
# with TDRIVE_SERVER__TRUSTED_PROXIES naming the proxy (otherwise all clients share its per-IP
# limits). 8443: the upload gateway (terminates its own TLS; only with
# TDRIVE_GATEWAY__ENABLED=true and certificate files); publish it. 8092: the share listener
# (plain HTTP like 8080, behind the share host's TLS proxy; only with TDRIVE_SHARES__ENABLED=true).
EXPOSE 8080 8443 8092
# The server drains requests and in-flight uploads on SIGTERM (default grace 30 s); give it time:
#   docker stop --time 40 ...
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/tdrive-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/tdrive-server"]
CMD ["serve"]
