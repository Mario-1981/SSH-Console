# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Build React + TypeScript Frontend (Vite) on Alpine Linux
# ==============================================================================
FROM node:22-alpine AS frontend-builder

WORKDIR /app

COPY package.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm install --legacy-peer-deps --no-audit --no-fund

COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src

RUN npm run build

# ==============================================================================
# Stage 2: Build Native Static Rust Backend (Axum + Tokio + SQLite) on Alpine
# ==============================================================================
FROM rust:1-alpine3.24 AS rust-builder

RUN apk add --no-cache \
    build-base \
    pkgconf \
    openssl-dev \
    openssl-libs-static \
    ca-certificates

WORKDIR /build

COPY rust-app/Cargo.toml ./Cargo.toml
COPY rust-app/.cargo ./.cargo
COPY rust-app/src ./src

ENV OPENSSL_STATIC=1 \
    OPENSSL_DIR=/usr \
    OPENSSL_LIB_DIR=/usr/lib \
    OPENSSL_INCLUDE_DIR=/usr/include

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release \
    && strip /build/target/release/ssh-console

# ==============================================================================
# Stage 3: Minimal Runtime Image (Alpine Linux 3.24) with PUID/PGID/TZ Support
# ==============================================================================
FROM alpine:3.24 AS runtime

LABEL org.opencontainers.image.title="SSH Console" \
      org.opencontainers.image.description="Self-hosted OpenSSH Certificate, Multi-Tab SSH Shell, Ping & BMC Console (Alpine Linux)" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache \
    openssh-client \
    openssh-keygen \
    iputils-ping \
    curl \
    openssl \
    ca-certificates \
    tini \
    su-exec \
    tzdata \
    && PING_BIN="$(command -v ping || true)" \
    && if [ -n "${PING_BIN}" ]; then chmod 4755 "${PING_BIN}"; fi \
    && mkdir -p /var/lib/ssh-console /opt/ssh-console/dist

COPY --from=rust-builder --chown=root:root /build/target/release/ssh-console /usr/local/bin/ssh-console
COPY --from=frontend-builder --chown=root:root /app/dist /opt/ssh-console/dist
COPY --chown=root:root rust-app/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod 0755 /usr/local/bin/ssh-console /usr/local/bin/docker-entrypoint.sh \
    && chmod -R a+rX /opt/ssh-console

WORKDIR /opt/ssh-console

ENV PUID=1000 \
    PGID=1000 \
    TZ=UTC \
    SSH_CONSOLE_BIND=0.0.0.0:3000 \
    SSH_CONSOLE_DATA_DIR=/var/lib/ssh-console \
    SSH_CONSOLE_STATIC_DIR=/opt/ssh-console/dist \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_DIR=/etc/ssl/certs \
    RUST_LOG=info

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD sh -c 'PORT="${SSH_CONSOLE_BIND##*:}"; curl -fsS "http://127.0.0.1:${PORT:-3000}/api/status" >/dev/null || exit 1'

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
