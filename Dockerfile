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
# Stage 2b: Build OpenSSH 10.6p2 Client Suite (with ssh-mldsa44-ed25519 PQ Sig/CA)
# ==============================================================================
FROM alpine:3.24 AS openssh-builder

ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256_B64="muRIcgkM8vBrPPn/FH5/FvMJZxNAdj7S+ZJIOYrinVs="

RUN apk add --no-cache \
    build-base \
    curl \
    openssl \
    openssl-dev \
    zlib-dev \
    linux-headers \
    ca-certificates

WORKDIR /tmp/openssh
RUN curl -fsSL "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" -o openssh.tar.gz \
    && ACTUAL_B64="$(openssl dgst -sha256 -binary openssh.tar.gz | openssl base64 -A)" \
    && [ "${ACTUAL_B64}" = "${OPENSSH_SHA256_B64}" ] \
    && tar -xzf openssh.tar.gz --strip-components=1 \
    && ./configure \
        --prefix=/usr \
        --sysconfdir=/etc/ssh \
        --libexecdir=/usr/lib/ssh \
        --disable-strip \
        --without-pam \
        --without-selinux \
        --without-kerberos5 \
        --without-xauth \
    && make -j"$(nproc)" ssh ssh-keygen ssh-keyscan ssh-add ssh-agent scp sftp \
    && mkdir -p /out/usr/bin /out/etc/ssh \
    && for bin in ssh ssh-keygen ssh-keyscan ssh-add ssh-agent scp sftp; do \
         strip "${bin}" && install -m 0755 "${bin}" "/out/usr/bin/${bin}"; \
       done \
    && install -m 0644 ssh_config /out/etc/ssh/ssh_config \
    && /out/usr/bin/ssh -V \
    && /out/usr/bin/ssh -Q sig | grep -qx "ssh-mldsa44-ed25519"

# ==============================================================================
# Stage 3: Minimal Runtime Image (Alpine Linux 3.24) with OpenSSH 10.6p2 & PUID/PGID/TZ
# ==============================================================================
FROM alpine:3.24 AS runtime

LABEL org.opencontainers.image.title="SSH Console" \
      org.opencontainers.image.description="Self-hosted OpenSSH 10.6p2 Certificate, Multi-Tab SSH Shell, Ping & BMC Console (Alpine Linux)" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache \
    iputils-ping \
    curl \
    openssl \
    zlib \
    ca-certificates \
    tini \
    su-exec \
    tzdata \
    && PING_BIN="$(command -v ping || true)" \
    && if [ -n "${PING_BIN}" ]; then chmod 4755 "${PING_BIN}"; fi \
    && mkdir -p /var/lib/ssh-console /opt/ssh-console/dist /etc/ssh

COPY --from=openssh-builder --chown=root:root /out/usr/bin/ /usr/bin/
COPY --from=openssh-builder --chown=root:root /out/etc/ssh/ssh_config /etc/ssh/ssh_config
COPY --from=rust-builder --chown=root:root /build/target/release/ssh-console /usr/local/bin/ssh-console
COPY --from=frontend-builder --chown=root:root /app/dist /opt/ssh-console/dist
COPY --chown=root:root rust-app/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod 0755 /usr/local/bin/ssh-console /usr/local/bin/docker-entrypoint.sh \
    && chmod -R a+rX /opt/ssh-console \
    && /usr/bin/ssh -V \
    && /usr/bin/ssh -Q sig | grep -qx "ssh-mldsa44-ed25519"

WORKDIR /opt/ssh-console

ENV PUID=1000 \
    PGID=1000 \
    TZ=UTC \
    SSH_CONSOLE_DATA_DIR=/var/lib/ssh-console \
    SSH_CONSOLE_STATIC_DIR=/opt/ssh-console/dist \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_DIR=/etc/ssl/certs \
    RUST_LOG=info

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/docker-entrypoint.sh", "--healthcheck"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
