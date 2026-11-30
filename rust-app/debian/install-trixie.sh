#!/usr/bin/env bash
set -euo pipefail

# Installationsskript für Debian, Ubuntu und Debian-Derivate (z. B. Debian 11/12/13, Ubuntu 20.04/22.04/24.04/25.04+, Mint)
echo "==> Installiere Systemabhängigkeiten (openssh-client, iputils-ping, curl, openssl, Build-Tools)..."
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  openssh-client \
  iputils-ping \
  curl \
  openssl \
  build-essential \
  libssl-dev \
  ca-certificates

if apt-cache show pkgconf >/dev/null 2>&1; then
  sudo apt-get install -y --no-install-recommends pkgconf
else
  sudo apt-get install -y --no-install-recommends pkg-config
fi

rustc_meets_min() {
  local bin="$1"
  local ver major minor
  ver="$("${bin}" --version 2>/dev/null | awk '{print $2}' | cut -d- -f1)"
  major="$(printf '%s' "${ver}" | cut -d. -f1)"
  minor="$(printf '%s' "${ver}" | cut -d. -f2)"
  [[ "${major}" =~ ^[0-9]+$ && "${minor}" =~ ^[0-9]+$ ]] || return 1
  [ "${major}" -gt 1 ] || { [ "${major}" -eq 1 ] && [ "${minor}" -ge 85 ]; }
}

if ! (command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1 && rustc_meets_min rustc); then
  if [ -x "${HOME}/.cargo/bin/rustc" ] && rustc_meets_min "${HOME}/.cargo/bin/rustc"; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
  else
    echo "==> Installiere aktuelle Rust-Toolchain (>= 1.85) über rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
    export PATH="${HOME}/.cargo/bin:${PATH}"
  fi
fi

echo "==> Kompiliere SSH Console Release-Binary..."
cargo build --release

echo "==> Lege Systembenutzer und Verzeichnisse an..."
NOLOGIN="/bin/false"
if [ -x /usr/sbin/nologin ]; then
  NOLOGIN="/usr/sbin/nologin"
elif [ -x /sbin/nologin ]; then
  NOLOGIN="/sbin/nologin"
fi

if ! id -u ssh-console >/dev/null 2>&1; then
  if command -v adduser >/dev/null 2>&1; then
    sudo adduser --system --group --home /var/lib/ssh-console --no-create-home --shell "${NOLOGIN}" ssh-console
  else
    getent group ssh-console >/dev/null 2>&1 || sudo groupadd --system ssh-console
    sudo useradd --system --gid ssh-console --home-dir /var/lib/ssh-console --no-create-home --shell "${NOLOGIN}" ssh-console
  fi
fi

sudo mkdir -p /var/lib/ssh-console /opt/ssh-console/dist
sudo install -m 0755 target/release/ssh-console /usr/local/bin/ssh-console
sudo chown -R ssh-console:ssh-console /var/lib/ssh-console /opt/ssh-console
sudo chmod 0700 /var/lib/ssh-console

echo "==> Installiere und aktiviere systemd-Dienst..."
sudo install -m 0644 debian/ssh-console.service /etc/systemd/system/ssh-console.service
sudo systemctl daemon-reload
sudo systemctl enable --now ssh-console.service

echo "==> Fertig! SSH Console läuft auf Port 3000."
echo "    Ersteinrichtung im Browser öffnen: http://<server-ip>:3000"
