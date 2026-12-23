#!/usr/bin/env bash
set -euo pipefail

# Baut ein vorkompiliertes .deb-Paket für Debian, Ubuntu und Debian-Derivate
# (z. B. Debian 11/12/13, Ubuntu 20.04/22.04/24.04/25.04+, Linux Mint, Pop!_OS, Proxmox).
#
# Nutzung:
#   ./debian/build-deb.sh [pfad-zum-frontend-dist]
#
# Optionale Umgebungsvariablen:
#   DEB_VERSION      Paketversion (Standard: 1.0.0)
#   DEB_ARCH         Zielarchitektur (Standard: dpkg --print-architecture)
#   PREBUILT_BINARY  Pfad zu einem bereits kompilierten Binary (z. B. statisches musl-Binary aus CI)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUST_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${1:-${RUST_ROOT}/../dist}"
DEFAULT_VERSION="1.4.0"
if [ -f "${RUST_ROOT}/../VERSION" ]; then
  FILE_VERSION="$(tr -d '[:space:]' < "${RUST_ROOT}/../VERSION")"
  if [ -n "${FILE_VERSION}" ]; then
    DEFAULT_VERSION="${FILE_VERSION}"
  fi
fi
VERSION="${DEB_VERSION:-${DEFAULT_VERSION}}"
VERSION="${VERSION#v}"
ARCH="${DEB_ARCH:-$(dpkg --print-architecture)}"
PKG_NAME="ssh-console_${VERSION}_${ARCH}.deb"
STAGE_DIR="$(mktemp -d)"
TMP_BUILD_HOME=""

cleanup() {
  rm -rf "${STAGE_DIR}"
  if [ -n "${TMP_BUILD_HOME}" ] && [ -d "${TMP_BUILD_HOME}" ]; then
    rm -rf "${TMP_BUILD_HOME}"
  fi
}
trap cleanup EXIT

rustc_meets_min() {
  local bin="$1"
  local ver major minor
  ver="$("${bin}" --version 2>/dev/null | awk '{print $2}' | cut -d- -f1)"
  major="$(printf '%s' "${ver}" | cut -d. -f1)"
  minor="$(printf '%s' "${ver}" | cut -d. -f2)"
  [[ "${major}" =~ ^[0-9]+$ && "${minor}" =~ ^[0-9]+$ ]] || return 1
  [ "${major}" -gt 1 ] || { [ "${major}" -eq 1 ] && [ "${minor}" -ge 85 ]; }
}

ensure_rust_toolchain() {
  if command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1 && rustc_meets_min rustc; then
    return 0
  fi

  # Versionierte Ubuntu-/Debian-Pakete (z. B. rustc-1.85 / cargo-1.85) prüfen
  for candidate in /usr/bin/rustc-1.*; do
    if [ -x "${candidate}" ] && rustc_meets_min "${candidate}"; then
      local suffix="${candidate#/usr/bin/rustc}"
      if [ -x "/usr/bin/cargo${suffix}" ]; then
        export RUSTC="${candidate}"
        export CARGO="/usr/bin/cargo${suffix}"
        return 0
      fi
    fi
  done

  if [ -x "${HOME}/.cargo/bin/rustc" ] && rustc_meets_min "${HOME}/.cargo/bin/rustc"; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
    return 0
  fi

  echo "==> System-rustc ist älter als 1.85 oder fehlt; lade temporäre Rust-Toolchain via rustup..."
  TMP_BUILD_HOME="$(mktemp -d)"
  export RUSTUP_HOME="${TMP_BUILD_HOME}/rustup"
  export CARGO_HOME="${TMP_BUILD_HOME}/cargo"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --profile minimal --default-toolchain stable
  export PATH="${CARGO_HOME}/bin:${PATH}"
}

BINARY_SRC=""
if [ -n "${PREBUILT_BINARY:-}" ]; then
  if [ ! -f "${PREBUILT_BINARY}" ]; then
    echo "FEHLER: PREBUILT_BINARY nicht gefunden: ${PREBUILT_BINARY}" >&2
    exit 1
  fi
  BINARY_SRC="${PREBUILT_BINARY}"
  echo "==> Verwende vorkompiliertes Binary: ${BINARY_SRC} (${ARCH})"
else
  ensure_rust_toolchain
  CARGO_BIN="${CARGO:-cargo}"
  echo "==> Kompiliere SSH Console Release-Binary (${ARCH})..."
  (cd "${RUST_ROOT}" && "${CARGO_BIN}" build --release)
  TARGET_DIR="${CARGO_TARGET_DIR:-${RUST_ROOT}/target}"
  BINARY_SRC="${TARGET_DIR}/release/ssh-console"
fi

echo "==> Bereite Debian/Ubuntu-Paketstruktur vor..."
mkdir -p \
  "${STAGE_DIR}/DEBIAN" \
  "${STAGE_DIR}/usr/local/bin" \
  "${STAGE_DIR}/etc/systemd/system" \
  "${STAGE_DIR}/etc/default" \
  "${STAGE_DIR}/opt/ssh-console/dist" \
  "${STAGE_DIR}/usr/share/doc/ssh-console"

install -m 0755 "${BINARY_SRC}" "${STAGE_DIR}/usr/local/bin/ssh-console"
if command -v strip >/dev/null 2>&1; then
  strip "${STAGE_DIR}/usr/local/bin/ssh-console" 2>/dev/null || true
fi
install -m 0644 "${RUST_ROOT}/debian/ssh-console.service" "${STAGE_DIR}/etc/systemd/system/ssh-console.service"
install -m 0644 "${RUST_ROOT}/README.md" "${STAGE_DIR}/usr/share/doc/ssh-console/README.md"

if [ -d "${DIST_DIR}" ] && [ -f "${DIST_DIR}/index.html" ]; then
  cp -a "${DIST_DIR}/." "${STAGE_DIR}/opt/ssh-console/dist/"
else
  echo "WARNUNG: Kein Frontend-Build unter ${DIST_DIR} gefunden. Bitte zuerst 'npm run build' ausführen."
fi

cat > "${STAGE_DIR}/etc/default/ssh-console" <<'EOF'
# SSH Console Dienstkonfiguration (/etc/default/ssh-console)
# Nach Änderungen: sudo systemctl restart ssh-console
SSH_CONSOLE_BIND=0.0.0.0:3000
SSH_CONSOLE_DATA_DIR=/var/lib/ssh-console
SSH_CONSOLE_STATIC_DIR=/opt/ssh-console/dist
SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
SSL_CERT_DIR=/etc/ssl/certs
RUST_LOG=info
EOF
chmod 0644 "${STAGE_DIR}/etc/default/ssh-console"

# Dynamische Shared-Lib-Abhängigkeiten nur dann angeben, wenn das Binary nicht statisch gelinkt ist
EXTRA_DEPENDS=""
if command -v ldd >/dev/null 2>&1; then
  LDD_OUT="$(ldd "${STAGE_DIR}/usr/local/bin/ssh-console" 2>&1 || true)"
  if printf '%s' "${LDD_OUT}" | grep -q 'libssl\.so'; then
    EXTRA_DEPENDS=", libssl3t64 | libssl3 | libssl1.1"
  fi
fi

INSTALLED_KB="$(du -sk "${STAGE_DIR}" | awk '{print $1}')"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ssh-console
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: SSH Console Maintainers <admin@localhost>
Depends: openssh-client, iputils-ping, curl, openssl, ca-certificates, adduser${EXTRA_DEPENDS}
Description: SSH Console - SSH-Befehls-, Zertifikats- & BMC-Webkonsole
 Selbstgehostetes Webinterface fuer Debian, Ubuntu und Debian-Derivate zur
 passwortlosen Ausfuehrung von SSH-Befehlen, Befehlsketten und Workflows mit
 OpenSSH-Schluesselpaaren oder CA-signierten Benutzerzertifikaten,
 Multi-Tab-SSH-Shell, Auto-Ping-Dashboard und BMC-HTTPS-Pruefung.
EOF

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<'EOF'
/etc/default/ssh-console
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  NOLOGIN="/bin/false"
  if [ -x /usr/sbin/nologin ]; then
    NOLOGIN="/usr/sbin/nologin"
  elif [ -x /sbin/nologin ]; then
    NOLOGIN="/sbin/nologin"
  fi

  if ! id -u ssh-console >/dev/null 2>&1; then
    if command -v adduser >/dev/null 2>&1; then
      adduser --system --group --home /var/lib/ssh-console --no-create-home --shell "$NOLOGIN" ssh-console
    else
      getent group ssh-console >/dev/null 2>&1 || groupadd --system ssh-console
      useradd --system --gid ssh-console --home-dir /var/lib/ssh-console --no-create-home --shell "$NOLOGIN" ssh-console
    fi
  fi

  mkdir -p /var/lib/ssh-console /opt/ssh-console/dist
  chown -R ssh-console:ssh-console /var/lib/ssh-console
  chmod 0700 /var/lib/ssh-console

  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable ssh-console.service >/dev/null 2>&1 || true
    systemctl restart ssh-console.service || true
  fi
fi

exit 0
EOF

cat > "${STAGE_DIR}/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop ssh-console.service >/dev/null 2>&1 || true
    systemctl disable ssh-console.service >/dev/null 2>&1 || true
  fi
fi

exit 0
EOF

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
fi

if [ "$1" = "purge" ]; then
  rm -rf /var/lib/ssh-console
fi

exit 0
EOF

chmod 0755 "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/prerm" "${STAGE_DIR}/DEBIAN/postrm"
chmod 0644 "${STAGE_DIR}/DEBIAN/control" "${STAGE_DIR}/DEBIAN/conffiles"

OUT_FILE="${RUST_ROOT}/${PKG_NAME}"
# Explizite xz-Kompression verhindert zstd-Inkompatibilitaeten zwischen Ubuntu und aelteren Debian-Versionen
dpkg-deb -Zxz --root-owner-group --build "${STAGE_DIR}" "${OUT_FILE}"
echo "==> Fertig: ${OUT_FILE}"
echo "    Installation (Debian, Ubuntu & Derivate): sudo apt install ./${PKG_NAME}"
