#!/bin/sh
set -e

DATA_DIR="${SSH_CONSOLE_DATA_DIR:-/var/lib/ssh-console}"
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"

# Zeitzone (TZ) anwenden
if [ -n "${TZ:-}" ]; then
  export TZ
  if [ "$(id -u)" -eq 0 ] && [ -f "/usr/share/zoneinfo/${TZ}" ]; then
    ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime 2>/dev/null || true
    printf '%s\n' "${TZ}" > /etc/timezone 2>/dev/null || true
  fi
fi

# Falls Container explizit als Non-Root gestartet wurde (z. B. --user), direkt ausführen
if [ "$(id -u)" -ne 0 ]; then
  mkdir -p "${DATA_DIR}" 2>/dev/null || true
  export HOME="${DATA_DIR}"
  exec /usr/local/bin/ssh-console "$@"
fi

case "${PUID}" in
  ''|*[!0-9]*)
    echo "ERROR: Invalid PUID '${PUID}' (must be a non-negative integer)." >&2
    exit 1
    ;;
esac

case "${PGID}" in
  ''|*[!0-9]*)
    echo "ERROR: Invalid PGID '${PGID}' (must be a non-negative integer)." >&2
    exit 1
    ;;
esac

mkdir -p "${DATA_DIR}"

# Direkt als root starten, falls explizit PUID=0 und PGID=0 gesetzt wurden
if [ "${PUID}" -eq 0 ] && [ "${PGID}" -eq 0 ]; then
  chmod 0700 "${DATA_DIR}" 2>/dev/null || true
  export HOME="${DATA_DIR}"
  exec /usr/local/bin/ssh-console "$@"
fi

# Bestehenden ssh-console-Benutzer entfernen, falls sich UID/GID geändert hat
CUR_UID="$(awk -F: '$1 == "ssh-console" { print $3; exit }' /etc/passwd 2>/dev/null || true)"
CUR_GID="$(awk -F: '$1 == "ssh-console" { print $4; exit }' /etc/passwd 2>/dev/null || true)"
if [ -n "${CUR_UID}" ] && { [ "${CUR_UID}" != "${PUID}" ] || [ "${CUR_GID}" != "${PGID}" ]; }; then
  deluser ssh-console 2>/dev/null || true
fi

# Zielgruppe mit gewünschter PGID sicherstellen
EXISTING_GROUP="$(awk -F: -v gid="${PGID}" '$3 == gid { print $1; exit }' /etc/group 2>/dev/null || true)"
if [ -n "${EXISTING_GROUP}" ]; then
  GROUP_NAME="${EXISTING_GROUP}"
else
  if grep -q '^ssh-console:' /etc/group 2>/dev/null; then
    delgroup ssh-console 2>/dev/null || true
  fi
  addgroup -g "${PGID}" ssh-console
  GROUP_NAME="ssh-console"
fi

# Zielbenutzer mit gewünschter PUID in /etc/passwd sicherstellen (erforderlich für OpenSSH)
EXISTING_USER="$(awk -F: -v uid="${PUID}" '$3 == uid { print $1; exit }' /etc/passwd 2>/dev/null || true)"
if [ -z "${EXISTING_USER}" ]; then
  adduser -D -H -h "${DATA_DIR}" -s /sbin/nologin -u "${PUID}" -G "${GROUP_NAME}" ssh-console
fi

# Eigentümer und Berechtigungen des Storage-Pfades an PUID:PGID anpassen
chown -R "${PUID}:${PGID}" "${DATA_DIR}"
chmod 0700 "${DATA_DIR}" 2>/dev/null || true

export HOME="${DATA_DIR}"
exec su-exec "${PUID}:${PGID}" /usr/local/bin/ssh-console "$@"
