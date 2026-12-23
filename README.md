# SSH Console

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

A self-hosted web console for managing Linux servers with **OpenSSH certificates** and **SSH keypairs**, featuring a built-in **SSH Certificate Authority (CA) manager**, **single & batch CA signing**, **policy-enforced user self-signing**, **automatic re-certification until revocation or rights removal**, **granular user groups**, a scalable **staggered Ping & BMC Dashboard**, **multi-hop SSH Jump Host chains**, **CSV/TXT bulk server import**, **password-encrypted full configuration backup & initial-setup restore**, a **multi-tab interactive browser SSH Shell**, **single commands, command chains & JSON workflows**, **background jobs**, **OIDC SSO / 2FA / Passkeys**, **Alpine Linux Docker & Debian/Ubuntu `.deb`** packaging, and an automated **`curl` certificate upload & rotation API**.

Built with a React + TypeScript frontend and a native **Rust (Axum + SQLite)** production backend, alongside a feature-parity Node.js/Express development server.

> **Documentation (GitHub Pages · English & Deutsch):** Full guides are available in [`/docs`](./docs/index.md) ([English](./docs/en/overview.md) · [Deutsch](./docs/de/ueberblick.md)) and deploy automatically via GitHub Pages (`.github/workflows/pages.yml`).

---

## Features

- **Integrated SSH Certificate Authorities (CA), Signing & Automatic Re-Certification**:
  - **CA Management (`Admin → CA Certificates`)**: Create, import, inspect, update, and delete OpenSSH User CAs (`ca` + `ca.pub`) with mandatory strong CA passphrases (optionally stored AES-256-GCM encrypted on the server) and one-click `ca.pub` download for `TrustedUserCAKeys`.
  - **Admin Single & Batch CA Signing**: Sign one or multiple user certificates at once with any managed CA, specifying Principals (`-n`), validity (`-V`), optional Key-ID prefix, and either the stored or a one-time CA passphrase.
  - **Policy-Enforced User Self-Signing**: Assign one or more CAs per **User Group** with fixed Principals (`-n`, optionally including the signing user's username), **per-group & per-CA signature validity (`-V`, presets or custom)**, and **per-group & per-CA automatic re-signing start threshold** — users can single- or batch-sign their own keys without ever seeing CA secrets or overriding policy limits.
  - **Foreign-CA Overwrite Warning**: Detects when signing would overwrite an existing `zertifikat-cert.pub` issued by a different CA and requires explicit confirmation before replacing it.
  - **Automatic Re-Certification (Until Revocation or Rights Removal)**: Activate automated background renewal (in both Rust and Node.js backends) during Admin or User signing (requires `autoRenewCertificates` permission for users, stored CA passphrase, and finite validity). Supports single/batch manual revocation and **immediate automatic revocation** upon rights removal, CA unassignment, CA passphrase deletion, account deactivation, or manual certificate replacement.
- **OpenSSH Certificates, Key Generation, Duplicate Protection & Passphrase Policies**:
  - Supports 3-file CA-signed OpenSSH certificate bundles (`zertifikat`, `zertifikat.pub`, `zertifikat-cert.pub`) and classic 2-file SSH keypairs (`zertifikat`, `zertifikat.pub`), with cryptographic key/certificate matching and validity window checks.
  - **In-App Key Generation & Duplicate Name Guard**: Generate SSH keys directly in the UI with live duplicate-name detection and explicit overwrite confirmation (never silently overwrites existing bundles).
  - **Passphrase Complexity & Group Policies**: Enforces **minimum 8 characters + at least 3 of 4 character classes** (uppercase, lowercase, digits, special characters) across user passwords, certificate passphrases, and CA passphrases. Group permissions control whether key passphrases are required, whether passphrases may be stored encrypted (AES-256-GCM), and whether users may upload their own `zertifikat-cert.pub`.
  - **Admin Cross-User Certificate Overview**: Admins can search, filter, and delete certificates across all users without ever accessing or editing other users' private keys.
- **Custom User Groups & Granular Permissions**:
  - Manage system groups (`Administratoren`, `Standard-Benutzer`) and custom groups with fine-grained toggles for server management, SSH shell / custom IPs, single/chain/workflow commands, certificate upload & generation, signed-cert upload, passphrase rules, CA self-signing, automatic re-certification, API access, resource sharing, and audit logs.
- **Scalable Auto-Ping Dashboard (10–1,000+ IPs), Adaptive Backoff, BMC, Multi-Hop Jump Hosts & CSV/TXT Import**:
  - Configurable auto-ping interval (`10s–3600s`, pauseable) with **evenly staggered per-IP pacing** and **adaptive offline backoff** (default: `5` consecutive misses → `5×` interval, resetting immediately on recovery).
  - Page-size switcher (`10`, `20`, `50`, `All`), server categories (`ANY`/`ALL` filters), batch command execution, **Background Jobs** queue for long-running batches, plus BMC/IPMI/iDRAC/iLO management IP with `https://` link and TLS port `443` reachability check.
  - **Single & Multi-Hop SSH Jump Host Chains**: Configure one or chained multiple jump hosts (`ProxyJump`) per server for SSH commands, workflows, and the interactive browser shell. Targets reached via jump host are automatically excluded from auto-ping and manual ping (ping toggle locked).
  - **CSV/TXT Server Bulk Import (`My Servers`)**: Import servers in bulk from `.csv` / `.txt` files or pasted text using `IP,BMC-IP,Bezeichnung,Port,User,Notiz(optional)` (one entry per line) with live preview, per-line validation, and duplicate skipping.
- **Password-Encrypted Backups (Admin Full Config & User-Level Personal Export/Import)**:
  - **Admin Full Configuration Export & Initial-Setup Restore**: Under **Admin → Database & Backup**, administrators can export the complete configuration (settings, groups, users, servers & jump hosts, commands/workflows, certificates, CAs, `known_hosts`, and optionally audit logs) as a password-protected `.sshbackup` archive encrypted with **PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM** and restore it directly on the **Initial Setup** screen.
  - **User-Level Personal Export & Import (`.sshuserbackup`)**: Under **Account & Security**, any user can export **strictly their own** servers (IPs, jump hosts & categories), SSH commands/workflows, and SSH certificates/keys (never resources shared with them by others) into a **user-agnostic**, password-encrypted `.sshuserbackup` archive (**PBKDF2-HMAC-SHA256 + AES-256-GCM**). Any user who knows the encryption password can import it into their own account (enforcing their user group's permissions and re-encrypting all secrets under the destination instance's master key).
- **Multi-Tab Interactive Browser SSH Shell**: Open multiple simultaneous live OpenSSH PTY terminals (`xterm.js` over WebSockets) to saved servers (including multi-hop jump host targets) or ad-hoc IPs directly in the browser, including terminal resize synchronization and on-demand key passphrase unlock.
- **SSH Commands, Chains, JSON Workflows & Host-Key Verification**:
  - Define reusable single commands, multi-step chains (`sleep`, `&&` vs `;`), and complex **JSON Workflows** with typed runtime `inputs` (including masked secrets), `if`/`else` branching, `loop` polling, output filters, and table/JSON/template formatting (examples in [`workflows/`](./workflows)).
  - Persistent per-user `known_hosts` tracking (`StrictHostKeyChecking=accept-new`) with automatic filtering of routine first-connect notices while surfacing real `REMOTE HOST IDENTIFICATION HAS CHANGED` alerts and one-click host-key resets.
  - **Optional Post-Quantum SSH Key Exchange (Hybrid KEX)**: Global admin policy (`off` / `preferred` / `strict`) and per-server / custom-target override using OpenSSH hybrid post-quantum KEX (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) with automatic local `ssh -Q kex` capability detection, ProxyJump propagation, and full compatibility with OpenSSH user certificates and **Principals (`-n`)**.
- **Automated `curl` Upload & Rotation API**: Generate personal API keys (`sshc_...`) and upload, replace, or partially rotate certificates and passphrases from scripts or cron jobs via `/api/v1/certificates/*`.
- **Privacy, OIDC SSO, 2FA & Passkeys**:
  - **OIDC / OAuth 2.0 SSO (PKCE S256)**: Auto-discovery, optional auto-provisioning, and mandatory anti-lockout connection test before disabling local login.
  - **2FA & Passkeys**: Optional or admin-enforced **TOTP Authenticator Apps** (+ recovery codes), **FIDO2 Hardware Security Keys**, and passwordless **Passkeys** (discoverable WebAuthn).
- **Bilingual UI (`DE / EN`), Dark & Light Mode, Mobile PWA & Searchable Dropdowns**:
  - Instant German/English language switcher and **Light / Dark Mode** theme toggle across every view.
  - Installable **Progressive Web App (PWA)** for **iPhone, iPad, and Android** with mobile bottom navigation, safe-area support, touch-friendly **SSH-Shell extra-keys toolbar** (`Esc`, `Tab`, `Ctrl+C/D/Z/L`, arrows, `|`, `/`, `-`, `~`), and mobile fullscreen terminal mode.
  - Free-text **searchable dropdown menus** across the entire application (commands, target servers, certificates, CAs, categories, users, groups, and workflow options).
  - Full execution history (`stdout`, `stderr`, exit code, duration, target, key ID, redacted secrets).

---

## Quick Installation

### Option 1: Docker & Docker Compose (Recommended)

A multi-stage [`Dockerfile`](./Dockerfile) (Node.js Alpine frontend build → static musl Rust release build → minimal `alpine:3.24` runtime) and [`docker-compose.yml`](./docker-compose.yml) are included. Prebuilt container images are published automatically to GitHub Container Registry (GHCR) by `.github/workflows/release-docker.yml`.

#### Pull from GHCR & run with Docker Compose

The included [`docker-compose.yml`](./docker-compose.yml) supports `PUID`, `PGID`, `TZ`, a direct host storage path (no named Docker volume required), and uses the container's built-in healthcheck and ICMP ping without extra `cap_drop`/`cap_add`/`security_opt` flags:

```bash
export SSH_CONSOLE_IMAGE="ghcr.io/<owner>/<repo>:latest"
export SSH_CONSOLE_STORAGE="/path/to/storage"
export PUID=1000 PGID=1000 TZ="Europe/Berlin"
docker compose pull
docker compose up -d
```

#### Or build and start locally

```bash
docker compose up -d --build
```

#### Or run directly with `docker run`

```bash
docker run -d \
  --name ssh-console \
  --restart unless-stopped \
  -p 3000:3000 \
  -e PUID=1000 \
  -e PGID=1000 \
  -e TZ=Europe/Berlin \
  -v /path/to/storage:/var/lib/ssh-console \
  ghcr.io/<owner>/<repo>:latest
```

> **Note:** `PUID` and `PGID` automatically configure the runtime user/group and ownership of the mounted host storage directory (no named Docker volume required). `TZ` configures the container timezone, and both the HTTP healthcheck and native ICMP ping work out of the box. For **`network_mode: host`** on a custom port, set `SSH_CONSOLE_PORT=8080` (or `SSH_CONSOLE_BIND=0.0.0.0:8080`) and omit the `ports:` mapping.

Open `http://<server-ip>:3000` in your browser to complete the one-time initial administrator setup — or import an existing encrypted `.sshbackup` configuration archive directly.

---

### Option 2: Debian, Ubuntu & Derivatives `.deb` Package

Download the latest `ssh-console_<version>_amd64.deb` (statically linked — works across Debian 11/12/13, Ubuntu 20.04/22.04/24.04/25.04+, Linux Mint, Pop!_OS, Proxmox VE, etc. without glibc/OpenSSL mismatches) or `ssh-console_<version>_all.deb` (for arm64 & other architectures) from GitHub Releases and install it:

```bash
sudo apt update
sudo apt install ./ssh-console_*_amd64.deb
```

The package automatically:
1. Installs the compiled Rust binary (`/usr/local/bin/ssh-console`) and built frontend (`/opt/ssh-console/dist`).
2. Installs required runtime packages (`openssh-client` incl. `ssh` & `ssh-keygen`, `iputils-ping`, `curl`, `openssl`, `ca-certificates`, `adduser`).
3. Creates a dedicated system user (`ssh-console`) and data directory (`/var/lib/ssh-console`).
4. Installs and starts the hardened `ssh-console.service` systemd unit.

Verify the service:

```bash
sudo systemctl status ssh-console
```

To build the `.deb` package locally on Debian, Ubuntu, or a derivative:

```bash
npm install --legacy-peer-deps
npm run build
cd rust-app
./debian/build-deb.sh
```

---

## GitHub Actions & GitHub Pages

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| [`.github/workflows/release-docker.yml`](./.github/workflows/release-docker.yml) | Push to `main`/`master`, `v*` tags, manual | Builds & publishes multi-arch Alpine Linux Docker images (`linux/amd64`, plus `linux/arm64` on `v*` tags or manual selection) to GHCR |
| [`.github/workflows/release-deb.yml`](./.github/workflows/release-deb.yml) | Push to `main`/`master`, `v*` tags, manual | Automatically bumps SemVer (`Major.Minor.Patch`), builds cross-distro Debian/Ubuntu `.deb` packages (`amd64` static + `all`), and publishes them as a GitHub Release |
| [`.github/workflows/pages.yml`](./.github/workflows/pages.yml) | Changes in `docs/`, manual | Builds & deploys the bilingual `/docs` site to **GitHub Pages** |

To enable the hosted documentation in your fork/repository, open **Settings → Pages → Build and deployment → Source** and select **GitHub Actions**.

---

## Local Development

### Prerequisites

- Node.js 20+ (22 recommended)
- OpenSSH client (`ssh` & `ssh-keygen`) for live SSH execution and CA certificate signing (falls back to dry-run validation where unavailable)
- Rust 1.85+ (only required when compiling the native Rust backend under `rust-app/`)

### Run the development server

```bash
npm install --legacy-peer-deps
npm run dev
```

The app runs on **http://localhost:3000**.

### Type-check & build

```bash
npm run lint
npm run build
```

---

## Certificate Upload API (`curl`)

Each user with API permission can create and revoke personal API keys (`sshc_...`) under **Account & Security** or via **Upload via curl & API Key** on the **SSH Keys & Certificates** page.

### Endpoints

```text
GET    /api/v1/certificates
POST   /api/v1/certificates/upload
PATCH  /api/v1/certificates/<name-or-id>
PUT    /api/v1/certificates/<name-or-id>
```

### Authentication

Provide the API key using either header:

- `X-API-Key: sshc_<your-key>`
- `Authorization: Bearer sshc_<your-key>`

### Upload a 3-file CA-signed OpenSSH certificate (with optional passphrase)

```bash
curl -X POST "https://your-server/api/v1/certificates/upload" \
  -H "X-API-Key: sshc_YOUR_API_KEY" \
  -F "name=prod-ed25519" \
  -F "private_key=@./zertifikat" \
  -F "public_key=@./zertifikat.pub" \
  -F "cert=@./zertifikat-cert.pub" \
  -F "passphrase=OPTIONAL_KEY_PASSPHRASE"
```

### Upload a 2-file SSH keypair (without CA certificate)

```bash
curl -X POST "https://your-server/api/v1/certificates/upload" \
  -H "X-API-Key: sshc_YOUR_API_KEY" \
  -F "name=prod-keypair" \
  -F "private_key=@./zertifikat" \
  -F "public_key=@./zertifikat.pub"
```

### Rotate only `zertifikat-cert.pub` (partial update)

Keep the stored private/public keys, sharing settings, and stored passphrase untouched and rotate only the signed certificate (by bundle `name` or `id`):

```bash
curl -X PATCH "https://your-server/api/v1/certificates/prod-ed25519" \
  -H "X-API-Key: sshc_YOUR_API_KEY" \
  -F "cert=@./zertifikat-cert.pub"
```

### Update or clear a stored key passphrase

```bash
# Store or update passphrase (if permitted by group policy; complexity rules apply)
curl -X PATCH "https://your-server/api/v1/certificates/prod-ed25519" \
  -H "X-API-Key: sshc_YOUR_API_KEY" \
  -F "passphrase=NEW_STRONG_PASSPHRASE"

# Remove stored passphrase (revert to per-use prompt)
curl -X PATCH "https://your-server/api/v1/certificates/prod-ed25519" \
  -H "X-API-Key: sshc_YOUR_API_KEY" \
  -F "clear_passphrase=true"
```

### List your certificates

```bash
curl -H "X-API-Key: sshc_YOUR_API_KEY" \
  "https://your-server/api/v1/certificates"
```

### Form & JSON Field Reference

| Field | Required | Aliases | Description |
| --- | --- | --- | --- |
| `private_key` | On create | `privateKey`, `zertifikat`, `key` | Private OpenSSH/PEM key file |
| `public_key` | On create | `publicKey`, `zertifikat_pub`, `pub` | Matching public key file (`.pub`) |
| `cert` | No | `certificate`, `cert_pub`, `zertifikat_cert` | Optional CA-signed OpenSSH certificate (`-cert.pub`; subject to `uploadSignedCert` group permission) |
| `name` | No | `label` | Bundle label (defaults to certificate `keyId` or filename) |
| `passphrase` | No | `key_passphrase`, `keyPassphrase` | Optional passphrase for an encrypted private key (stored encrypted with AES-256-GCM; subject to group policy & complexity rules) |
| `clear_passphrase` | No | `clearPassphrase` | Set to `true` on `PATCH`/`PUT` to delete a stored passphrase |
| `remove_cert` | No | `removeCert` | Set to `true` on `PATCH`/`PUT` to remove `cert` and convert to a 2-file keypair |

- On `POST /api/v1/certificates/upload`, an existing bundle with the same `name` for the authenticated user is updated in place (`HTTP 200`, `"replaced": true`); otherwise a new entry is created (`HTTP 201`, `"replaced": false`).
- On `PATCH` / `PUT /api/v1/certificates/<name-or-id>`, only supplied fields are updated while unchanged files, bundle ID, and sharing settings are preserved. Manually replacing a certificate automatically stops any active auto-renewal on that bundle.
- `application/json` payloads are also supported using the same field names.

---

## Configuration & Data Storage

### Production (Alpine Linux Docker & Debian/Ubuntu `.deb` / Rust backend)

Environment variables (configured via `docker-compose.yml`, `docker run -e`, or `/etc/default/ssh-console`):

| Variable | Default | Description |
| --- | --- | --- |
| `PUID` | `1000` | *(Docker)* Runtime user ID for the server process and ownership of the mounted storage directory |
| `PGID` | `1000` | *(Docker)* Runtime group ID for the server process and ownership of the mounted storage directory |
| `TZ` | `UTC` | *(Docker)* Container timezone (e.g. `Europe/Berlin`, applied via `tzdata`) |
| `SSH_CONSOLE_STORAGE` | `./data` | *(Docker Compose)* Host directory bind-mounted to `/var/lib/ssh-console` (no named Docker volume needed) |
| `SSH_CONSOLE_PORT` | `3000` | Listen port (also supports `PORT`; automatically used by both Docker Compose port mapping and the built-in healthcheck, ideal for `network_mode: host`) |
| `SSH_CONSOLE_HOST` | `0.0.0.0` | Optional bind IP/host combined with `SSH_CONSOLE_PORT` (ignored if `SSH_CONSOLE_BIND` specifies a host) |
| `SSH_CONSOLE_BIND` | `0.0.0.0:3000` | Full listen address and port (e.g. `0.0.0.0:8080` or `127.0.0.1:8080`; overrides `SSH_CONSOLE_HOST`/`SSH_CONSOLE_PORT` and is used by the built-in healthcheck) |
| `SSH_CONSOLE_DATA_DIR` | `/var/lib/ssh-console` | Persistent directory for SQLite DB, vault key, and `known_hosts` |
| `SSH_CONSOLE_STATIC_DIR` | `/opt/ssh-console/dist` | Directory containing the built frontend assets |
| `RUST_LOG` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |

Persistent files in `/var/lib/ssh-console` (or your mounted host storage path):
- `ssh-console.sqlite` — SQLite (WAL mode; optional MariaDB/MySQL migration supported in **Admin → Database & Backup**) storing users, custom user groups & permissions, sessions, hashed API keys, SSH commands/workflows, servers (incl. jump hosts), certificates & auto-renewal configs, managed SSH CAs (encrypted private keys & passphrases), background jobs, SSO/2FA settings, and audit logs.
- `vault.key` (`0600`) — 256-bit AES-256-GCM master key used to encrypt stored SSH private keys, managed CA private keys, stored key/CA passphrases, TOTP secrets, and OIDC client secrets.
- `known_hosts` (`0600`) — Persistent per-user OpenSSH host-key registry for `StrictHostKeyChecking=accept-new`.

### Development (Node.js / Express)

- `data/trixiessh.json` — Local JSON store.
- `data/master.key` (`0600`) — Local AES-256-GCM master key (overrideable via `TRIXIESSH_MASTER_KEY`).
- `data/known_hosts` (`0600`) — Local OpenSSH host-key registry.

---

## Security Architecture

- **Private Keys, CAs & Passphrases at Rest**: Encrypted with **AES-256-GCM** using a dedicated server-side master key; plaintext private keys and passphrases are never returned to the browser.
- **Portable Encrypted Backups (`.sshbackup`)**: Admin-only configuration exports are encrypted with **PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM** with authenticated associated data, exclude active sessions, and re-encrypt all secrets under the destination instance's master key on initial-setup restore.
- **Zero-Exposure Cross-User Admin Overview**: Admins can audit, sign, or delete user certificates across accounts without ever viewing or exporting another user's private key.
- **Server-Side Group & CA Policy Enforcement**: Per-group permissions, CA assignments, Principals (`-n`), signature validities (`-V`), and automatic re-signing lead times are strictly enforced server-side and immediately reconciled when rights change.
- **Password & Passphrase Complexity**: All newly set account passwords, certificate passphrases, CA passphrases, and encrypted backup export passwords must be at least 8 characters long and satisfy at least 3 of 4 character classes (uppercase, lowercase, digits, special characters).
- **Ephemeral SSH Execution**: Private keys and optional `SSH_ASKPASS` helper scripts are written into a temporary `0700`/`0600` directory strictly for the duration of an OpenSSH invocation and wiped immediately afterwards.
- **Passwords**: Hashed with Argon2id (Rust backend) / scrypt with per-user salts (Express dev backend).
- **API Keys**: Generated with 256 bits of cryptographic entropy, displayed once on creation, and stored exclusively as **SHA-256** hashes.
- **Closed Registration & Locked Setup Restore**: Both `/api/setup` and `/api/setup/restore` are permanently locked once an administrator account exists.

---

## License

This project is licensed under the **MIT License** — see the [LICENSE](./LICENSE) file for details.

You are free to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of this software, provided that the copyright notice and license terms are included in all copies or substantial portions of the software. The software is provided "as is", without warranty of any kind.
