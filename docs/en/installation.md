---
title: Installation & Docker
lang: en
alt_url: /de/installation.html
---

# Installation & Deployment

SSH Console is packaged as an **Alpine Linux 3.24 Docker image (incl. GitHub Container Registry / GHCR)** and as a native **`.deb` package for Debian, Ubuntu & derivatives**, and can also run with **Node.js** for local development.

---

## Option 1: Docker & Docker Compose (Recommended for Containers)

The repository includes a **self-contained 3-stage `Dockerfile`** based on **Alpine Linux 3.24** (building both the React frontend and static Rust backend, with built-in healthcheck and `PUID`/`PGID`/`TZ` support) and a clean **`docker-compose.yml`**.

### Pull Pre-Built Image from GitHub Container Registry (GHCR)

GitHub Actions (`.github/workflows/release-docker.yml`) automatically builds and publishes images to `ghcr.io/<owner>/<repo>` on pushes to `main`, version tags (`v*`, multi-arch `amd64` + `arm64`), or manual dispatch:

```bash
SSH_CONSOLE_IMAGE=ghcr.io/<owner>/<repo>:latest docker compose pull
SSH_CONSOLE_IMAGE=ghcr.io/<owner>/<repo>:latest docker compose up -d
```

### Build Locally with Docker Compose

```bash
# Optional: configure host storage path, UID/GID, and timezone
SSH_CONSOLE_STORAGE=/srv/ssh-console PUID=1000 PGID=1000 TZ=Europe/Berlin docker compose up -d --build
```

The included `docker-compose.yml` bind-mounts a direct host storage path (`${SSH_CONSOLE_STORAGE:-./data}:/var/lib/ssh-console`) with no named Docker volume required, and needs no `cap_drop`, `cap_add`, `security_opt`, or external `healthcheck` sections thanks to the container's built-in healthcheck and preconfigured `ping`.

### Run Directly with Docker CLI

```bash
docker build -t ssh-console:latest .

docker run -d \
  --name ssh-console \
  --restart unless-stopped \
  -p 3000:3000 \
  -e PUID=1000 \
  -e PGID=1000 \
  -e TZ=Europe/Berlin \
  -v /path/to/storage:/var/lib/ssh-console \
  ssh-console:latest
```

> **Tip:** `PUID` and `PGID` automatically map the container user/group and ownership of the mounted host storage directory (no named Docker volume required). `TZ` sets the container timezone, and both the HTTP healthcheck and native ICMP ping are built directly into the image.

### Running with `network_mode: host` and a Custom Port

To run the container in host networking mode on a custom port (e.g. `8080`), omit `ports:` and set `SSH_CONSOLE_PORT`:

```yaml
services:
  ssh-console:
    image: ghcr.io/<owner>/<repo>:latest
    container_name: ssh-console
    restart: unless-stopped
    network_mode: host
    environment:
      PUID: "1000"
      PGID: "1000"
      TZ: "Europe/Berlin"
      SSH_CONSOLE_PORT: "8080" # or SSH_CONSOLE_BIND: "0.0.0.0:8080"
    volumes:
      - /path/to/storage:/var/lib/ssh-console
```

The built-in container healthcheck automatically honors `SSH_CONSOLE_PORT` and `SSH_CONSOLE_BIND`.

---

## Option 2: Debian, Ubuntu & Derivatives `.deb` Package

The published `.deb` packages (built automatically by `.github/workflows/release-deb.yml`) work across **Debian 11/12/13**, **Ubuntu 20.04/22.04/24.04/25.04+**, **Linux Mint**, **Pop!_OS**, and **Proxmox VE**:
- `ssh-console_*_amd64.deb`: statically linked `x86_64-unknown-linux-musl` binary (no `glibc` version coupling).
- `ssh-console_*_all.deb`: universal source-based package that compiles locally during installation (for `arm64` / other architectures).

Download the latest `.deb` package from GitHub Releases and install it:

```bash
sudo apt update
sudo apt install ./ssh-console_*_amd64.deb
```

The package automatically:
1. Installs the Rust binary at `/usr/local/bin/ssh-console` and the web frontend at `/opt/ssh-console/dist`.
2. Installs required runtime packages (`openssh-client` incl. `ssh` & `ssh-keygen`, `iputils-ping`, `curl`, `ca-certificates`, `openssl`, `adduser`).
3. Creates the dedicated system user `ssh-console` and data directory `/var/lib/ssh-console` (`0700`).
4. Installs and enables `ssh-console.service`.

Check service status and logs:

```bash
sudo systemctl status ssh-console
sudo journalctl -u ssh-console -f
```

Open `http://<server-ip>:3000` (or your HTTPS reverse proxy URL) and complete the one-time administrator setup.

### Build the `.deb` Package Locally

On any Debian, Ubuntu, or derivative machine with Node.js 20+ (the build script compiles the release binary automatically and installs Rust >= 1.85 if needed):

```bash
npm install --legacy-peer-deps
npm run build
cd rust-app
./debian/build-deb.sh
```

---

## Option 3: Local Development (Node.js / Express)

Prerequisites: **Node.js 20+** (22 recommended) and OpenSSH client (`ssh` & `ssh-keygen` for key/CA generation and certificate signing).

```bash
npm install --legacy-peer-deps
npm run dev
```

The development server listens on **http://localhost:3000**.  
Type-checking and production frontend build:

```bash
npm run lint
npm run build
```

---

## Configuration Reference

### Environment Variables (`/etc/default/ssh-console` or Docker `environment`)

| Variable | Default | Description |
| --- | --- | --- |
| `PUID` | `1000` | *(Docker)* User ID (UID) running the service and owning the storage path |
| `PGID` | `1000` | *(Docker)* Group ID (GID) running the service and owning the storage path |
| `TZ` | `UTC` | *(Docker)* Container timezone (e.g. `Europe/Berlin`, `America/New_York`) |
| `SSH_CONSOLE_STORAGE` | `./data` | *(Docker Compose)* Host directory bind-mounted directly to `/var/lib/ssh-console` |
| `SSH_CONSOLE_PORT` | `3000` | Listen port (also accepts `PORT`; works in Docker, `network_mode: host`, Compose port mapping, and the built-in healthcheck) |
| `SSH_CONSOLE_HOST` | `0.0.0.0` | Optional bind IP/host combined with `SSH_CONSOLE_PORT` |
| `SSH_CONSOLE_BIND` | `0.0.0.0:3000` | Full listen address and port (e.g. `0.0.0.0:8080` or `127.0.0.1:8080`; overrides `SSH_CONSOLE_HOST`/`SSH_CONSOLE_PORT` and is used by the built-in healthcheck) |
| `SSH_CONSOLE_DATA_DIR` | `/var/lib/ssh-console` | Directory for `ssh-console.sqlite`, `vault.key`, and `known_hosts/` |
| `SSH_CONSOLE_STATIC_DIR` | `/opt/ssh-console/dist` | Directory containing the built frontend assets |
| `SSH_CONSOLE_SRC_DIR` | `/opt/ssh-console/rust-src` | Optional Rust source bundle directory |
| `RUST_LOG` | `info` | Log level (`error`, `warn`, `info`, `debug`) |

### Systemd Hardening

The included `ssh-console.service` enforces strict systemd sandboxing:
- Dedicated unprivileged user `ssh-console`
- `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `LockPersonality=yes`
- `ReadWritePaths=/var/lib/ssh-console`
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`
- `AmbientCapabilities=CAP_NET_RAW` & `CapabilityBoundingSet=CAP_NET_RAW` (enables native ICMP ping without root privileges)

---

## Reverse Proxy Configuration (HTTPS & WebSockets)

> **Important:** HTTPS is **required** in production for **WebAuthn Security Keys**, **Passkeys**, secure session cookies, **OIDC SSO**, and **installing the Mobile PWA (Android/iOS)**. Because the interactive SSH Shell uses WebSockets (`/ws/shell`), ensure WebSocket upgrade headers are forwarded.

### Nginx Example

```nginx
server {
    listen 443 ssl http2;
    server_name ssh.example.net;

    ssl_certificate     /etc/letsencrypt/live/ssh.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ssh.example.net/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support for the interactive SSH Shell
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### Caddy Example

```caddyfile
ssh.example.net {
    reverse_proxy 127.0.0.1:3000
}
```

After setting up HTTPS, enter your public URL (e.g. `https://ssh.example.net`) in **Admin → Authentication & SSO → Public URL**.

---

## Backup & Restore

### Recommended: Password-Encrypted Configuration Export via Web UI (`.sshbackup`)

Administrators can export the entire configuration directly from the browser as a portable encrypted archive and restore it on any fresh installation — **without** needing to copy the original `vault.key`:

1. **Create an Export (`Admin → Database & Backup`)**:
   - Enter a strong export password (minimum 8 characters, at least 3 of 4 character classes) and choose whether to include execution audit logs.
   - SSH Console packages all settings, user groups, users (incl. 2FA/Passkeys/API keys), servers incl. jump host chains & categories, SSH commands & JSON workflows, SSH certificates, managed CAs, and `known_hosts`, encrypted with **PBKDF2-HMAC-SHA256 (600,000 iterations) + AES-256-GCM**. Active sessions are excluded for security.
2. **Restore During Initial Setup**:
   - On a fresh, uninitialized instance, switch to the **Import Backup** tab on the initial setup page.
   - Upload the `.sshbackup` file, enter the export password, and click restore.
   - All secrets (SSH private keys, CA private keys, stored passphrases, TOTP and SSO secrets) are automatically re-encrypted under the new instance's master key. Setup locks permanently immediately afterwards and you can log in with your restored accounts.

### File-Level Backup (Host / Volume)

All persistent state lives in `/var/lib/ssh-console` (or your mounted host storage directory):

| File | Importance | Description |
| --- | --- | --- |
| `ssh-console.sqlite` (+ `-wal`/`-shm`) | **Critical** | Users, user groups, CA assignments, servers (incl. jump hosts), categories, commands & workflows, encrypted SSH certificates & managed CAs, auto-renewal configs, background jobs, audit logs, settings |
| `vault.key` (`0600`) | **Critical** | 256-bit AES-256-GCM master key. **Without this file (or a `.sshbackup` archive), encrypted SSH private keys, managed CA keys, and stored passphrases cannot be decrypted!** |
| `known_hosts/` | Recommended | Per-user SSH host key trust databases |

#### Consistent Online Backup (Debian/Ubuntu Host)

```bash
sudo mkdir -p /var/backups/ssh-console
sudo sqlite3 /var/lib/ssh-console/ssh-console.sqlite \
  ".backup '/var/backups/ssh-console/ssh-console.sqlite'"
sudo cp -p /var/lib/ssh-console/vault.key /var/backups/ssh-console/vault.key
sudo chmod 0600 /var/backups/ssh-console/vault.key
```

#### File-Level Restore

```bash
sudo systemctl stop ssh-console
sudo cp /var/backups/ssh-console/ssh-console.sqlite /var/lib/ssh-console/ssh-console.sqlite
sudo cp /var/backups/ssh-console/vault.key /var/lib/ssh-console/vault.key
sudo rm -f /var/lib/ssh-console/ssh-console.sqlite-wal /var/lib/ssh-console/ssh-console.sqlite-shm
sudo chown -R ssh-console:ssh-console /var/lib/ssh-console
sudo chmod 0600 /var/lib/ssh-console/vault.key
sudo systemctl start ssh-console
```

---

Next: **[Authentication, Groups, SSO & 2FA](./authentication.html)**
