---
title: Installation & Docker
lang: de
alt_url: /en/installation.html
---

# Installation & Betrieb

SSH Console steht als **Alpine-Linux-3.24-Docker-Image (inkl. GitHub Container Registry / GHCR)** sowie als natives **`.deb`-Paket für Debian, Ubuntu & Derivate** bereit und lässt sich zur lokalen Entwicklung zusätzlich direkt mit **Node.js** betreiben.

---

## Option 1: Docker & Docker Compose (Empfohlen für Container)

Das Repository enthält ein **eigenständiges 3-stufiges `Dockerfile`** auf Basis von **Alpine Linux 3.24** (baut das React-Frontend und das statische Rust-Backend, inkl. eingebautem Healthcheck sowie `PUID`/`PGID`/`TZ`-Unterstützung) und eine schlanke **`docker-compose.yml`**.

### Fertiges Image aus der GitHub Container Registry (GHCR) ziehen

Der Workflow `.github/workflows/release-docker.yml` baut und veröffentlicht Images automatisch unter `ghcr.io/<owner>/<repo>` bei jedem Push auf `main`, bei Version-Tags (`v*`, Multi-Arch `amd64` + `arm64`) oder per manuellem Start:

```bash
SSH_CONSOLE_IMAGE=ghcr.io/<owner>/<repo>:latest docker compose pull
SSH_CONSOLE_IMAGE=ghcr.io/<owner>/<repo>:latest docker compose up -d
```

### Lokal mit Docker Compose bauen & starten

```bash
# Optional: eigenen Host-Speicherpfad sowie UID/GID und Zeitzone setzen
SSH_CONSOLE_STORAGE=/srv/ssh-console PUID=1000 PGID=1000 TZ=Europe/Berlin docker compose up -d --build
```

Die mitgelieferte `docker-compose.yml` bindet direkt einen Host-Speicherpfad (`${SSH_CONSOLE_STORAGE:-./data}:/var/lib/ssh-console`) ohne benanntes Docker-Volume ein und verzichtet dank eingebautem Healthcheck und vorkonfiguriertem `ping` vollständig auf `cap_drop`, `cap_add`, `security_opt` oder eigene `healthcheck`-Blöcke.

### Direkt mit der Docker CLI bauen & starten

```bash
docker build -t ssh-console:latest .

docker run -d \
  --name ssh-console \
  --restart unless-stopped \
  -p 3000:3000 \
  -e PUID=1000 \
  -e PGID=1000 \
  -e TZ=Europe/Berlin \
  -v /pfad/zum/speicher:/var/lib/ssh-console \
  ssh-console:latest
```

> **Hinweis:** Über `PUID` und `PGID` übernimmt der Container automatisch Benutzer-ID, Gruppen-ID und Eigentumsrechte für den eingebundenen Host-Storage-Pfad (es wird kein benanntes Docker-Volume benötigt). `TZ` setzt die Zeitzone, und Healthcheck sowie natives ICMP-Ping sind bereits direkt im Container integriert.

### Betrieb mit `network_mode: host` und eigenem Port

Wenn der Container im Host-Netzwerk laufen soll (z. B. auf Port `8080`), lassen Sie `ports:` weg und setzen `SSH_CONSOLE_PORT`:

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
      SSH_CONSOLE_PORT: "8080" # alternativ: SSH_CONSOLE_BIND: "0.0.0.0:8080"
    volumes:
      - /pfad/zum/speicher:/var/lib/ssh-console
```

Der eingebaute Healthcheck erkennt `SSH_CONSOLE_PORT` bzw. `SSH_CONSOLE_BIND` automatisch.

---

## Option 2: Debian-, Ubuntu- & Derivate-`.deb`-Paket

Die bereitgestellten `.deb`-Pakete (automatisch gebaut über `.github/workflows/release-deb.yml`) funktionieren distributionsübergreifend auf **Debian 11/12/13**, **Ubuntu 20.04/22.04/24.04/25.04+**, **Linux Mint**, **Pop!_OS** und **Proxmox VE**:
- `ssh-console_*_amd64.deb`: statisch gelinktes `x86_64-unknown-linux-musl`-Binary (keine `glibc`-Versionsabhängigkeit).
- `ssh-console_*_all.deb`: universelles Paket mit Quelldateien, das bei der Installation automatisch lokal kompiliert (für `arm64` / andere Architekturen).

Laden Sie das aktuelle `.deb`-Paket aus den GitHub Releases herunter und installieren Sie es:

```bash
sudo apt update
sudo apt install ./ssh-console_*_amd64.deb
```

Das Paket führt automatisch folgende Schritte aus:
1. Installiert das Rust-Binary (`/usr/local/bin/ssh-console`) und das gebaute Web-Frontend (`/opt/ssh-console/dist`).
2. Installiert die benötigten Systempakete (`openssh-client` inkl. `ssh` & `ssh-keygen`, `iputils-ping`, `curl`, `ca-certificates`, `openssl`, `adduser`).
3. Legt den dedizierten Systembenutzer `ssh-console` sowie das Datenverzeichnis `/var/lib/ssh-console` (`0700`) an.
4. Installiert und startet die systemd-Unit `ssh-console.service`.

Status und Logs prüfen:

```bash
sudo systemctl status ssh-console
sudo journalctl -u ssh-console -f
```

Öffnen Sie anschließend `http://<server-ip>:3000` (bzw. Ihre HTTPS-Reverse-Proxy-Domain) im Browser und schließen Sie die einmalige Admin-Ersteinrichtung ab.

### `.deb`-Paket lokal bauen

Auf einem Debian-, Ubuntu- oder Derivat-System mit Node.js 20+ (das Skript baut das Release-Binary automatisch und installiert bei Bedarf eine aktuelle Rust-Toolchain >= 1.85):

```bash
npm install --legacy-peer-deps
npm run build
cd rust-app
./debian/build-deb.sh
```

---

## Option 3: Lokale Entwicklung (Node.js / Express)

Voraussetzungen: **Node.js 20+** (empfohlen 22) und OpenSSH-Client (`ssh` & `ssh-keygen` für Schlüssel-/CA-Erzeugung und Zertifikatssignierung).

```bash
npm install --legacy-peer-deps
npm run dev
```

Der Entwicklungsserver läuft unter **http://localhost:3000**.  
Typprüfung und Produktions-Build des Frontends:

```bash
npm run lint
npm run build
```

---

## Konfiguration

### Umgebungsvariablen (`/etc/default/ssh-console` oder Docker `environment`)

| Variable | Standard | Beschreibung |
| --- | --- | --- |
| `PUID` | `1000` | *(Docker)* Benutzer-ID (UID), unter der der Prozess läuft und Eigentümer des Storage-Pfads wird |
| `PGID` | `1000` | *(Docker)* Gruppen-ID (GID), unter der der Prozess läuft und Eigentümer des Storage-Pfads wird |
| `TZ` | `UTC` | *(Docker)* Zeitzone im Container (z. B. `Europe/Berlin`, `America/New_York`) |
| `SSH_CONSOLE_STORAGE` | `./data` | *(Docker Compose)* Host-Pfad, der direkt nach `/var/lib/ssh-console` eingebunden wird |
| `SSH_CONSOLE_PORT` | `3000` | Listen-Port (alternativ auch `PORT`; wirkt in Docker, `network_mode: host`, Compose-Port-Mapping und eingebautem Healthcheck) |
| `SSH_CONSOLE_HOST` | `0.0.0.0` | Optionale Bind-Adresse in Kombination mit `SSH_CONSOLE_PORT` |
| `SSH_CONSOLE_BIND` | `0.0.0.0:3000` | Vollständige Listen-Adresse + Port (z. B. `0.0.0.0:8080` oder `127.0.0.1:8080`; überschreibt `SSH_CONSOLE_HOST`/`SSH_CONSOLE_PORT` und wird vom Healthcheck genutzt) |
| `SSH_CONSOLE_DATA_DIR` | `/var/lib/ssh-console` | Verzeichnis für `ssh-console.sqlite`, `vault.key` und `known_hosts/` |
| `SSH_CONSOLE_STATIC_DIR` | `/opt/ssh-console/dist` | Verzeichnis mit dem gebauten Frontend |
| `SSH_CONSOLE_SRC_DIR` | `/opt/ssh-console/rust-src` | Optionales Verzeichnis für den Rust-Quellcode-Export |
| `RUST_LOG` | `info` | Log-Level (`error`, `warn`, `info`, `debug`) |

### Systemd-Härtung

Die mitgelieferte Unit `ssh-console.service` nutzt strenge systemd-Schutzmechanismen:
- Eigener unprivilegierter Benutzer `ssh-console`
- `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `LockPersonality=yes`
- `ReadWritePaths=/var/lib/ssh-console`
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`
- `AmbientCapabilities=CAP_NET_RAW` & `CapabilityBoundingSet=CAP_NET_RAW` (ermöglicht natives ICMP-Ping ohne Root-Rechte)

---

## Reverse-Proxy-Konfiguration (HTTPS & WebSockets)

> **Wichtig:** Für **WebAuthn-Sicherheitsschlüssel**, **Passkeys**, sichere Session-Cookies, **OIDC-SSO** sowie die **PWA-Installation auf Smartphones (Android/iOS)** ist im Produktivbetrieb **HTTPS zwingend erforderlich**. Da die interaktive SSH-Shell WebSockets (`/ws/shell`) verwendet, müssen die Upgrade-Header korrekt weitergeleitet werden.

### Nginx-Beispiel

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

        # WebSocket-Unterstützung für die interaktive SSH-Shell
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

### Caddy-Beispiel

```caddyfile
ssh.example.net {
    reverse_proxy 127.0.0.1:3000
}
```

Tragen Sie nach der HTTPS-Einrichtung Ihre öffentliche URL (z. B. `https://ssh.example.net`) unter **Admin → Anmeldung & SSO → Öffentliche URL** ein.

---

## Backup & Wiederherstellung

### Empfohlen: Verschlüsselter Konfigurationsexport über das Webinterface (`.sshbackup`)

Administratoren können die gesamte Konfiguration komfortabel und portierbar direkt im Browser sichern und bei einer Neuinstallation wiederherstellen – **ohne** die ursprüngliche `vault.key` mitkopieren zu müssen:

1. **Export erstellen (`Admin → Datenbank & Backup`)**:
   - Vergeben Sie ein starkes Export-Passwort (mind. 8 Zeichen, mind. 3 von 4 Zeichenklassen) und wählen Sie optional, ob die Ausführungsprotokolle (`logs`) mitexportiert werden sollen.
   - SSH Console exportiert Einstellungen, Benutzergruppen, Benutzerkonten (inkl. 2FA/Passkeys/API-Keys), Server inkl. Jumphost-Ketten & Kategorien, SSH-Befehle & JSON-Workflows, SSH-Zertifikate, verwaltete CAs sowie `known_hosts` und verschlüsselt das Archiv mit **PBKDF2-HMAC-SHA256 (600.000 Iterationen) + AES-256-GCM**. Aktive Sitzungen werden aus Sicherheitsgründen nicht exportiert.
2. **Bei der Erstkonfiguration wiederherstellen**:
   - Auf einer neuen, noch nicht eingerichteten Instanz wechseln Sie auf der Einrichtungsseite auf den Reiter **Backup importieren**.
   - Laden Sie die `.sshbackup`-Datei hoch, geben Sie das Export-Passwort ein und starten Sie die Wiederherstellung.
   - Alle enthaltenen Geheimnisse (SSH-Privatschlüssel, CA-Schlüssel, hinterlegte Passphrases, TOTP- und SSO-Secrets) werden automatisch unter dem neuen Master-Key der Zielinstanz neu verschlüsselt; anschließend ist die Anmeldung sofort mit den wiederhergestellten Konten möglich und das Setup dauerhaft gesperrt.

### Dateibasiertes Backup (Host / Volume)

Alle persistenten Daten liegen in `/var/lib/ssh-console` (bzw. im eingebundenen Host-Storage-Pfad):

| Datei | Wichtigkeit | Beschreibung |
| --- | --- | --- |
| `ssh-console.sqlite` (+ `-wal`/`-shm`) | **Kritisch** | Benutzer, Benutzergruppen, CA-Zuweisungen, Server (inkl. Jumphosts), Kategorien, Befehle & Workflows, verschlüsselte SSH-Zertifikate & verwaltete CAs, Auto-Renew-Konfigurationen, Hintergrund-Jobs, Audit-Logs, Einstellungen |
| `vault.key` (`0600`) | **Kritisch** | 256-Bit AES-256-GCM-Masterschlüssel. **Ohne diese Datei (oder ein `.sshbackup`-Archiv) können verschlüsselte SSH-Schlüssel, verwaltete CA-Schlüssel sowie hinterlegte Passphrases nicht mehr entschlüsselt werden!** |
| `known_hosts/` | Empfohlen | Benutzerbezogene SSH-Host-Key-Datenbanken |

#### Konsistentes Online-Backup (Debian/Ubuntu-Host)

```bash
sudo mkdir -p /var/backups/ssh-console
sudo sqlite3 /var/lib/ssh-console/ssh-console.sqlite \
  ".backup '/var/backups/ssh-console/ssh-console.sqlite'"
sudo cp -p /var/lib/ssh-console/vault.key /var/backups/ssh-console/vault.key
sudo chmod 0600 /var/backups/ssh-console/vault.key
```

#### Dateibasierte Wiederherstellung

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

Weiter: **[Authentifizierung, Gruppen, SSO & 2FA](./authentifizierung.html)**
