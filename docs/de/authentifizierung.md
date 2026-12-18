---
title: Authentifizierung, Gruppen, SSO & 2FA
lang: de
alt_url: /en/authentication.html
---

# Authentifizierung, Benutzergruppen, SSO & 2FA

SSH Console ist für interne Infrastruktur- und Betriebsteams konzipiert: Es gibt **keine öffentliche Selbstregistrierung**, alle neuen Passwörter unterliegen festen **Komplexitätsregeln**, und Administratoren können **Benutzergruppen mit feingranularen Rechten**, **OIDC/OAuth-2.0-SSO**, **Zwei-Faktor-Authentifizierung (TOTP & FIDO2)** und **Passkeys** flexibel kombinieren.

---

## Ersteinrichtung & Benutzerverwaltung

1. **Einmalige Admin-Ersteinrichtung oder Backup-Wiederherstellung**: Beim ersten Aufruf erscheint der Einrichtungsassistent mit zwei Optionen: **Neu einrichten** (Instanzname und erstes `admin`-Konto anlegen) oder **Backup importieren** (vollständige verschlüsselte `.sshbackup`-Exportdatei einer bestehenden Instanz mit Export-Passwort einspielen). Direkt nach erfolgreichem Abschluss werden sowohl `/api/setup` als auch `/api/setup/restore` dauerhaft gesperrt.
2. **Benutzerverwaltung**: Administratoren verwalten alle Konten unter **Admin → Benutzer**:
   - Lokale Benutzer anlegen, einer **Benutzergruppe** zuordnen (z. B. `Administratoren`, `Standard-Benutzer` oder eigene Gruppen), Anzeigename, E-Mail und Standard-SSH-Benutzer pflegen.
   - Passwörter zurücksetzen, Konten aktivieren/deaktivieren oder löschen.
   - Bei Geräteverlust 2FA und Passkeys eines Benutzers mit einem Klick zurücksetzen (`POST /api/admin/users/:id/reset-auth`).
3. **Datenschutz & Admin-Freigaben**:
   - Alle Befehle, Server, Kategorien, Zertifikate und Ausführungs-Logs sind standardmäßig **privat** für ihren Ersteller.
   - Administratoren können eigene **Befehle**, **Server** und **Zertifikate** gezielt für **ausgewählte Benutzer** oder **alle Benutzer** freigeben.
   - Bei geteilten Zertifikaten werden niemals private Schlüssel oder gespeicherte Passphrases offengelegt – Benutzer können sie lediglich zur SSH-Ausführung bzw. Shell-Verbindung verwenden.
4. **Persönlicher verschlüsselter Export & Import (`.sshuserbackup`)**:
   - Unter **Konto & Sicherheit** kann jeder Benutzer **ausschließlich seine eigenen** Server (IPs, Kategorien & Jumphosts), SSH-Befehle/Workflows und SSH-Zertifikate/Schlüssel als passwortgeschütztes `.sshuserbackup`-Archiv (**PBKDF2-HMAC-SHA256 mit 600.000 Iterationen + AES-256-GCM**) exportieren. Mit dem Benutzer geteilte Ressourcen anderer Konten werden strikt ausgeschlossen.
   - Das Archiv ist **benutzerunabhängig**: Jeder andere Benutzer (auf derselben oder einer anderen Instanz) kann die Datei unter **Konto & Sicherheit → Export-Archiv importieren** mit dem Export-Passwort in sein eigenes Konto übernehmen. Dabei werden neue IDs vergeben, alle Geheimnisse lokal neu verschlüsselt und die Berechtigungen der eigenen Benutzergruppe serverseitig geprüft.

---

## Passwort- & Passphrase-Komplexitätsrichtlinie

Für alle neu vergebenen Passwörter – einschließlich **Ersteinrichtung**, **Benutzeranlage**, **Passwortänderung / -reset**, **Zertifikatspassphrases** (bei Erzeugung, Upload und Aktualisierung), **CA-Passphrases** sowie **Passwörtern für verschlüsselte Konfigurations-Backups** – gilt serverseitig und in der Oberfläche dieselbe Richtlinie:

- **Pflicht:** Mindestens **8 Zeichen** Gesamtlänge.
- **Zeichenklassen (mindestens 3 von 4 erforderlich):**
  1. Mindestens ein **Kleinbuchstabe** (`a–z`)
  2. Mindestens ein **Großbuchstabe** (`A–Z`)
  3. Mindestens eine **Ziffer** (`0–9`)
  4. Mindestens ein **Sonderzeichen** (z. B. `!@#$%^&*...`)

Während der Eingabe zeigt die Oberfläche live an, welche Kriterien bereits erfüllt sind.

---

## Benutzergruppen & feingranulare Berechtigungen

Unter **Admin → Benutzer → Benutzergruppen** verwalten Administratoren neben den Systemgruppen (**Administratoren** – unveränderlich mit Vollzugriff – und **Standard-Benutzer**) beliebig viele eigene Benutzergruppen. Über Schnellvorlagen (*Standard*, *Vollzugriff*, *Minimal-Operator*) lassen sich typische Profile mit einem Klick vorbelegen.

### Verfügbare Gruppenrechte

| Bereich | Berechtigungen |
| --- | --- |
| **Server & Verbindung** | Eigene Server (IPs) & Kategorien verwalten · Interaktive SSH-Shell nutzen · Beliebige Ad-hoc-IPs in der SSH-Shell zulassen · SSH-Befehle ausführen |
| **SSH-Befehle** | Einzelbefehle anlegen · Einfache Befehlsketten anlegen · Komplexe JSON-Workflows anlegen |
| **SSH-Schlüssel, Zertifikate & CA** | Zertifikate/Schlüssel hochladen · Eigene signierte `zertifikat-cert.pub`-Dateien hochladen · SSH-Schlüssel in der App erzeugen · **Zertifikatspasswort erzwingen** · **Speichern von Zertifikatspasswörtern erlauben** · **Eigene Zertifikate mit zugewiesener CA selbst signieren** · **Automatische Neuzertifizierung erlauben** |
| **API, Freigaben & Logs** | Persönliche API-Keys (`curl`-API) nutzen · Eigene Ressourcen freigeben · Eigene Ausführungs-Logs einsehen |

### CA-Zuweisungen pro Benutzergruppe & CA

Innerhalb jeder Nicht-Admin-Benutzergruppe lassen sich **eine oder mehrere SSH-CAs** gezielt für die Benutzer-Selbstsignierung zuweisen. Für **jede Kombination aus Gruppe und CA** legt der Administrator verbindlich fest:

1. **Erlaubte Principals (`-n`)**: Kommagetrennte Liste zulässiger SSH-Benutzernamen (z. B. `deploy, debian`) sowie optional die Checkbox **Eigenen Benutzernamen des Anwenders automatisch zu `-n` hinzufügen**.
2. **Gültigkeit der Signatur (`-V`)**: Wahl aus Schnellvorlagen (`+1h`, `+8h`, `+24h`, `+3d`, `+7d`, `+14d`, `+30d`, `+90d`, `+52w`, `forever`) oder **benutzerdefinierter OpenSSH-Dauer** (z. B. `+12h`, `+45d`, `+2w`).
3. **Automatisch neusignieren ab (Vorlaufzeit vor Ablauf)**:
   - **Automatisch (ab 20 % vor Ablauf)** – passt sich dynamisch an die jeweilige Laufzeit an.
   - **Feste Vorlaufzeiten** (`15 Min.` bis `30 Tage` vor Ablauf) oder **benutzerdefinierte Minuten, Stunden oder Tage**.
   - Die Vorlaufzeit wird serverseitig gegen die Signatur-Gültigkeit geprüft (muss stets kürzer als `-V` sein; bei `forever` ist automatische Neusignierung deaktiviert).

> **Verbindliche Richtlinie:** Benutzer können weder `-n`, noch `-V`, noch den Startzeitpunkt der automatischen Neusignierung eigenständig ändern. Ändert ein Administrator später Gruppenrechte oder CA-Parameter, werden bestehende automatische Benutzer-Neuzertifizierungen **sofort angepasst** bzw. bei Rechteentzug (oder Umstellung auf `forever`) **unmittelbar widerrufen**.

---

## OIDC / OAuth 2.0 Single Sign-On (SSO)

Die Einrichtung erfolgt unter **Admin → Anmeldung & SSO**. SSH Console verwendet den **Authorization Code Flow mit PKCE (`S256`)**, **OIDC-Nonce-Bindung** sowie **kryptografischer JWKS-Signaturprüfung der ID-Tokens** und unterstützt jeden standardkonformen Identity Provider – darunter **Pocket ID (inkl. Post-Quantum-Signaturalgorithmen `ML-DSA-65` und `ML-DSA-87` gemäß NIST FIPS 204 / RFC 9964 `AKP`-JWK)**, Keycloak, Authentik, Microsoft Entra ID, Google Workspace, Okta, GitLab und Zitadel.

Unterstützte ID-Token-Signaturalgorithmen: **`ML-DSA-65`**, **`ML-DSA-87`** (Post-Quantum), sowie **`RS256/384/512`**, **`PS256/384/512`**, **`ES256/384/512`** und **`EdDSA`**. Unsignierte Tokens (`alg=none`) oder nicht übereinstimmende `iss`/`aud`/`nonce`/`exp`-Claims werden serverseitig abgelehnt; bei Schlüsselrotationen (z. B. `pocket-id key-rotate --alg ML-DSA-65`) wird der JWKS-Cache automatisch einmalig aktualisiert.

### Einrichtungsschritte

1. Unter **Öffentliche URL** die externe HTTPS-Adresse eintragen (z. B. `https://ssh.example.net`).
2. Die angezeigte **Callback-URL** (`https://ssh.example.net/api/auth/sso/callback`) kopieren und im Identity Provider als zulässige Redirect-URI hinterlegen. Für **Single Sign-Out (Abmeldung beim SSO-Anbieter)** zusätzlich die angezeigte **Logout Callback-URL** (`https://ssh.example.net/api/auth/sso/logout-callback`) im Identity Provider eintragen (z. B. in Pocket ID unter **Logout Callback URLs**).
3. **Issuer-URL** eintragen (z. B. `https://id.example.net` für Pocket ID oder `https://idp.example.net/realms/infra`) und auf **Endpunkte automatisch laden** klicken, um Authorization-, Token-, UserInfo-, **JWKS-URL** und **Logout-URL (`end_session_endpoint`)** sowie gemeldete Post-Quantum-Algorithmen automatisch zu übernehmen.
4. **Client-ID**, **Client-Secret** (wird mit AES-256-GCM verschlüsselt gespeichert), **Anzeigename des Anbieters** und **Scopes** (Standard: `openid profile email`) hinterlegen.
5. Optional: **Neue Benutzer bei erstem SSO-Login automatisch anlegen** aktivieren (neue Konten erhalten immer die Standardgruppe `Standard-Benutzer`, niemals `admin`).
6. Speichern und **SSO-Verbindung jetzt testen** ausführen, um einen echten Anmeldedurchlauf inklusive Signaturprüfung zu verifizieren (der erkannte Signaturalgorithmus, z. B. `ML-DSA-65 (Post-Quantum)`, wird im Status angezeigt).

### Automatische Weiterleitung, Single Sign-Out & Aussperrschutz (Anti-Lockout)

- **Aussperrschutz:** Die Option **Lokale Anmeldung abschalten (nur SSO erlauben)** lässt sich erst aktivieren, *nachdem* ein erfolgreicher SSO-Verbindungstest protokolliert wurde (`ssoTestedAt`). So können sich Administratoren nicht versehentlich durch eine fehlerhafte IdP-Konfiguration aussperren.
- **Sofortige SSO-Weiterleitung:** Ist SSO aktiv und die lokale Anmeldung deaktiviert, leitet SSH Console Besucher beim Aufruf automatisch direkt zum SSO-Anmeldeprozess weiter. Nach einer bewussten Abmeldung (`?sso_logged_out=1`) oder bei einem SSO-Fehler (`?sso_error=...`) wird die automatische Weiterleitung einmalig pausiert, um Endlosschleifen zu verhindern.
- **Abmeldung beim SSO-Anbieter (OIDC RP-Initiated Logout):** Beim Klick auf **Abmelden** beendet SSH Console die lokale Sitzung und leitet SSO-Benutzer direkt per Top-Level-`GET`-Weiterleitung zum `end_session_endpoint` des Anbieters (z. B. Pocket ID `/api/oidc/end-session`) weiter. Dadurch bleiben `SameSite=Lax`-Sitzungscookies des Identity Providers erhalten; `id_token_hint` (inkl. `ML-DSA-65`/`ML-DSA-87`), `client_id` und `post_logout_redirect_uri` werden direkt übergeben.

---

## Zwei-Faktor-Authentifizierung (2FA)

Unter **Admin → Anmeldung & SSO** können Administratoren:
- **2FA aktivieren**: Benutzer können ihren lokalen Login freiwillig mit 2FA absichern.
- **2FA erzwingen**: Alle Benutzer mit lokalem Login müssen 2FA direkt nach dem Anmelden einrichten, bevor Zugriff auf Dashboard, SSH-Shell, Server, Befehle oder Zertifikate gewährt wird.

### Unterstützte zweite Faktoren

Benutzer verwalten ihre Faktoren selbst unter **Konto & Sicherheit**:
1. **Authenticator-App (TOTP)**
   - Standardisierte 6-stellige RFC-6238-Codes (z. B. Google Authenticator, Bitwarden, 1Password, KeePassXC, Aegis) per QR-Code oder manuellem Schlüssel.
   - Erzeugt bei Aktivierung **Einmal-Wiederherstellungscodes** (gehasht gespeichert; jeder Code ist einmalig nutzbar).
2. **Hardware-Sicherheitsschlüssel (FIDO2 / WebAuthn)**
   - Ein oder mehrere USB-/NFC-Sicherheitsschlüssel (z. B. YubiKey, SoloKey, Nitrokey).

---

## Passwortlose Passkeys (WebAuthn)

Administratoren können Passkeys unabhängig **aktivieren** und optional **erzwingen**:
- Benutzer registrieren unter **Konto & Sicherheit** discoverable WebAuthn-Zugangsdaten (Touch ID, Windows Hello, Android-/iOS-Passkeys, Passwortmanager-Passkeys oder residente FIDO2-Keys).
- Auf der Anmeldeseite genügt ein Klick auf **Mit Passkey anmelden** – ganz ohne Passwort.
- Mehrere Passkeys pro Konto können benannt, anhand des letzten Nutzungszeitpunkts geprüft und einzeln widerrufen werden.

> **Voraussetzung:** WebAuthn (Sicherheitsschlüssel & Passkeys) erfordert einen sicheren Kontext (`https://` mit gültigem Zertifikat oder `http://localhost` bei lokaler Entwicklung). Hinter einem Reverse-Proxy muss unter **Admin → Anmeldung & SSO** die passende **Öffentliche URL** gesetzt sein.

---

## Post-Quantum-Verschlüsselung (SSH Key Exchange / KEX)

Unter **Admin → Anmeldung & SSO** steht eine globale Richtlinie für **Post-Quantum-Hybrid-Schlüsselaustausch (KEX)** zur Verfügung, um SSH-Verbindungen gegen „Harvest Now, Decrypt Later“-Angriffe abzusichern:

- **Bevorzugt (Hybrid PQ + Fallback · Standard)**: Verwendet bevorzugt quantensichere Hybrid-KEX-Verfahren (`mlkem768x25519-sha256`, `sntrup761x25519-sha512` – entspricht dem modernen OpenSSH-Standard) und fällt bei älteren Ziel-Servern automatisch auf klassische Verfahren (`curve25519-sha256`, `diffie-hellman-group16/18-sha512`) zurück. Kann pro Server oder in den Sammeleinstellungen auf „Erzwungen“ verschärft werden.
- **Erzwungen (Nur Post-Quantum)**: Erlaubt ausschließlich Post-Quantum-Hybrid-KEX für alle Server, freien IPs und alle Hops in **Jumphost-Ketten** (`ProxyJump`). Diese globale Vorgabe kann pro Server nicht abgeschwächt werden.

Das Backend erkennt automatisch über `ssh -Q kex`, welche PQ-Algorithmen der installierte OpenSSH-Client unterstützt (z. B. OpenSSH ≥ 9.9 im Alpine-3.24-Docker-Image für `mlkem768x25519-sha256`).

### Funktionieren OpenSSH-Zertifikate & Principals?

**Ja — uneingeschränkt.** Alle CA-signierten OpenSSH-Benutzerzertifikate (`*-cert.pub`), **Principals (`-n`)**, Gültigkeitszeiträume (`-V`) und die automatische Re-Zertifizierung funktionieren zu 100 % unverändert über Post-Quantum-verschlüsselte Verbindungen. Der Grund: Post-Quantum-KEX sichert den **Schlüsselaustausch (Transport-Verschlüsselung)** ab, während Benutzerzertifikate und Principals auf der unabhängigen Authentifizierungsschicht arbeiten (Zertifikats-Signaturen bleiben gemäß aktuellem OpenSSH-Standard klassisch: Ed25519/ECDSA/RSA).

---

Weiter: **[Dashboard, Auto-Ping & BMC](./dashboard-ping-bmc.html)**
