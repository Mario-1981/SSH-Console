---
title: Troubleshooting & FAQ
lang: en
alt_url: /de/fehlerbehebung.html
---

# Troubleshooting & FAQ

---

## SSH Execution & Host Keys

### `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!`
- **Cause**: The target server's SSH host key changed (typically after an OS reinstall, VM rebuild, or IP reassignment).
- **Fix**: Verify the change is legitimate, then click **Reset Host Key** for that server in **My Servers (IPs)** (or purge it as an admin under **Admin → Authentication & SSO → Known Hosts**). On the next connection, the new host key will be trusted automatically.

### Command fails with `Passphrase erforderlich` / `Passphrase required`
- **Cause**: The selected private key is passphrase-encrypted and has no passphrase stored in SSH Console.
- **Fix**: Either enter the passphrase in the unlock field on the **Dashboard** / **SSH Shell** right before running, or save the passphrase encrypted under **SSH Keys & Certificates → Passphrase** (if permitted by your user group).

### `Permission denied (publickey)` when using a 3-file certificate
- Check on **SSH Keys & Certificates** that the certificate is **not expired** (`validBefore`) and that the server's **SSH User** (e.g. `root` or `deploy`) is listed in the certificate's **Principals (`-n`)**.
- Verify `/etc/ssh/sshd_config` on the target server contains `TrustedUserCAKeys /etc/ssh/ssh_user_ca.pub`, that its contents match the `ca.pub` from **Admin → CA Certificates**, and that `sshd` was reloaded.

---

## Certificates, CA Signing & Automatic Re-Certification

### Password or certificate passphrase is rejected
- **Cause**: The password complexity policy is not satisfied.
- **Fix**: Use at least **8 characters** and satisfy at least **3 of 4 character classes** (lowercase letters, uppercase letters, digits, special characters). This policy applies to user account passwords, certificate passphrases, and CA passphrases.

### Warning: “Existing `zertifikat-cert.pub` was signed by a different CA”
- **Cause**: One or more selected certificates already have a `zertifikat-cert.pub` whose CA fingerprint does not match the CA you selected for signing.
- **Fix**: Confirm that switching to the new CA is intended, then tick the confirmation checkbox in the warning box to allow overwriting.

### Automatic re-certification cannot be enabled or stopped automatically
- **Common causes**:
  - The chosen CA does **not have a stored passphrase on the server** (configure under **Admin → CA Certificates**).
  - The signature validity (`-V`) is set to **`forever`** (non-expiring certificates do not renew).
  - The user's group lacks **Self-signing** or **Allow automatic re-certification**, or the CA was unassigned from the group.
  - The certificate was manually replaced/uploaded, or the enabling administrator was deactivated or demoted.
- **Fix**: The exact revocation reason is shown directly on the certificate card. Once the group policy or stored CA passphrase is restored, re-sign the certificate with automatic re-certification checked.

### Saving a group fails due to an invalid auto-renewal lead time
- **Cause**: The configured per-group/per-CA auto-renewal lead time is greater than or equal to the signature validity (`-V`).
- **Fix**: Choose a lead time strictly shorter than the signature validity (for example, for `+24h` validity choose `6 hours` or `Automatic 20% before expiry`).

---

## Interactive SSH Shell

### WebSocket disconnects immediately or fails behind Nginx/Apache
- Ensure your reverse proxy forwards `Upgrade` and `Connection: upgrade` headers and has a long `proxy_read_timeout` (e.g. `3600s`). See [Installation & Docker](./installation.html#reverse-proxy-configuration-https--websockets).
- Serve SSH Console over HTTPS and configure **Public URL** with `https://...`.

---

## Ping Dashboard & BMC

### Dashboard shows `tcp-ping` instead of `icmp-ping`
- **Cause**: Either `ping` (`iputils-ping`) is not installed, or the runtime blocks raw sockets (for example due to custom container policies such as `no-new-privileges` / `cap_drop: ALL`). In the official Alpine Docker image and the included systemd unit (`CAP_NET_RAW`), native ICMP ping works out of the box without extra Compose capability flags.
- **Behavior**: SSH Console automatically falls back to a TCP connect probe on each server's SSH port (default `22`), which reliably confirms SSH reachability without needing raw sockets.

### Why is an offline IP checked less frequently than my configured interval?
- **Cause**: Adaptive **Offline Backoff** is active (default: after `5` consecutive offline pings, interval increases by `× 5`).
- **Fix**: As soon as the IP answers online again (auto or manual ping), it resets to the standard interval immediately. To adjust or disable backoff, set `After [0] × offline` in the Dashboard's **Auto-Ping Controls** bar (Admin only).

### Can I still ping a server manually if auto-ping is disabled?
- **Yes.** Global, account, and per-IP switches only pause *periodic* auto-ping. Clicking **Check** or **Check All** always runs an immediate reachability check—except for servers configured with an **SSH Jump Host**.

### Why is a server with a Jump Host never pinged and why is Auto-Ping locked?
- **Cause (by design):** Targets behind a Jump Host chain typically live in isolated private networks that the SSH Console host cannot reach directly over ICMP or TCP; direct probes would falsely show them as permanently offline.
- **Behavior:** Whenever one or more Jump Hosts are assigned to a server, both automatic and manual pings are skipped server-side and the Auto-Ping toggle is locked in the UI (status badge **Via Jump Host**). Removing the Jump Host chain re-enables ping controls.

---

## SSO, 2FA & Passkeys

### Passkeys, Security Keys, or Mobile PWA installation fail
- WebAuthn and the Service Worker required for **Mobile PWA installation (Android/iOS)** require **HTTPS** with a valid certificate (or `http://localhost` in development). Plain IP addresses over HTTP (e.g. `http://192.168.1.10:3000`) are rejected by browsers.
- Make sure **Admin → Authentication & SSO → Public URL** matches the exact origin in the browser address bar.
- On iPhone and iPad, install the PWA via **Safari → Share → Add to Home Screen**.

### SSO callback returns redirect URI mismatch
- Set **Public URL** under **Admin → Authentication & SSO** to your exact external URL (without trailing slash, e.g. `https://ssh.example.net`).
- Register `https://ssh.example.net/api/auth/sso/callback` verbatim in your Identity Provider.

### A user lost their 2FA device or Passkey
- Any administrator can go to **Admin → Users** and click **Reset 2FA / Passkeys** for that account. If 2FA/Passkeys are enforced, the user will be prompted to set them up fresh on their next login.

---

## Database, Backup & Vault

### What happens if `vault.key` is lost?
- **Critical:** `vault.key` encrypts all SSH private keys, managed CA private keys, stored key/CA passphrases, TOTP secrets, and the SSO client secret inside the local SQLite database. Without `vault.key`, a raw copy of `ssh-console.sqlite` cannot decrypt those entries and keys/CAs/secrets would have to be re-uploaded. Always back up `vault.key` alongside `ssh-console.sqlite` for file-level backups—or regularly export a portable password-protected `.sshbackup` archive under **Admin → Database & Backup**, which re-encrypts everything under the destination instance's master key on restore.

### Why is “Import Backup” only available during initial setup?
- **Security by design:** `/api/setup/restore` replaces the entire configuration (users, groups, servers, commands, SSH keys, CAs, SSO/2FA settings), so it is only enabled on a fresh, uninitialized instance and permanently locks (`403`) once initialized.
- **Restoring onto an existing instance:** Stop SSH Console, move or remove `ssh-console.sqlite` from the storage directory, start the instance again, and upload your `.sshbackup` archive with its export password in the setup wizard's **Import Backup** tab. If the password is wrong or the archive was tampered with, AES-256-GCM authentication fails and no partial data is written.
