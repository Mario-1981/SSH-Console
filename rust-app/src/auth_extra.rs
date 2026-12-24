use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use fips204::ml_dsa_65;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

pub const SUPPORTED_OIDC_SIGNING_ALGS: &[&str] = &[
    "ML-DSA-65",
    "ML-DSA-87",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
];

pub fn is_post_quantum_oidc_alg(alg: &str) -> bool {
    matches!(alg, "ML-DSA-65" | "ML-DSA-87")
}

// ── Pure-Rust RFC 3174 SHA-1 + HMAC-SHA1 + Base32 + RFC 6238 TOTP ───────────

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&i_key_pad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&o_key_pad);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    for &b in data {
        value = (value << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            out.push(BASE32_ALPHABET[((value >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((value << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '=' || ch == '-' {
            continue;
        }
        let up = ch.to_ascii_uppercase() as u8;
        let idx = BASE32_ALPHABET
            .iter()
            .position(|&c| c == up)
            .ok_or_else(|| "Ungültiges Base32-Zeichen im TOTP-Schlüssel.".to_string())?;
        value = (value << 5) | (idx as u32);
        bits += 5;
        if bits >= 8 {
            out.push(((value >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }
    Ok(out)
}

pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn build_otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
    let label = format!("{}:{}", url_encode(issuer), url_encode(account));
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
        label,
        url_encode(secret),
        url_encode(issuer)
    )
}

fn totp_at_counter(secret_bytes: &[u8], counter: u64) -> String {
    let hmac = hmac_sha1(secret_bytes, &counter.to_be_bytes());
    let offset = (hmac[19] & 0x0f) as usize;
    let code = (((hmac[offset] & 0x7f) as u32) << 24)
        | ((hmac[offset + 1] as u32) << 16)
        | ((hmac[offset + 2] as u32) << 8)
        | (hmac[offset + 3] as u32);
    format!("{:06}", code % 1_000_000)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn verify_totp_code(secret_b32: &str, raw_code: &str) -> bool {
    let digits: String = raw_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 6 {
        return false;
    }
    let Ok(secret_bytes) = base32_decode(secret_b32) else {
        return false;
    };
    let now_step = (Utc::now().timestamp().max(0) as u64) / 30;
    for delta in -1i64..=1i64 {
        let step = (now_step as i64 + delta).max(0) as u64;
        let expected = totp_at_counter(&secret_bytes, step);
        if ct_eq(expected.as_bytes(), digits.as_bytes()) {
            return true;
        }
    }
    false
}

pub fn hash_recovery_code(raw: &str) -> String {
    let normalized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

pub fn generate_recovery_codes(count: usize) -> (Vec<String>, Vec<String>) {
    let mut plain = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let h = hex::encode(bytes).to_uppercase();
        let formatted = format!("{}-{}", &h[0..4], &h[4..8]);
        hashes.push(hash_recovery_code(&formatted));
        plain.push(formatted);
    }
    (plain, hashes)
}

// ── Ephemeral In-Memory Challenge Stores ────────────────────────────────────

#[derive(Debug, Clone)]
pub struct SsoStateEntry {
    pub mode: String, // "login" | "test"
    pub code_verifier: String,
    pub nonce: Option<String>,
    pub redirect_uri: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct TwoFactorTicketEntry {
    pub user_id: String,
    pub webauthn_challenge: Option<String>,
    pub expires_at: i64,
    pub failed_attempts: u32,
}

#[derive(Debug, Clone)]
pub struct PendingTotpEntry {
    pub secret: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct WebAuthnChallengeEntry {
    pub challenge: String,
    pub user_id: Option<String>,
    pub kind: String, // "security-key" | "passkey" | "passkey-login"
    pub name: String,
    pub rp_id: String,
    pub origin: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct SsoSessionHintEntry {
    pub id_token: Option<String>,
    pub expires_at: i64,
}

#[derive(Default)]
pub struct AuthChallengeStore {
    sso_states: Mutex<HashMap<String, SsoStateEntry>>,
    sso_session_hints: Mutex<HashMap<String, SsoSessionHintEntry>>,
    two_factor_tickets: Mutex<HashMap<String, TwoFactorTicketEntry>>,
    pending_totp: Mutex<HashMap<String, PendingTotpEntry>>,
    webauthn: Mutex<HashMap<String, WebAuthnChallengeEntry>>,
}

fn random_b64url(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl AuthChallengeStore {
    pub fn create_sso_state(
        &self,
        mode: &str,
        redirect_uri: &str,
        include_nonce: bool,
    ) -> (String, String, Option<String>) {
        let now = Utc::now().timestamp();
        let state = random_b64url(24);
        let code_verifier = random_b64url(32);
        let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let nonce = if include_nonce {
            Some(random_b64url(24))
        } else {
            None
        };
        let mut guard = self.sso_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(
            state.clone(),
            SsoStateEntry {
                mode: mode.to_string(),
                code_verifier,
                nonce: nonce.clone(),
                redirect_uri: redirect_uri.to_string(),
                expires_at: (Utc::now() + Duration::minutes(10)).timestamp(),
            },
        );
        (state, code_challenge, nonce)
    }

    pub fn consume_sso_state(&self, state: &str) -> Option<SsoStateEntry> {
        let now = Utc::now().timestamp();
        let mut guard = self.sso_states.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(state).filter(|v| v.expires_at > now)
    }

    pub fn store_sso_session_hint(&self, session_token: &str, id_token: Option<&str>) {
        if session_token.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();
        let mut guard = self
            .sso_session_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        if guard.len() >= 5000 {
            if let Some(first_key) = guard.keys().next().cloned() {
                guard.remove(&first_key);
            }
        }
        guard.insert(
            session_token.to_string(),
            SsoSessionHintEntry {
                id_token: id_token
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                expires_at: (Utc::now() + Duration::hours(24)).timestamp(),
            },
        );
    }

    pub fn consume_sso_session_hint(&self, session_token: &str) -> Option<Option<String>> {
        if session_token.is_empty() {
            return None;
        }
        let now = Utc::now().timestamp();
        let mut guard = self
            .sso_session_hints
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard
            .remove(session_token)
            .filter(|v| v.expires_at > now)
            .map(|v| v.id_token)
    }

    pub fn create_2fa_ticket(&self, user_id: &str, webauthn_challenge: Option<String>) -> String {
        let now = Utc::now().timestamp();
        let ticket = random_hex(24);
        let mut guard = self
            .two_factor_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(
            ticket.clone(),
            TwoFactorTicketEntry {
                user_id: user_id.to_string(),
                webauthn_challenge,
                expires_at: (Utc::now() + Duration::minutes(5)).timestamp(),
                failed_attempts: 0,
            },
        );
        ticket
    }

    pub fn peek_2fa_ticket(&self, ticket: &str) -> Option<TwoFactorTicketEntry> {
        let now = Utc::now().timestamp();
        let mut guard = self
            .two_factor_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.get(ticket).cloned()
    }

    pub fn record_failed_2fa_attempt(&self, ticket: &str) -> bool {
        const MAX_2FA_ATTEMPTS: u32 = 5;
        let now = Utc::now().timestamp();
        let mut guard = self
            .two_factor_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        if let Some(entry) = guard.get_mut(ticket) {
            entry.failed_attempts = entry.failed_attempts.saturating_add(1);
            if entry.failed_attempts >= MAX_2FA_ATTEMPTS {
                guard.remove(ticket);
                return true;
            }
            false
        } else {
            true
        }
    }

    pub fn consume_2fa_ticket(&self, ticket: &str) -> Option<TwoFactorTicketEntry> {
        let now = Utc::now().timestamp();
        let mut guard = self
            .two_factor_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(ticket)
    }

    pub fn store_pending_totp(&self, user_id: &str, secret: &str) {
        let now = Utc::now().timestamp();
        let mut guard = self.pending_totp.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(
            user_id.to_string(),
            PendingTotpEntry {
                secret: secret.to_string(),
                expires_at: (Utc::now() + Duration::minutes(15)).timestamp(),
            },
        );
    }

    pub fn consume_pending_totp(&self, user_id: &str) -> Option<String> {
        let now = Utc::now().timestamp();
        let mut guard = self.pending_totp.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(user_id).map(|e| e.secret)
    }

    pub fn store_webauthn_challenge(
        &self,
        user_id: Option<String>,
        kind: &str,
        name: &str,
        rp_id: &str,
        origin: &str,
    ) -> (String, String) {
        let now = Utc::now().timestamp();
        let challenge_id = random_hex(20);
        let challenge = random_b64url(32);
        let mut guard = self.webauthn.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(
            challenge_id.clone(),
            WebAuthnChallengeEntry {
                challenge: challenge.clone(),
                user_id,
                kind: kind.to_string(),
                name: name.to_string(),
                rp_id: rp_id.to_string(),
                origin: origin.to_string(),
                expires_at: (Utc::now() + Duration::minutes(5)).timestamp(),
            },
        );
        (challenge_id, challenge)
    }

    pub fn consume_webauthn_challenge(&self, challenge_id: &str) -> Option<WebAuthnChallengeEntry> {
        let now = Utc::now().timestamp();
        let mut guard = self.webauthn.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(challenge_id)
    }
}

// ── Sliding-Window Auth Rate Limiter ────────────────────────────────────────

#[derive(Default)]
pub struct AuthRateLimiter {
    buckets: Mutex<HashMap<String, Vec<i64>>>,
}

impl AuthRateLimiter {
    pub fn check(&self, key: &str, max_attempts: usize, window_secs: i64) -> Result<(), u64> {
        let now = Utc::now().timestamp();
        let cutoff = now - window_secs;
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = guard.get_mut(key) {
            entries.retain(|&ts| ts > cutoff);
            if entries.len() >= max_attempts {
                let oldest = entries.first().copied().unwrap_or(now);
                let retry_after = ((oldest + window_secs) - now).max(1) as u64;
                return Err(retry_after);
            }
            if entries.is_empty() {
                guard.remove(key);
            }
        }
        Ok(())
    }

    pub fn record_failure(&self, key: &str, window_secs: i64) {
        let now = Utc::now().timestamp();
        let cutoff = now - window_secs;
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 10_000 && !guard.contains_key(key) {
            guard.retain(|_, v| {
                v.retain(|&ts| ts > cutoff);
                !v.is_empty()
            });
            if guard.len() >= 10_000 {
                if let Some(first_key) = guard.keys().next().cloned() {
                    guard.remove(&first_key);
                }
            }
        }
        let entries = guard.entry(key.to_string()).or_default();
        entries.retain(|&ts| ts > cutoff);
        entries.push(now);
    }

    pub fn clear(&self, key: &str) {
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(key);
    }
}

// ── OIDC Discovery & Token/UserInfo Exchange via /usr/bin/curl ──────────────

fn is_blocked_outbound_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            a == 0
                || a == 127
                || (a == 169 && b == 254)
                || (a == 100 && b == 100 && c == 100 && d == 200)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            if segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0xffff
            {
                let mapped = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_blocked_outbound_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified()
                || v6.is_loopback()
                || (segs[0] & 0xffc0) == 0xfe80
                || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
    }
}

fn parse_url_host_port(trimmed: &str) -> Result<(String, u16), String> {
    let (default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (80u16, r)
    } else {
        return Err("SSO-Endpunkte müssen mit https:// oder http:// beginnen.".into());
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return Err("Ungültige URL: Hostname fehlt.".into());
    }
    if authority.contains('@') {
        return Err("Zugangsdaten in der URL (user@host) sind nicht zulässig.".into());
    }
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_host, tail)) = after_open.split_once(']') else {
            return Err("Ungültige IPv6-Adresse in der URL.".into());
        };
        let port_part = if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else if tail.is_empty() {
            None
        } else {
            return Err("Ungültiger Port nach IPv6-Adresse.".into());
        };
        (v6_host.to_lowercase(), port_part)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_lowercase(), Some(p))
    } else {
        (authority.to_lowercase(), None)
    };

    if host.is_empty() {
        return Err("Ungültige URL: Hostname fehlt.".into());
    }
    let port = if let Some(ps) = port_str {
        let parsed = ps
            .parse::<u16>()
            .map_err(|_| "Ungültige Portnummer in der URL.".to_string())?;
        if parsed == 0 {
            return Err("Ungültige Portnummer in der URL.".into());
        }
        parsed
    } else {
        default_port
    };
    Ok((host, port))
}

pub fn validate_external_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL enthält ungültige Zeichen.".into());
    }
    let (host, _port) = parse_url_host_port(trimmed)?;
    let clean_host = host.trim_end_matches('.');
    if clean_host == "localhost"
        || clean_host.ends_with(".localhost")
        || clean_host == "metadata.google.internal"
        || clean_host == "metadata.goog"
        || clean_host == "instance-data"
        || clean_host == "0.0.0.0"
    {
        return Err("Loopback- und Metadaten-Adressen sind als SSO-Endpunkt nicht zulässig.".into());
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_blocked_outbound_ip(ip) {
            return Err("Loopback-, Link-Local- und Metadaten-Adressen sind als SSO-Endpunkt nicht zulässig.".into());
        }
    }
    Ok(trimmed.to_string())
}

pub async fn assert_safe_outbound_url(raw: &str) -> Result<String, String> {
    let clean = validate_external_url(raw)?;
    if clean.is_empty() {
        return Err("SSO-Endpunkt-URL ist erforderlich.".into());
    }
    let (host, port) = parse_url_host_port(&clean)?;
    if host.parse::<IpAddr>().is_err() {
        let lookup = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| "DNS-Auflösung für den SSO-Endpunkt hat das Zeitlimit überschritten.".to_string())?
        .map_err(|_| "Hostname des SSO-Endpunkts konnte nicht aufgelöst werden.".to_string())?;
        let mut resolved_any = false;
        for addr in lookup {
            resolved_any = true;
            if is_blocked_outbound_ip(addr.ip()) {
                return Err("Der SSO-Endpunkt löst auf eine unzulässige Loopback-, Link-Local- oder Metadaten-Adresse auf.".into());
            }
        }
        if !resolved_any {
            return Err("Hostname des SSO-Endpunkts lieferte keine IP-Adresse.".into());
        }
    }
    Ok(clean)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OidcDiscoveryResult {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: String,
    pub id_token_signing_algs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoLogoutAction {
    pub endpoint: String,
    pub url: String,
    pub method: String, // "GET" | "POST"
    pub params: serde_json::Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct SsoProfile {
    pub sub: String,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub email_verified: bool,
    pub id_token: Option<String>,
    pub id_token_alg: Option<String>,
    pub id_token_post_quantum: bool,
}

async fn curl_get_json(url: &str, bearer_token: Option<&str>) -> Result<Value, String> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "--fail-with-body",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-redirs",
        "0",
        "--max-time",
        "12",
        "-H",
        "Accept: application/json",
    ]);
    if bearer_token.is_some() {
        cmd.args(["-K", "-"]);
    }
    cmd.arg(url);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("curl konnte nicht gestartet werden: {e}"))?;
    if let Some(tok) = bearer_token {
        if let Some(mut stdin) = child.stdin.take() {
            let safe_tok = tok.replace(['\r', '\n', '"'], "");
            let cfg = format!("header = \"Authorization: Bearer {safe_tok}\"\n");
            let _ = stdin.write_all(cfg.as_bytes()).await;
        }
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("curl-Fehler: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "HTTP-Anfrage fehlgeschlagen: {} {}",
            stderr.trim(),
            stdout.trim()
        ));
    }
    if output.stdout.len() > 512 * 1024 {
        return Err("Antwort des SSO-Anbieters überschreitet die maximal zulässige Größe.".into());
    }
    serde_json::from_slice::<Value>(&output.stdout)
        .map_err(|e| format!("Ungültige JSON-Antwort vom SSO-Anbieter: {e}"))
}

async fn curl_post_form_json(url: &str, form_body: &str) -> Result<Value, String> {
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-redirs",
        "0",
        "--max-time",
        "12",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/x-www-form-urlencoded",
        "-H",
        "Accept: application/json",
        "--data-binary",
        "@-",
        url,
    ]);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("curl konnte nicht gestartet werden: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(form_body.as_bytes()).await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| format!("curl-Fehler: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("SSO Token-Anfrage fehlgeschlagen: {}", stderr.trim()));
    }
    serde_json::from_slice::<Value>(&output.stdout)
        .map_err(|e| format!("Ungültige Token-JSON-Antwort: {e}"))
}

fn jwks_cache() -> &'static Mutex<HashMap<String, (Vec<Value>, i64)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Vec<Value>, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn discovery_meta_cache() -> &'static Mutex<HashMap<String, (String, String, i64)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (String, String, i64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub async fn discover_oidc(issuer_url: &str) -> Result<OidcDiscoveryResult, String> {
    let clean = validate_external_url(issuer_url)?;
    if clean.is_empty() {
        return Err("Issuer-URL ist erforderlich.".into());
    }
    let trimmed = clean.trim_end_matches('/');
    let discovery_url = if trimmed.ends_with("/.well-known/openid-configuration") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/.well-known/openid-configuration")
    };
    let safe_discovery_url = assert_safe_outbound_url(&discovery_url).await?;
    let doc = curl_get_json(&safe_discovery_url, None).await?;
    let auth_ep = doc
        .get("authorization_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Discovery-Antwort enthält keinen authorization_endpoint.".to_string())?;
    let token_ep = doc
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Discovery-Antwort enthält keinen token_endpoint.".to_string())?;
    let userinfo_ep = doc
        .get("userinfo_endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let jwks_raw = doc
        .get("jwks_uri")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let jwks_uri = if jwks_raw.trim().is_empty() {
        String::new()
    } else {
        validate_external_url(jwks_raw)?
    };
    let end_session_raw = doc
        .get("end_session_endpoint")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let end_session_endpoint = if end_session_raw.trim().is_empty() {
        String::new()
    } else {
        validate_external_url(end_session_raw)?
    };
    let id_token_signing_algs: Vec<String> = doc
        .get("id_token_signing_alg_values_supported")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let issuer = doc
        .get("issuer")
        .and_then(|v| v.as_str())
        .unwrap_or(trimmed);

    {
        let exp = (Utc::now() + Duration::minutes(10)).timestamp();
        let mut guard = discovery_meta_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(
            issuer.trim_end_matches('/').to_string(),
            (jwks_uri.clone(), end_session_endpoint.clone(), exp),
        );
        guard.insert(
            trimmed.to_string(),
            (jwks_uri.clone(), end_session_endpoint.clone(), exp),
        );
    }

    let userinfo_endpoint = if userinfo_ep.trim().is_empty() {
        String::new()
    } else {
        validate_external_url(userinfo_ep)?
    };

    Ok(OidcDiscoveryResult {
        issuer: issuer.to_string(),
        authorization_endpoint: validate_external_url(auth_ep)?,
        token_endpoint: validate_external_url(token_ep)?,
        userinfo_endpoint,
        jwks_uri,
        end_session_endpoint,
        id_token_signing_algs,
    })
}

async fn resolve_jwks_uri(jwks_url: &str, issuer_url: &str) -> Result<String, String> {
    let direct = jwks_url.trim();
    if !direct.is_empty() {
        return validate_external_url(direct);
    }
    let issuer = issuer_url.trim().trim_end_matches('/');
    if issuer.is_empty() {
        return Ok(String::new());
    }
    let now = Utc::now().timestamp();
    {
        let guard = discovery_meta_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((uri, _, exp)) = guard.get(issuer) {
            if *exp > now && !uri.is_empty() {
                return Ok(uri.clone());
            }
        }
    }
    let discovered = discover_oidc(issuer).await?;
    Ok(discovered.jwks_uri)
}

pub async fn resolve_end_session_endpoint(logout_url: &str, issuer_url: &str) -> String {
    let direct = logout_url.trim();
    if !direct.is_empty() {
        return validate_external_url(direct).unwrap_or_default();
    }
    let issuer = issuer_url.trim().trim_end_matches('/');
    if issuer.is_empty() {
        return String::new();
    }
    let now = Utc::now().timestamp();
    {
        let guard = discovery_meta_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((_, end_ep, exp)) = guard.get(issuer) {
            if *exp > now {
                return end_ep.clone();
            }
        }
    }
    match discover_oidc(issuer).await {
        Ok(discovered) => discovered.end_session_endpoint,
        Err(_) => String::new(),
    }
}

pub async fn build_sso_logout_action(
    logout_url: &str,
    issuer_url: &str,
    client_id: &str,
    post_logout_redirect_uri: &str,
    id_token_hint: Option<&str>,
) -> Option<SsoLogoutAction> {
    let endpoint = resolve_end_session_endpoint(logout_url, issuer_url).await;
    if endpoint.is_empty() {
        return None;
    }

    // Always use top-level GET navigation for RP-Initiated Logout:
    // browsers strip SameSite=Lax IdP session cookies on cross-site POST forms,
    // which prevents providers like Pocket ID from recognizing and terminating
    // the active browser session. Standard reverse proxies (Nginx/Caddy/Traefik)
    // accept >= 8 KB GET URLs, which fits classical JWTs as well as ML-DSA-65 (~4.9 KB)
    // and ML-DSA-87 (~6.6 KB) id_token_hint values.
    const MAX_GET_ID_TOKEN_HINT_LEN: usize = 7500;

    let mut params = serde_json::Map::new();
    let mut query_parts: Vec<String> = Vec::new();

    if let Some(h) = id_token_hint
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= MAX_GET_ID_TOKEN_HINT_LEN)
    {
        params.insert("id_token_hint".into(), Value::String(h.to_string()));
        query_parts.push(format!("id_token_hint={}", url_encode(h)));
    }
    let cid = client_id.trim();
    if !cid.is_empty() {
        params.insert("client_id".into(), Value::String(cid.to_string()));
        query_parts.push(format!("client_id={}", url_encode(cid)));
    }
    let post_uri = post_logout_redirect_uri.trim();
    if !post_uri.is_empty() {
        params.insert(
            "post_logout_redirect_uri".into(),
            Value::String(post_uri.to_string()),
        );
        query_parts.push(format!("post_logout_redirect_uri={}", url_encode(post_uri)));
    }

    let full_url = if query_parts.is_empty() {
        endpoint.clone()
    } else {
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        format!("{endpoint}{sep}{}", query_parts.join("&"))
    };

    Some(SsoLogoutAction {
        endpoint,
        url: full_url,
        method: "GET".into(),
        params,
    })
}

async fn fetch_jwks_keys(jwks_uri: &str, force_refresh: bool) -> Result<Vec<Value>, String> {
    let safe_uri = assert_safe_outbound_url(jwks_uri).await?;
    let now = Utc::now().timestamp();
    if !force_refresh {
        let guard = jwks_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((keys, exp)) = guard.get(&safe_uri) {
            if *exp > now {
                return Ok(keys.clone());
            }
        }
    }
    let doc = curl_get_json(&safe_uri, None).await?;
    let keys = doc
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "JWKS-Antwort enthält kein gültiges keys-Array.".to_string())?
        .iter()
        .filter(|v| v.is_object())
        .cloned()
        .collect::<Vec<Value>>();
    let exp = (Utc::now() + Duration::minutes(5)).timestamp();
    {
        let mut guard = jwks_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(safe_uri, (keys.clone(), exp));
    }
    Ok(keys)
}

fn decode_b64url_flex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| "Ungültige Base64URL-Kodierung.".to_string())
}

fn encode_spki_pem(spki_der: &[u8]) -> String {
    let b64 = STANDARD.encode(spki_der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

fn jwk_str<'a>(jwk: &'a Value, key: &str) -> Option<&'a str> {
    jwk.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn extract_ml_dsa_pubkey_from_jwk(jwk: &Value, alg: &str, expected_len: usize) -> Option<Vec<u8>> {
    if let Some(jwk_alg) = jwk_str(jwk, "alg") {
        if jwk_alg != alg {
            return None;
        }
    }
    let kty = jwk_str(jwk, "kty")?;
    let raw_b64 = if kty == "AKP" {
        jwk_str(jwk, "pub").or_else(|| jwk_str(jwk, "x"))?
    } else if kty == "OKP" && jwk_str(jwk, "alg") == Some(alg) {
        jwk_str(jwk, "x")?
    } else {
        return None;
    };
    let bytes = decode_b64url_flex(raw_b64).ok()?;
    if bytes.len() == expected_len {
        Some(bytes)
    } else {
        None
    }
}

fn verify_ml_dsa_jws(alg: &str, signing_input: &[u8], signature: &[u8], jwk: &Value) -> bool {
    match alg {
        "ML-DSA-65" => {
            let Some(pub_bytes) = extract_ml_dsa_pubkey_from_jwk(jwk, alg, ml_dsa_65::PK_LEN)
            else {
                return false;
            };
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = match pub_bytes.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = match signature.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            pk.verify(signing_input, &sig_arr, &[])
        }
        "ML-DSA-87" => {
            let Some(pub_bytes) = extract_ml_dsa_pubkey_from_jwk(jwk, alg, ml_dsa_87::PK_LEN)
            else {
                return false;
            };
            let pk_arr: [u8; ml_dsa_87::PK_LEN] = match pub_bytes.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] = match signature.try_into() {
                Ok(a) => a,
                Err(_) => return false,
            };
            let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
                return false;
            };
            pk.verify(signing_input, &sig_arr, &[])
        }
        _ => false,
    }
}

fn left_pad_coord(raw: &[u8], target_len: usize) -> Option<Vec<u8>> {
    if raw.len() > target_len {
        return None;
    }
    let mut out = vec![0u8; target_len];
    out[target_len - raw.len()..].copy_from_slice(raw);
    Some(out)
}

fn jwk_classical_to_spki_pem(alg: &str, jwk: &Value) -> Option<String> {
    let kty = jwk_str(jwk, "kty")?;
    match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => {
            if kty != "RSA" {
                return None;
            }
            let n = decode_b64url_flex(jwk_str(jwk, "n")?).ok()?;
            let e = decode_b64url_flex(jwk_str(jwk, "e")?).ok()?;
            let mut rsa_inner = Vec::new();
            rsa_inner.extend_from_slice(&der_unsigned_int(&n));
            rsa_inner.extend_from_slice(&der_unsigned_int(&e));
            let rsa_pub_der = der_tlv(0x30, &rsa_inner);
            let alg_id: &[u8] = &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ];
            let mut bit_str = Vec::with_capacity(1 + rsa_pub_der.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(&rsa_pub_der);
            let mut seq = Vec::new();
            seq.extend_from_slice(alg_id);
            seq.extend_from_slice(&der_tlv(0x03, &bit_str));
            Some(encode_spki_pem(&der_tlv(0x30, &seq)))
        }
        "ES256" | "ES384" | "ES512" => {
            if kty != "EC" {
                return None;
            }
            let (expected_crv, coord_len, alg_id): (&str, usize, &[u8]) = match alg {
                "ES256" => (
                    "P-256",
                    32,
                    &[
                        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
                    ],
                ),
                "ES384" => (
                    "P-384",
                    48,
                    &[
                        0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                        0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
                    ],
                ),
                "ES512" => (
                    "P-521",
                    66,
                    &[
                        0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
                        0x05, 0x2b, 0x81, 0x04, 0x00, 0x23,
                    ],
                ),
                _ => return None,
            };
            if jwk_str(jwk, "crv") != Some(expected_crv) {
                return None;
            }
            let x = left_pad_coord(&decode_b64url_flex(jwk_str(jwk, "x")?).ok()?, coord_len)?;
            let y = left_pad_coord(&decode_b64url_flex(jwk_str(jwk, "y")?).ok()?, coord_len)?;
            let mut bit_str = Vec::with_capacity(2 + 2 * coord_len);
            bit_str.push(0x00);
            bit_str.push(0x04);
            bit_str.extend_from_slice(&x);
            bit_str.extend_from_slice(&y);
            let mut seq = Vec::new();
            seq.extend_from_slice(alg_id);
            seq.extend_from_slice(&der_tlv(0x03, &bit_str));
            Some(encode_spki_pem(&der_tlv(0x30, &seq)))
        }
        "EdDSA" => {
            if kty != "OKP" {
                return None;
            }
            let crv = jwk_str(jwk, "crv")?;
            let x = decode_b64url_flex(jwk_str(jwk, "x")?).ok()?;
            let mut spki_der = Vec::new();
            match crv {
                "Ed25519" if x.len() == 32 => {
                    spki_der.extend_from_slice(&[
                        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                    ]);
                    spki_der.extend_from_slice(&x);
                }
                "Ed448" if x.len() == 57 => {
                    spki_der.extend_from_slice(&[
                        0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x71, 0x03, 0x3a, 0x00,
                    ]);
                    spki_der.extend_from_slice(&x);
                }
                _ => return None,
            }
            Some(encode_spki_pem(&spki_der))
        }
        _ => None,
    }
}

async fn verify_jws_signature_with_jwk(
    alg: &str,
    signing_input: &[u8],
    signature: &[u8],
    jwk: &Value,
) -> bool {
    if let Some(use_val) = jwk_str(jwk, "use") {
        if use_val != "sig" {
            return false;
        }
    }
    if let Some(ops) = jwk.get("key_ops").and_then(|v| v.as_array()) {
        if !ops.iter().any(|v| v.as_str() == Some("verify")) {
            return false;
        }
    }
    if let Some(jwk_alg) = jwk_str(jwk, "alg") {
        if jwk_alg != alg {
            return false;
        }
    }

    if matches!(alg, "ML-DSA-65" | "ML-DSA-87") {
        return verify_ml_dsa_jws(alg, signing_input, signature, jwk);
    }

    let Some(spki_pem) = jwk_classical_to_spki_pem(alg, jwk) else {
        return false;
    };

    let sig_payload: Vec<u8> = match alg {
        "ES256" | "ES384" | "ES512" => {
            let coord_len = match alg {
                "ES256" => 32usize,
                "ES384" => 48usize,
                "ES512" => 66usize,
                _ => return false,
            };
            if signature.len() != coord_len * 2 {
                return false;
            }
            let mut inner = Vec::new();
            inner.extend_from_slice(&der_unsigned_int(&signature[..coord_len]));
            inner.extend_from_slice(&der_unsigned_int(&signature[coord_len..]));
            der_tlv(0x30, &inner)
        }
        _ => signature.to_vec(),
    };

    let Ok(tmp_dir) = tempfile::tempdir() else {
        return false;
    };
    let pub_path = tmp_dir.path().join("pub.pem");
    let sig_path = tmp_dir.path().join("sig.bin");
    let msg_path = tmp_dir.path().join("msg.bin");
    if std::fs::write(&pub_path, spki_pem.as_bytes()).is_err()
        || std::fs::write(&sig_path, &sig_payload).is_err()
        || std::fs::write(&msg_path, signing_input).is_err()
    {
        return false;
    }

    let mut cmd = Command::new("/usr/bin/openssl");
    match alg {
        "RS256" | "ES256" => {
            cmd.args(["dgst", "-sha256", "-verify"])
                .arg(&pub_path)
                .arg("-signature")
                .arg(&sig_path)
                .arg(&msg_path);
        }
        "RS384" | "ES384" => {
            cmd.args(["dgst", "-sha384", "-verify"])
                .arg(&pub_path)
                .arg("-signature")
                .arg(&sig_path)
                .arg(&msg_path);
        }
        "RS512" | "ES512" => {
            cmd.args(["dgst", "-sha512", "-verify"])
                .arg(&pub_path)
                .arg("-signature")
                .arg(&sig_path)
                .arg(&msg_path);
        }
        "PS256" => {
            cmd.args([
                "dgst",
                "-sha256",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-verify",
            ])
            .arg(&pub_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(&msg_path);
        }
        "PS384" => {
            cmd.args([
                "dgst",
                "-sha384",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-verify",
            ])
            .arg(&pub_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(&msg_path);
        }
        "PS512" => {
            cmd.args([
                "dgst",
                "-sha512",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
                "-verify",
            ])
            .arg(&pub_path)
            .arg("-signature")
            .arg(&sig_path)
            .arg(&msg_path);
        }
        "EdDSA" => {
            cmd.args(["pkeyutl", "-verify", "-pubin", "-inkey"])
                .arg(&pub_path)
                .args(["-rawin", "-in"])
                .arg(&msg_path)
                .arg("-sigfile")
                .arg(&sig_path);
        }
        _ => return false,
    }

    match cmd.output().await {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

async fn verify_oidc_id_token_with_keys(
    id_token: &str,
    keys: &[Value],
    issuer_url: &str,
    client_id: &str,
    expected_nonce: Option<&str>,
) -> Result<(serde_json::Map<String, Value>, String), String> {
    let parts: Vec<&str> = id_token.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
        return Err("Ungültiges ID-Token-Format (erwartet kompaktes JWS mit 3 Segmenten).".into());
    }
    let header_bytes = decode_b64url_flex(parts[0])?;
    let payload_bytes = decode_b64url_flex(parts[1])?;
    let sig_bytes = decode_b64url_flex(parts[2])?;

    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| "ID-Token-Header konnte nicht dekodiert werden.".to_string())?;
    let claims = serde_json::from_slice::<Value>(&payload_bytes)
        .map_err(|_| "ID-Token-Payload konnte nicht dekodiert werden.".to_string())?
        .as_object()
        .cloned()
        .ok_or_else(|| "ID-Token-Payload ist kein gültiges JSON-Objekt.".to_string())?;

    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .unwrap_or("");
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        return Err("Unsignierte ID-Tokens (alg=none) werden aus Sicherheitsgründen abgelehnt.".into());
    }
    if !SUPPORTED_OIDC_SIGNING_ALGS.contains(&alg) {
        return Err(format!(
            "Nicht unterstützter ID-Token-Signaturalgorithmus „{alg}“. Unterstützt werden ML-DSA-65, ML-DSA-87, RS256/384/512, PS256/384/512, ES256/384/512 und EdDSA."
        ));
    }

    let kid = header
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let candidates: Vec<&Value> = if let Some(k) = kid {
        keys.iter()
            .filter(|jwk| jwk_str(jwk, "kid") == Some(k))
            .collect()
    } else {
        keys.iter().collect()
    };

    if candidates.is_empty() {
        return Err(if let Some(k) = kid {
            format!("Kein passender öffentlicher Schlüssel (kid=„{k}“) im JWKS des SSO-Anbieters gefunden.")
        } else {
            "JWKS des SSO-Anbieters enthält keine passenden Signaturschlüssel.".into()
        });
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut sig_ok = false;
    for jwk in candidates {
        if verify_jws_signature_with_jwk(alg, signing_input.as_bytes(), &sig_bytes, jwk).await {
            sig_ok = true;
            break;
        }
    }
    if !sig_ok {
        return Err(format!(
            "Kryptografische Verifikation der ID-Token-Signatur ({alg}) ist fehlgeschlagen."
        ));
    }

    let now_sec = Utc::now().timestamp();
    let skew_sec = 60i64;
    let exp = claims
        .get("exp")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        .ok_or_else(|| "ID-Token enthält keinen gültigen Ablaufzeitpunkt (exp).".to_string())?;
    if now_sec > exp + skew_sec {
        return Err("ID-Token ist abgelaufen (exp).".into());
    }
    if let Some(nbf) = claims
        .get("nbf")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
    {
        if now_sec + skew_sec < nbf {
            return Err("ID-Token ist noch nicht gültig (nbf).".into());
        }
    }

    let aud_valid = match claims.get("aud") {
        Some(Value::String(s)) => s == client_id,
        Some(Value::Array(arr)) => {
            let contains = arr.iter().any(|v| v.as_str() == Some(client_id));
            let azp_ok = arr.len() == 1
                || claims.get("azp").is_none()
                || claims.get("azp").and_then(|v| v.as_str()) == Some(client_id);
            contains && azp_ok
        }
        _ => false,
    };
    if !aud_valid {
        return Err(
            "ID-Token Audience (aud) stimmt nicht mit der konfigurierten Client-ID überein.".into(),
        );
    }

    let expected_issuer = issuer_url.trim().trim_end_matches('/');
    if !expected_issuer.is_empty() {
        let token_issuer = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().trim_end_matches('/'))
            .unwrap_or("");
        if token_issuer != expected_issuer {
            return Err(format!(
                "ID-Token Issuer (iss) stimmt nicht überein (erwartet: {expected_issuer})."
            ));
        }
    }

    if let Some(exp_nonce) = expected_nonce {
        let tok_nonce = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        if tok_nonce.is_empty() || !ct_eq(tok_nonce.as_bytes(), exp_nonce.as_bytes()) {
            return Err("ID-Token Nonce stimmt nicht mit der SSO-Anfrage überein.".into());
        }
    }

    Ok((claims, alg.to_string()))
}

async fn verify_oidc_id_token(
    id_token: &str,
    jwks_url: &str,
    issuer_url: &str,
    client_id: &str,
    expected_nonce: Option<&str>,
) -> Result<(serde_json::Map<String, Value>, String), String> {
    let jwks_uri = resolve_jwks_uri(jwks_url, issuer_url).await?;
    if jwks_uri.is_empty() {
        return Err("Keine JWKS-URL verfügbar. Bitte OIDC Issuer-URL oder JWKS-URL konfigurieren, damit ID-Token-Signaturen (inkl. ML-DSA-65 / ML-DSA-87) verifiziert werden können.".into());
    }
    let keys = fetch_jwks_keys(&jwks_uri, false).await?;
    match verify_oidc_id_token_with_keys(id_token, &keys, issuer_url, client_id, expected_nonce)
        .await
    {
        Ok(res) => Ok(res),
        Err(first_err) => {
            if first_err.contains("JWKS") || first_err.contains("Signatur") {
                let fresh_keys = fetch_jwks_keys(&jwks_uri, true).await?;
                verify_oidc_id_token_with_keys(
                    id_token,
                    &fresh_keys,
                    issuer_url,
                    client_id,
                    expected_nonce,
                )
                .await
            } else {
                Err(first_err)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn exchange_sso_code_for_profile(
    issuer_url: &str,
    jwks_url: &str,
    token_url: &str,
    userinfo_url: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    expected_nonce: Option<&str>,
) -> Result<SsoProfile, String> {
    let token_ep = assert_safe_outbound_url(token_url).await?;
    let mut form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        url_encode(code),
        url_encode(redirect_uri),
        url_encode(client_id),
        url_encode(code_verifier)
    );
    if !client_secret.is_empty() {
        form.push_str(&format!("&client_secret={}", url_encode(client_secret)));
    }

    let token_json = curl_post_form_json(&token_ep, &form).await?;
    if let Some(err) = token_json.get("error").and_then(|v| v.as_str()) {
        let desc = token_json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or(err);
        return Err(format!("SSO-Fehler beim Token-Austausch: {desc}"));
    }

    let mut claims = serde_json::Map::new();
    let mut verified_alg: Option<String> = None;
    let mut verified_sub: Option<String> = None;

    if let Some(id_tok) = token_json.get("id_token").and_then(|v| v.as_str()) {
        let has_verification_source = !jwks_url.trim().is_empty() || !issuer_url.trim().is_empty();
        if has_verification_source {
            let (map, alg) =
                verify_oidc_id_token(id_tok, jwks_url, issuer_url, client_id, expected_nonce)
                    .await?;
            if let Some(s) = map
                .get("sub")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                verified_sub = Some(s);
            }
            for (k, v) in map {
                claims.insert(k, v);
            }
            verified_alg = Some(alg);
        } else if userinfo_url.trim().is_empty() {
            return Err("ID-Token kann ohne konfigurierte OIDC Issuer-URL oder JWKS-URL nicht kryptografisch geprüft werden.".into());
        }
    }

    if !userinfo_url.trim().is_empty() {
        if let Some(access_tok) = token_json.get("access_token").and_then(|v| v.as_str()) {
            let ui_ep = assert_safe_outbound_url(userinfo_url).await?;
            if let Ok(ui_json) = curl_get_json(&ui_ep, Some(access_tok)).await {
                if let Some(obj) = ui_json.as_object() {
                    if let (Some(ref v_sub), Some(ui_sub)) = (
                        verified_sub.as_ref(),
                        obj.get("sub")
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty()),
                    ) {
                        if ui_sub != v_sub.as_str() {
                            return Err("UserInfo-Subjekt (sub) stimmt nicht mit dem verifizierten ID-Token überein.".into());
                        }
                    }
                    for (k, v) in obj {
                        claims.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }

    let sub = verified_sub
        .or_else(|| {
            claims
                .get("sub")
                .and_then(|v| v.as_str())
                .or_else(|| claims.get("id").and_then(|v| v.as_str()))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| "SSO-Anbieter hat keine eindeutige Benutzer-ID (sub) geliefert.".to_string())?;

    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let preferred = claims
        .get("preferred_username")
        .and_then(|v| v.as_str())
        .or_else(|| claims.get("login").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !email.is_empty() {
                email.split('@').next().unwrap_or("sso_user").to_string()
            } else {
                let short: String = sub.chars().take(10).collect();
                format!("sso_{short}")
            }
        });

    let mut username: String = preferred
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    username = username.trim_start_matches(|c: char| !c.is_ascii_alphanumeric()).to_string();
    if username.len() < 2 {
        let h = hex::encode(Sha256::digest(sub.as_bytes()));
        username = format!("sso_{}", &h[0..8]);
    }
    username.truncate(32);

    let display_name = claims
        .get("name")
        .and_then(|v| v.as_str())
        .or_else(|| claims.get("given_name").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| username.clone());

    let raw_id_token = token_json
        .get("id_token")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let id_token_post_quantum = verified_alg
        .as_deref()
        .map(is_post_quantum_oidc_alg)
        .unwrap_or(false);

    let email_verified = claims
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Ok(SsoProfile {
        sub,
        username,
        display_name: display_name.chars().take(64).collect(),
        email,
        email_verified,
        id_token: raw_id_token,
        id_token_alg: verified_alg,
        id_token_post_quantum,
    })
}

// ── Minimal CBOR Decoder + COSE (ES256/RS256) -> SPKI DER + WebAuthn Verify ─

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum CborVal {
    Uint(u64),
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborVal>),
    Map(Vec<(CborVal, CborVal)>),
    Other,
}

impl CborVal {
    fn as_i64(&self) -> Option<i64> {
        match self {
            CborVal::Uint(u) => i64::try_from(*u).ok(),
            CborVal::Neg(n) => Some(*n),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborVal::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn map_get_str(&self, key: &str) -> Option<&CborVal> {
        if let CborVal::Map(entries) = self {
            for (k, v) in entries {
                if let CborVal::Text(s) = k {
                    if s == key {
                        return Some(v);
                    }
                }
            }
        }
        None
    }

    fn map_get_int(&self, key: i64) -> Option<&CborVal> {
        if let CborVal::Map(entries) = self {
            for (k, v) in entries {
                if k.as_i64() == Some(key) {
                    return Some(v);
                }
            }
        }
        None
    }
}

fn cbor_read_len(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64, String> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            if *pos + 1 > data.len() {
                return Err("CBOR unerwartetes Ende".into());
            }
            let v = data[*pos] as u64;
            *pos += 1;
            Ok(v)
        }
        25 => {
            if *pos + 2 > data.len() {
                return Err("CBOR unerwartetes Ende".into());
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        26 => {
            if *pos + 4 > data.len() {
                return Err("CBOR unerwartetes Ende".into());
            }
            let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                as u64;
            *pos += 4;
            Ok(v)
        }
        27 => {
            if *pos + 8 > data.len() {
                return Err("CBOR unerwartetes Ende".into());
            }
            let v = u64::from_be_bytes([
                data[*pos],
                data[*pos + 1],
                data[*pos + 2],
                data[*pos + 3],
                data[*pos + 4],
                data[*pos + 5],
                data[*pos + 6],
                data[*pos + 7],
            ]);
            *pos += 8;
            Ok(v)
        }
        _ => Err("Nicht unterstützte CBOR-Längencodierung".into()),
    }
}

fn cbor_decode_item(data: &[u8], pos: &mut usize, depth: usize) -> Result<CborVal, String> {
    if depth > 16 || *pos >= data.len() {
        return Err("Ungültige CBOR-Struktur".into());
    }
    let head = data[*pos];
    *pos += 1;
    let major = head >> 5;
    let ai = head & 0x1f;

    match major {
        0 => Ok(CborVal::Uint(cbor_read_len(data, pos, ai)?)),
        1 => {
            let n = cbor_read_len(data, pos, ai)?;
            Ok(CborVal::Neg(-1i64 - (n as i64)))
        }
        2 => {
            let len = cbor_read_len(data, pos, ai)? as usize;
            if *pos + len > data.len() {
                return Err("CBOR Byte-String abgeschnitten".into());
            }
            let slice = data[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(CborVal::Bytes(slice))
        }
        3 => {
            let len = cbor_read_len(data, pos, ai)? as usize;
            if *pos + len > data.len() {
                return Err("CBOR Text-String abgeschnitten".into());
            }
            let s = String::from_utf8(data[*pos..*pos + len].to_vec())
                .map_err(|_| "Ungültiges UTF-8 in CBOR".to_string())?;
            *pos += len;
            Ok(CborVal::Text(s))
        }
        4 => {
            let len = cbor_read_len(data, pos, ai)? as usize;
            let mut arr = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                arr.push(cbor_decode_item(data, pos, depth + 1)?);
            }
            Ok(CborVal::Array(arr))
        }
        5 => {
            let len = cbor_read_len(data, pos, ai)? as usize;
            let mut entries = Vec::with_capacity(len.min(64));
            for _ in 0..len {
                let k = cbor_decode_item(data, pos, depth + 1)?;
                let v = cbor_decode_item(data, pos, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborVal::Map(entries))
        }
        6 => {
            let _tag = cbor_read_len(data, pos, ai)?;
            cbor_decode_item(data, pos, depth + 1)
        }
        _ => Ok(CborVal::Other),
    }
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_unsigned_int(bytes: &[u8]) -> Vec<u8> {
    let mut trimmed = bytes;
    while trimmed.len() > 1 && trimmed[0] == 0 {
        trimmed = &trimmed[1..];
    }
    let mut v = Vec::new();
    if trimmed.first().copied().unwrap_or(0) & 0x80 != 0 {
        v.push(0x00);
    }
    v.extend_from_slice(trimmed);
    der_tlv(0x02, &v)
}

fn cose_to_spki_pem(cose_bytes: &[u8]) -> Result<String, String> {
    let mut pos = 0usize;
    let val = cbor_decode_item(cose_bytes, &mut pos, 0)?;
    let kty = val
        .map_get_int(1)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "COSE-Schlüssel: kty fehlt".to_string())?;

    let spki_der = match kty {
        // EC2 P-256 (ES256, alg=-7, crv=1)
        2 => {
            let crv = val.map_get_int(-1).and_then(|v| v.as_i64()).unwrap_or(0);
            if crv != 1 {
                return Err(format!("Nicht unterstützte EC-Kurve (crv={crv})."));
            }
            let x = val
                .map_get_int(-2)
                .and_then(|v| v.as_bytes())
                .ok_or_else(|| "COSE EC-Schlüssel: x fehlt".to_string())?;
            let y = val
                .map_get_int(-3)
                .and_then(|v| v.as_bytes())
                .ok_or_else(|| "COSE EC-Schlüssel: y fehlt".to_string())?;
            if x.len() != 32 || y.len() != 32 {
                return Err("Ungültige P-256 Koordinatenlänge.".into());
            }
            // AlgorithmIdentifier for id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 (1.2.840.10045.3.1.7)
            let alg_id: &[u8] = &[
                0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
                0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            ];
            let mut bit_str = Vec::with_capacity(66);
            bit_str.push(0x00); // unused bits
            bit_str.push(0x04); // uncompressed point
            bit_str.extend_from_slice(x);
            bit_str.extend_from_slice(y);
            let mut seq = Vec::new();
            seq.extend_from_slice(alg_id);
            seq.extend_from_slice(&der_tlv(0x03, &bit_str));
            der_tlv(0x30, &seq)
        }
        // RSA (RS256, alg=-257)
        3 => {
            let n = val
                .map_get_int(-1)
                .and_then(|v| v.as_bytes())
                .ok_or_else(|| "COSE RSA-Schlüssel: n fehlt".to_string())?;
            let e = val
                .map_get_int(-2)
                .and_then(|v| v.as_bytes())
                .ok_or_else(|| "COSE RSA-Schlüssel: e fehlt".to_string())?;
            let mut rsa_inner = Vec::new();
            rsa_inner.extend_from_slice(&der_unsigned_int(n));
            rsa_inner.extend_from_slice(&der_unsigned_int(e));
            let rsa_pub_der = der_tlv(0x30, &rsa_inner);

            // rsaEncryption OID (1.2.840.113549.1.1.1) + NULL
            let alg_id: &[u8] = &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00,
            ];
            let mut bit_str = Vec::with_capacity(1 + rsa_pub_der.len());
            bit_str.push(0x00);
            bit_str.extend_from_slice(&rsa_pub_der);
            let mut seq = Vec::new();
            seq.extend_from_slice(alg_id);
            seq.extend_from_slice(&der_tlv(0x03, &bit_str));
            der_tlv(0x30, &seq)
        }
        _ => return Err(format!("Nicht unterstützter WebAuthn-Schlüsseltyp (kty={kty}).")),
    };

    let b64 = STANDARD.encode(&spki_der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    Ok(pem)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

pub fn build_webauthn_register_options(
    rp_name: &str,
    rp_id: &str,
    user_id: &str,
    username: &str,
    display_name: &str,
    challenge: &str,
    kind: &str,
    exclude_cred_ids: &[String],
) -> Value {
    let is_passkey = kind == "passkey";
    let exclude: Vec<Value> = exclude_cred_ids
        .iter()
        .map(|id| json!({ "id": id, "type": "public-key" }))
        .collect();
    json!({
        "challenge": challenge,
        "rp": { "name": rp_name, "id": rp_id },
        "user": {
            "id": URL_SAFE_NO_PAD.encode(user_id.as_bytes()),
            "name": username,
            "displayName": display_name
        },
        "pubKeyCredParams": [
            { "type": "public-key", "alg": -7 },
            { "type": "public-key", "alg": -257 }
        ],
        "timeout": 60000,
        "attestation": "none",
        "excludeCredentials": exclude,
        "authenticatorSelection": if is_passkey {
            json!({
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required"
            })
        } else {
            json!({
                "residentKey": "discouraged",
                "userVerification": "preferred"
            })
        }
    })
}

pub fn build_webauthn_auth_options(
    rp_id: &str,
    challenge: &str,
    allow_cred_ids: Option<&[String]>,
    require_uv: bool,
) -> Value {
    let mut obj = json!({
        "challenge": challenge,
        "timeout": 60000,
        "rpId": rp_id,
        "userVerification": if require_uv { "required" } else { "preferred" }
    });
    if let Some(ids) = allow_cred_ids {
        let allow: Vec<Value> = ids
            .iter()
            .map(|id| json!({ "id": id, "type": "public-key" }))
            .collect();
        if let Some(map) = obj.as_object_mut() {
            map.insert("allowCredentials".into(), Value::Array(allow));
        }
    }
    obj
}

pub struct VerifiedWebAuthnRegistration {
    pub credential_id: String,
    pub public_key_b64: String,
    pub counter: u32,
    pub transports: Vec<String>,
}

pub fn verify_webauthn_registration(
    response: &Value,
    expected_challenge: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    is_passkey: bool,
) -> Result<VerifiedWebAuthnRegistration, String> {
    let resp = response
        .get("response")
        .ok_or_else(|| "WebAuthn response-Objekt fehlt.".to_string())?;
    let client_data_b64 = resp
        .get("clientDataJSON")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "clientDataJSON fehlt.".to_string())?;
    let att_obj_b64 = resp
        .get("attestationObject")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "attestationObject fehlt.".to_string())?;

    let client_data_bytes = URL_SAFE_NO_PAD
        .decode(client_data_b64)
        .map_err(|_| "Ungültige clientDataJSON-Kodierung.".to_string())?;
    let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
        .map_err(|_| "Ungültiges clientDataJSON.".to_string())?;

    if client_data.kind != "webauthn.create" {
        return Err("Ungültiger WebAuthn-Typ bei Registrierung.".into());
    }
    if client_data.challenge != expected_challenge {
        return Err("WebAuthn-Challenge stimmt nicht überein.".into());
    }
    if client_data.origin != expected_origin {
        return Err(format!(
            "WebAuthn-Origin stimmt nicht überein ({} != {}).",
            client_data.origin, expected_origin
        ));
    }

    let att_bytes = URL_SAFE_NO_PAD
        .decode(att_obj_b64)
        .map_err(|_| "Ungültige attestationObject-Kodierung.".to_string())?;
    let mut pos = 0usize;
    let att_cbor = cbor_decode_item(&att_bytes, &mut pos, 0)?;
    let auth_data = att_cbor
        .map_get_str("authData")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| "authData fehlt in attestationObject.".to_string())?;

    if auth_data.len() < 55 {
        return Err("authData zu kurz.".into());
    }
    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err("RP-ID-Hash stimmt nicht überein.".into());
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err("Benutzerpräsenz (UP) nicht bestätigt.".into());
    }
    if is_passkey && (flags & 0x04) == 0 {
        return Err("Benutzerverifizierung (UV) für Passkey erforderlich.".into());
    }
    if (flags & 0x40) == 0 {
        return Err("Attested Credential Data fehlt.".into());
    }

    let counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_id_len;
    if cred_end >= auth_data.len() {
        return Err("Credential-ID in authData ungültig.".into());
    }
    let cred_id_bytes = &auth_data[55..cred_end];
    let cose_key_bytes = &auth_data[cred_end..];

    // Validate COSE key can be parsed into SPKI PEM right away
    let _ = cose_to_spki_pem(cose_key_bytes)?;

    let transports = resp
        .get("transports")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Ok(VerifiedWebAuthnRegistration {
        credential_id: URL_SAFE_NO_PAD.encode(cred_id_bytes),
        public_key_b64: URL_SAFE_NO_PAD.encode(cose_key_bytes),
        counter,
        transports,
    })
}

pub async fn verify_webauthn_authentication(
    response: &Value,
    expected_challenge: &str,
    expected_origin: &str,
    expected_rp_id: &str,
    stored_cose_b64: &str,
    stored_counter: u32,
    require_uv: bool,
) -> Result<u32, String> {
    let resp = response
        .get("response")
        .ok_or_else(|| "WebAuthn response-Objekt fehlt.".to_string())?;
    let client_data_b64 = resp
        .get("clientDataJSON")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "clientDataJSON fehlt.".to_string())?;
    let auth_data_b64 = resp
        .get("authenticatorData")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "authenticatorData fehlt.".to_string())?;
    let sig_b64 = resp
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "signature fehlt.".to_string())?;

    let client_data_bytes = URL_SAFE_NO_PAD
        .decode(client_data_b64)
        .map_err(|_| "Ungültige clientDataJSON-Kodierung.".to_string())?;
    let client_data: ClientData = serde_json::from_slice(&client_data_bytes)
        .map_err(|_| "Ungültiges clientDataJSON.".to_string())?;

    if client_data.kind != "webauthn.get" {
        return Err("Ungültiger WebAuthn-Typ bei Anmeldung.".into());
    }
    if client_data.challenge != expected_challenge {
        return Err("WebAuthn-Challenge stimmt nicht überein.".into());
    }
    if client_data.origin != expected_origin {
        return Err("WebAuthn-Origin stimmt nicht überein.".into());
    }

    let auth_data = URL_SAFE_NO_PAD
        .decode(auth_data_b64)
        .map_err(|_| "Ungültige authenticatorData-Kodierung.".to_string())?;
    if auth_data.len() < 37 {
        return Err("authenticatorData zu kurz.".into());
    }
    let expected_rp_hash = Sha256::digest(expected_rp_id.as_bytes());
    if auth_data[0..32] != expected_rp_hash[..] {
        return Err("RP-ID-Hash stimmt nicht überein.".into());
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        return Err("Benutzerpräsenz (UP) nicht bestätigt.".into());
    }
    if require_uv && (flags & 0x04) == 0 {
        return Err("Benutzerverifizierung (UV) erforderlich.".into());
    }

    let new_counter = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if stored_counter > 0 && new_counter > 0 && new_counter <= stored_counter {
        return Err("Signaturzähler ungültig (möglicher geklonter Schlüssel).".into());
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "Ungültige Signatur-Kodierung.".to_string())?;
    let cose_bytes = URL_SAFE_NO_PAD
        .decode(stored_cose_b64)
        .map_err(|_| "Gespeicherter WebAuthn-Schlüssel ist beschädigt.".to_string())?;
    let spki_pem = cose_to_spki_pem(&cose_bytes)?;

    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&Sha256::digest(&client_data_bytes));

    let tmp_dir = tempfile::tempdir().map_err(|e| format!("Tempdir-Fehler: {e}"))?;
    let pub_path = tmp_dir.path().join("pub.pem");
    let sig_path = tmp_dir.path().join("sig.bin");
    let msg_path = tmp_dir.path().join("msg.bin");
    std::fs::write(&pub_path, spki_pem.as_bytes())
        .map_err(|e| format!("Schreibfehler pub.pem: {e}"))?;
    std::fs::write(&sig_path, &sig_bytes)
        .map_err(|e| format!("Schreibfehler sig.bin: {e}"))?;
    std::fs::write(&msg_path, &signed_payload)
        .map_err(|e| format!("Schreibfehler msg.bin: {e}"))?;

    let output = Command::new("/usr/bin/openssl")
        .arg("dgst")
        .arg("-sha256")
        .arg("-verify")
        .arg(&pub_path)
        .arg("-signature")
        .arg(&sig_path)
        .arg(&msg_path)
        .output()
        .await
        .map_err(|e| format!("openssl-Verifikation fehlgeschlagen: {e}"))?;

    if !output.status.success() {
        return Err("WebAuthn-Signatur konnte nicht verifiziert werden.".into());
    }

    Ok(new_counter)
}
