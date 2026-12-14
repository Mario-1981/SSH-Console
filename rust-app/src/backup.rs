use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const BACKUP_FORMAT: &str = "ssh-console-encrypted-backup";
pub const BACKUP_VERSION: u32 = 1;
pub const USER_EXPORT_FORMAT: &str = "ssh-console-user-export";
pub const USER_EXPORT_VERSION: u32 = 1;
pub const BACKUP_KDF: &str = "pbkdf2-sha256";
pub const BACKUP_CIPHER: &str = "aes-256-gcm";
pub const BACKUP_PBKDF2_ITERATIONS: u32 = 600_000;
pub const MIN_BACKUP_PBKDF2_ITERATIONS: u32 = 100_000;
pub const MAX_BACKUP_PBKDF2_ITERATIONS: u32 = 2_000_000;
pub const MAX_BACKUP_FILE_BYTES: usize = 25 * 1024 * 1024;
const BACKUP_AAD: &[u8] = b"ssh-console-backup:v1";
const USER_EXPORT_AAD: &[u8] = b"ssh-console-user-export:v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedConfigBackupEnvelope {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub source_engine: String,
    pub kdf: String,
    pub iterations: u32,
    pub salt: String,
    pub cipher: String,
    pub iv: String,
    pub tag: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportConfigRequest {
    pub password: String,
    #[serde(default = "default_true")]
    pub include_logs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportUserDataRequest {
    pub password: String,
    #[serde(default = "default_true")]
    pub include_servers: bool,
    #[serde(default = "default_true")]
    pub include_commands: bool,
    #[serde(default = "default_true")]
    pub include_certificates: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportUserDataRequest {
    #[serde(alias = "backup")]
    pub backup_content: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub include_servers: bool,
    #[serde(default = "default_true")]
    pub include_commands: bool,
    #[serde(default = "default_true")]
    pub include_certificates: bool,
    #[serde(default = "default_true")]
    pub skip_duplicates: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreSetupBackupRequest {
    #[serde(alias = "backupContent")]
    pub backup: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportServersRequest {
    pub content: String,
    #[serde(default)]
    pub categories: Option<Vec<String>>,
    #[serde(default)]
    pub ping_enabled: Option<bool>,
    #[serde(default)]
    pub ignore_host_key: Option<bool>,
    #[serde(default)]
    pub post_quantum_kex: Option<String>,
    #[serde(default)]
    pub shared_with_all: Option<bool>,
    #[serde(default)]
    pub shared_with_user_ids: Option<Vec<String>>,
    #[serde(default = "default_true")]
    pub skip_duplicates: bool,
    #[serde(default)]
    pub default_ssh_user: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedServerImportEntry {
    pub line_number: usize,
    pub ip_address: String,
    pub bmc_ip_address: String,
    pub label: String,
    pub port: u16,
    pub ssh_user: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerImportError {
    pub line_number: usize,
    pub raw_line: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerImportParseResult {
    pub entries: Vec<ParsedServerImportEntry>,
    pub errors: Vec<ServerImportError>,
    pub skipped_header: bool,
}

fn default_true() -> bool {
    true
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// RFC 2898 PBKDF2-HMAC-SHA256 producing a 32-byte (256-bit) key,
/// bit-for-bit compatible with Node.js `crypto.pbkdf2Sync(..., 32, 'sha256')`.
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut result = Zeroizing::new(u);
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            result[i] ^= u[i];
        }
    }
    result
}

pub fn encrypt_config_backup(
    payload: &Value,
    exported_at: &str,
    password: &str,
) -> Result<EncryptedConfigBackupEnvelope, String> {
    if password.chars().count() < 8 {
        return Err("Das Export-Passwort muss mindestens 8 Zeichen lang sein.".into());
    }

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, BACKUP_PBKDF2_ITERATIONS);
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| format!("Backup-Daten konnten nicht serialisiert werden: {e}"))?,
    );

    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| format!("AES-Initialisierungsfehler: {e}"))?;
    let nonce = Nonce::from_slice(&iv);
    let combined = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: BACKUP_AAD,
            },
        )
        .map_err(|e| format!("Backup-Verschlüsselung fehlgeschlagen: {e}"))?;

    if combined.len() < 16 {
        return Err("Ungültige AES-GCM-Ausgabe.".into());
    }
    let split_at = combined.len() - 16;
    let ciphertext = &combined[..split_at];
    let tag = &combined[split_at..];

    Ok(EncryptedConfigBackupEnvelope {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        exported_at: exported_at.to_string(),
        source_engine: "rust".to_string(),
        kdf: BACKUP_KDF.to_string(),
        iterations: BACKUP_PBKDF2_ITERATIONS,
        salt: STANDARD.encode(salt),
        cipher: BACKUP_CIPHER.to_string(),
        iv: STANDARD.encode(iv),
        tag: STANDARD.encode(tag),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

pub fn decrypt_config_backup(
    raw_text: &str,
    password: &str,
) -> Result<(EncryptedConfigBackupEnvelope, Value), String> {
    if raw_text.trim().is_empty() {
        return Err("Die Backup-Datei ist leer.".into());
    }
    if raw_text.len() > MAX_BACKUP_FILE_BYTES {
        return Err("Die Backup-Datei überschreitet die maximale Größe von 25 MB.".into());
    }
    if password.is_empty() {
        return Err("Bitte geben Sie das Passwort für die Backup-Datei ein.".into());
    }

    let envelope: EncryptedConfigBackupEnvelope = serde_json::from_str(raw_text)
        .map_err(|_| "Ungültiges Backup-Dateiformat (kein gültiges JSON-Archiv).".to_string())?;

    if envelope.format == USER_EXPORT_FORMAT {
        return Err(
            "Diese Datei ist ein persönlicher Benutzer-Export (.sshuserbackup) und kein vollständiges System-Backup. Bitte importieren Sie sie nach der Anmeldung unter „Konto & Sicherheit“."
                .into(),
        );
    }
    if envelope.format != BACKUP_FORMAT {
        return Err("Diese Datei ist kein gültiger SSH-Console-Konfigurationsexport.".into());
    }
    if envelope.version != BACKUP_VERSION {
        return Err(format!(
            "Nicht unterstützte Backup-Version ({}).",
            envelope.version
        ));
    }
    if envelope.kdf != BACKUP_KDF || envelope.cipher != BACKUP_CIPHER {
        return Err("Nicht unterstütztes Verschlüsselungsverfahren in der Backup-Datei.".into());
    }
    if !(MIN_BACKUP_PBKDF2_ITERATIONS..=MAX_BACKUP_PBKDF2_ITERATIONS).contains(&envelope.iterations) {
        return Err("Ungültige KDF-Parameter in der Backup-Datei.".into());
    }

    let salt = STANDARD
        .decode(envelope.salt.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Salt) in der Backup-Datei.".to_string())?;
    let iv = STANDARD
        .decode(envelope.iv.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (IV) in der Backup-Datei.".to_string())?;
    let tag = STANDARD
        .decode(envelope.tag.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Tag) in der Backup-Datei.".to_string())?;
    let ciphertext = STANDARD
        .decode(envelope.ciphertext.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Ciphertext) in der Backup-Datei.".to_string())?;

    if !(16..=64).contains(&salt.len())
        || iv.len() != 12
        || tag.len() != 16
        || ciphertext.is_empty()
    {
        return Err("Ungültige Krypto-Parameter in der Backup-Datei.".into());
    }

    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, envelope.iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| format!("AES-Initialisierungsfehler: {e}"))?;
    let nonce = Nonce::from_slice(&iv);

    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: combined.as_slice(),
                    aad: BACKUP_AAD,
                },
            )
            .map_err(|_| {
                "Entschlüsselung fehlgeschlagen: Falsches Passwort oder beschädigte Backup-Datei."
                    .to_string()
            })?,
    );

    let payload: Value = serde_json::from_slice(plaintext.as_slice()).map_err(|_| {
        "Die entschlüsselte Backup-Datei enthält beschädigte Konfigurationsdaten.".to_string()
    })?;

    if !payload.is_object()
        || !payload.get("settings").is_some_and(|v| v.is_object())
        || !payload.get("users").is_some_and(|v| v.is_array())
    {
        return Err(
            "Die Backup-Datei enthält keine vollständige SSH-Console-Konfiguration.".into(),
        );
    }

    Ok((envelope, payload))
}

pub fn encrypt_user_export(
    payload: &Value,
    exported_at: &str,
    password: &str,
) -> Result<EncryptedConfigBackupEnvelope, String> {
    if password.chars().count() < 8 {
        return Err("Das Export-Passwort muss mindestens 8 Zeichen lang sein.".into());
    }

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut iv);

    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, BACKUP_PBKDF2_ITERATIONS);
    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|e| format!("Export-Daten konnten nicht serialisiert werden: {e}"))?,
    );

    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| format!("AES-Initialisierungsfehler: {e}"))?;
    let nonce = Nonce::from_slice(&iv);
    let combined = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: USER_EXPORT_AAD,
            },
        )
        .map_err(|e| format!("Export-Verschlüsselung fehlgeschlagen: {e}"))?;

    if combined.len() < 16 {
        return Err("Ungültige AES-GCM-Ausgabe.".into());
    }
    let split_at = combined.len() - 16;
    let ciphertext = &combined[..split_at];
    let tag = &combined[split_at..];

    Ok(EncryptedConfigBackupEnvelope {
        format: USER_EXPORT_FORMAT.to_string(),
        version: USER_EXPORT_VERSION,
        exported_at: exported_at.to_string(),
        source_engine: "rust".to_string(),
        kdf: BACKUP_KDF.to_string(),
        iterations: BACKUP_PBKDF2_ITERATIONS,
        salt: STANDARD.encode(salt),
        cipher: BACKUP_CIPHER.to_string(),
        iv: STANDARD.encode(iv),
        tag: STANDARD.encode(tag),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

pub fn decrypt_user_export(
    raw_text: &str,
    password: &str,
) -> Result<(EncryptedConfigBackupEnvelope, Value), String> {
    if raw_text.trim().is_empty() {
        return Err("Die Export-Datei ist leer.".into());
    }
    if raw_text.len() > MAX_BACKUP_FILE_BYTES {
        return Err("Die Export-Datei überschreitet die maximale Größe von 25 MB.".into());
    }
    if password.is_empty() {
        return Err("Bitte geben Sie das Passwort für die Export-Datei ein.".into());
    }

    let envelope: EncryptedConfigBackupEnvelope = serde_json::from_str(raw_text)
        .map_err(|_| "Ungültiges Dateiformat (kein gültiges JSON-Archiv).".to_string())?;

    if envelope.format == BACKUP_FORMAT {
        return Err(
            "Diese Datei ist ein vollständiges Admin-Systembackup (.sshbackup) und kein persönlicher Benutzer-Export. System-Backups können nur bei der Ersteinrichtung importiert werden."
                .into(),
        );
    }
    if envelope.format != USER_EXPORT_FORMAT {
        return Err("Diese Datei ist kein gültiger SSH-Console-Benutzerexport (.sshuserbackup).".into());
    }
    if envelope.version != USER_EXPORT_VERSION {
        return Err(format!(
            "Nicht unterstützte Export-Version ({}).",
            envelope.version
        ));
    }
    if envelope.kdf != BACKUP_KDF || envelope.cipher != BACKUP_CIPHER {
        return Err("Nicht unterstütztes Verschlüsselungsverfahren in der Export-Datei.".into());
    }
    if !(MIN_BACKUP_PBKDF2_ITERATIONS..=MAX_BACKUP_PBKDF2_ITERATIONS).contains(&envelope.iterations) {
        return Err("Ungültige KDF-Parameter in der Export-Datei.".into());
    }

    let salt = STANDARD
        .decode(envelope.salt.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Salt) in der Export-Datei.".to_string())?;
    let iv = STANDARD
        .decode(envelope.iv.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (IV) in der Export-Datei.".to_string())?;
    let tag = STANDARD
        .decode(envelope.tag.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Tag) in der Export-Datei.".to_string())?;
    let ciphertext = STANDARD
        .decode(envelope.ciphertext.trim())
        .map_err(|_| "Ungültige Krypto-Parameter (Ciphertext) in der Export-Datei.".to_string())?;

    if !(16..=64).contains(&salt.len())
        || iv.len() != 12
        || tag.len() != 16
        || ciphertext.is_empty()
    {
        return Err("Ungültige Krypto-Parameter in der Export-Datei.".into());
    }

    let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, envelope.iterations);
    let cipher = Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|e| format!("AES-Initialisierungsfehler: {e}"))?;
    let nonce = Nonce::from_slice(&iv);

    let mut combined = Vec::with_capacity(ciphertext.len() + tag.len());
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: combined.as_slice(),
                    aad: USER_EXPORT_AAD,
                },
            )
            .map_err(|_| {
                "Entschlüsselung fehlgeschlagen: Falsches Passwort oder beschädigte Export-Datei."
                    .to_string()
            })?,
    );

    let payload: Value = serde_json::from_slice(plaintext.as_slice()).map_err(|_| {
        "Die entschlüsselte Datei enthält beschädigte Exportdaten.".to_string()
    })?;

    if !payload.is_object()
        || (!payload.get("servers").is_some_and(|v| v.is_array())
            && !payload.get("commands").is_some_and(|v| v.is_array())
            && !payload.get("certificates").is_some_and(|v| v.is_array()))
    {
        return Err("Die Export-Datei enthält keine gültigen Benutzerdaten.".into());
    }

    Ok((envelope, payload))
}

fn parse_csv_line(line: &str, delimiter: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            if ch == '"' {
                if i + 1 < chars.len() && chars[i + 1] == '"' {
                    current.push('"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' && current.trim().is_empty() {
            current.clear();
            in_quotes = true;
        } else if ch == delimiter {
            fields.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(ch);
        }
        i += 1;
    }
    fields.push(current.trim().to_string());
    fields
}

fn looks_like_header_row(cols: &[String]) -> bool {
    let first = cols
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        first.as_str(),
        "ip" | "ip-adresse" | "ip_address" | "ipadresse" | "host" | "server" | "server-ip"
    ) {
        return true;
    }
    let joined = cols
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    joined.contains("bmc")
        && (joined.contains("bezeichnung")
            || joined.contains("port")
            || joined.contains("user")
            || joined.contains("benutzer"))
}

/// Parses CSV/TXT server imports in format:
/// `IP,BMC-IP,Bezeichnung,Port,User,Notiz(optional)`
pub fn parse_server_import_text(
    raw_text: &str,
    default_ssh_user: &str,
) -> ServerImportParseResult {
    let clean_default_user = crate::ssh::validate_ssh_user(default_ssh_user)
        .unwrap_or_else(|_| "root".to_string());
    let cleaned = raw_text.trim_start_matches('\u{feff}');
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut skipped_header = false;
    let mut checked_first_data_line = false;

    for (idx, raw_line) in cleaned.lines().enumerate() {
        let line_number = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        let delimiter = if !trimmed.contains(',') && trimmed.contains(';') {
            ';'
        } else {
            ','
        };
        let cols = parse_csv_line(trimmed, delimiter);

        if !checked_first_data_line {
            checked_first_data_line = true;
            let first_is_ip = cols
                .first()
                .map(|c| crate::ssh::validate_ip(c).is_ok())
                .unwrap_or(false);
            if !first_is_ip && looks_like_header_row(&cols) {
                skipped_header = true;
                continue;
            }
        }

        let raw_ip = cols.first().map(|s| s.trim()).unwrap_or("");
        let raw_bmc = cols.get(1).map(|s| s.trim()).unwrap_or("");
        let raw_label = cols.get(2).map(|s| s.trim()).unwrap_or("");
        let raw_port = cols.get(3).map(|s| s.trim()).unwrap_or("");
        let raw_user = cols.get(4).map(|s| s.trim()).unwrap_or("");
        let raw_notes = if cols.len() > 6 {
            cols[5..].join(", ")
        } else {
            cols.get(5).cloned().unwrap_or_default()
        };

        let ip_address = match crate::ssh::validate_ip(raw_ip) {
            Ok(v) => v,
            Err(_) => {
                errors.push(ServerImportError {
                    line_number,
                    raw_line: trimmed.chars().take(140).collect(),
                    reason: format!(
                        "Ungültige Server-IP „{}“.",
                        if raw_ip.is_empty() { "(leer)" } else { raw_ip }
                    ),
                });
                continue;
            }
        };

        let bmc_ip_address = if raw_bmc.is_empty() {
            String::new()
        } else {
            match crate::ssh::validate_ip(raw_bmc) {
                Ok(v) => v,
                Err(_) => {
                    errors.push(ServerImportError {
                        line_number,
                        raw_line: trimmed.chars().take(140).collect(),
                        reason: format!("Ungültige BMC-IP „{raw_bmc}“."),
                    });
                    continue;
                }
            }
        };

        let port: u16 = if raw_port.is_empty() {
            22
        } else {
            match raw_port.parse::<u16>() {
                Ok(p) if p >= 1 => p,
                _ => {
                    errors.push(ServerImportError {
                        line_number,
                        raw_line: trimmed.chars().take(140).collect(),
                        reason: format!("Ungültiger Port „{raw_port}“ (1–65535 erwartet)."),
                    });
                    continue;
                }
            }
        };

        let ssh_user = if raw_user.is_empty() {
            clean_default_user.clone()
        } else {
            match crate::ssh::validate_ssh_user(raw_user) {
                Ok(u) => u,
                Err(_) => {
                    errors.push(ServerImportError {
                        line_number,
                        raw_line: trimmed.chars().take(140).collect(),
                        reason: format!("Ungültiger SSH-Benutzer „{raw_user}“."),
                    });
                    continue;
                }
            }
        };

        let label: String = if raw_label.is_empty() {
            ip_address.clone()
        } else {
            raw_label.chars().take(120).collect()
        };
        let notes: String = raw_notes.trim().chars().take(2000).collect();

        entries.push(ParsedServerImportEntry {
            line_number,
            ip_address,
            bmc_ip_address,
            label,
            port,
            ssh_user,
            notes,
        });
    }

    ServerImportParseResult {
        entries,
        errors,
        skipped_header,
    }
}
