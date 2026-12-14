import crypto from 'node:crypto';
import type {
  AppSettings,
  ExecutionLog,
  ServerCategory,
  SshCommand,
  StoredApiKey,
  StoredCertificateAuthority,
  StoredUser,
  StoredWebAuthnCredential,
  UserCertificateBundle,
  UserGroup,
  UserServer,
} from './store.ts';

export const BACKUP_FORMAT = 'ssh-console-encrypted-backup';
export const BACKUP_VERSION = 1;
export const BACKUP_KDF = 'pbkdf2-sha256';
export const BACKUP_CIPHER = 'aes-256-gcm';
export const BACKUP_PBKDF2_ITERATIONS = 600_000;
export const MIN_BACKUP_PBKDF2_ITERATIONS = 100_000;
export const MAX_BACKUP_PBKDF2_ITERATIONS = 2_000_000;
export const MAX_BACKUP_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB

const BACKUP_AAD = Buffer.from('ssh-console-backup:v1', 'utf8');

export interface EncryptedConfigBackupEnvelope {
  format: typeof BACKUP_FORMAT;
  version: number;
  exportedAt: string;
  sourceEngine: 'node' | 'rust';
  kdf: typeof BACKUP_KDF;
  iterations: number;
  salt: string; // base64 (16 bytes)
  cipher: typeof BACKUP_CIPHER;
  iv: string; // base64 (12 bytes)
  tag: string; // base64 (16 bytes)
  ciphertext: string; // base64
}

export interface PortableSettings extends Omit<AppSettings, 'ssoClientSecretEncrypted'> {
  ssoClientSecret: string | null;
}

export interface PortableUser extends Omit<StoredUser, 'totpSecretEncrypted'> {
  totpSecret: string | null;
}

export interface PortableCertificate
  extends Omit<UserCertificateBundle, 'privateKeyEncrypted' | 'passphraseEncrypted'> {
  privateKeyContent: string;
  passphrase: string | null;
}

export interface PortableCertificateAuthority
  extends Omit<StoredCertificateAuthority, 'privateKeyEncrypted' | 'passphraseEncrypted'> {
  privateKeyContent: string;
  passphrase: string | null;
}

export interface PortableKnownHostEntry {
  userId: string;
  content: string;
}

export interface PortableConfigBackupPayload {
  schemaVersion: number;
  exportedAt: string;
  sourceEngine: 'node' | 'rust';
  settings: PortableSettings;
  groups: UserGroup[];
  users: PortableUser[];
  apiKeys: StoredApiKey[];
  webauthnCredentials: StoredWebAuthnCredential[];
  commands: SshCommand[];
  servers: UserServer[];
  serverCategories: ServerCategory[];
  certificates: PortableCertificate[];
  certificateAuthorities: PortableCertificateAuthority[];
  logs: ExecutionLog[];
  knownHosts?: PortableKnownHostEntry[];
}

export interface BackupRestoreSummary {
  instanceName: string;
  sourceEngine: string;
  exportedAt: string;
  usersCount: number;
  groupsCount: number;
  serversCount: number;
  commandsCount: number;
  certificatesCount: number;
  casCount: number;
  logsCount: number;
}

export function encryptConfigBackup(
  payload: PortableConfigBackupPayload,
  password: string
): EncryptedConfigBackupEnvelope {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Das Export-Passwort muss mindestens 8 Zeichen lang sein.');
  }

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(
    Buffer.from(password, 'utf8'),
    salt,
    BACKUP_PBKDF2_ITERATIONS,
    32,
    'sha256'
  );

  try {
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(BACKUP_AAD);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    plaintext.fill(0);

    return {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION,
      exportedAt: payload.exportedAt,
      sourceEngine: 'node',
      kdf: BACKUP_KDF,
      iterations: BACKUP_PBKDF2_ITERATIONS,
      salt: salt.toString('base64'),
      cipher: BACKUP_CIPHER,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    key.fill(0);
  }
}

export function decryptConfigBackup(
  rawText: string,
  password: string
): { envelope: EncryptedConfigBackupEnvelope; payload: PortableConfigBackupPayload } {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error('Die Backup-Datei ist leer.');
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_BACKUP_FILE_BYTES) {
    throw new Error('Die Backup-Datei überschreitet die maximale Größe von 25 MB.');
  }
  if (typeof password !== 'string' || !password) {
    throw new Error('Bitte geben Sie das Passwort für die Backup-Datei ein.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Ungültiges Backup-Dateiformat (kein gültiges JSON-Archiv).');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Ungültige Struktur der Backup-Datei.');
  }

  const env = parsed as Record<string, unknown>;
  if (env.format === USER_EXPORT_FORMAT) {
    throw new Error(
      'Diese Datei ist ein persönlicher Benutzer-Export (.sshuserbackup) und kein vollständiges System-Backup. Bitte importieren Sie sie nach der Anmeldung unter „Konto & Sicherheit“.'
    );
  }
  if (env.format !== BACKUP_FORMAT) {
    throw new Error('Diese Datei ist kein gültiger SSH-Console-Konfigurationsexport.');
  }
  if (env.version !== BACKUP_VERSION) {
    throw new Error(`Nicht unterstützte Backup-Version (${String(env.version)}).`);
  }
  if (env.kdf !== BACKUP_KDF || env.cipher !== BACKUP_CIPHER) {
    throw new Error('Nicht unterstütztes Verschlüsselungsverfahren in der Backup-Datei.');
  }

  const iterations = Number(env.iterations);
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_BACKUP_PBKDF2_ITERATIONS ||
    iterations > MAX_BACKUP_PBKDF2_ITERATIONS
  ) {
    throw new Error('Ungültige KDF-Parameter in der Backup-Datei.');
  }

  if (
    typeof env.salt !== 'string' ||
    typeof env.iv !== 'string' ||
    typeof env.tag !== 'string' ||
    typeof env.ciphertext !== 'string'
  ) {
    throw new Error('Unvollständige Verschlüsselungsdaten in der Backup-Datei.');
  }

  const salt = Buffer.from(env.salt, 'base64');
  const iv = Buffer.from(env.iv, 'base64');
  const tag = Buffer.from(env.tag, 'base64');
  const ciphertext = Buffer.from(env.ciphertext, 'base64');

  if (salt.length < 16 || salt.length > 64 || iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
    throw new Error('Ungültige Krypto-Parameter in der Backup-Datei.');
  }

  const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
  let decryptedBuf: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(BACKUP_AAD);
    decipher.setAuthTag(tag);
    decryptedBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Entschlüsselung fehlgeschlagen: Falsches Passwort oder beschädigte Backup-Datei.');
  } finally {
    key.fill(0);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(decryptedBuf.toString('utf8'));
  } catch {
    throw new Error('Die entschlüsselte Backup-Datei enthält beschädigte Konfigurationsdaten.');
  } finally {
    decryptedBuf.fill(0);
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Ungültiger Inhalt der entschlüsselten Konfiguration.');
  }

  const typedPayload = payload as PortableConfigBackupPayload;
  if (!typedPayload.settings || typeof typedPayload.settings !== 'object' || !Array.isArray(typedPayload.users)) {
    throw new Error('Die Backup-Datei enthält keine vollständige SSH-Console-Konfiguration.');
  }

  const envelope: EncryptedConfigBackupEnvelope = {
    format: BACKUP_FORMAT,
    version: BACKUP_VERSION,
    exportedAt: typeof env.exportedAt === 'string' ? env.exportedAt : '',
    sourceEngine: env.sourceEngine === 'rust' ? 'rust' : 'node',
    kdf: BACKUP_KDF,
    iterations,
    salt: env.salt,
    cipher: BACKUP_CIPHER,
    iv: env.iv,
    tag: env.tag,
    ciphertext: env.ciphertext,
  };

  return { envelope, payload: typedPayload };
}

// ---------------------------------------------------------------------------
// Portable User-Level Export & Import (user-agnostic, password-encrypted)
// ---------------------------------------------------------------------------

export const USER_EXPORT_FORMAT = 'ssh-console-user-export';
export const USER_EXPORT_VERSION = 1;
const USER_EXPORT_AAD = Buffer.from('ssh-console-user-export:v1', 'utf8');

export interface EncryptedUserExportEnvelope {
  format: typeof USER_EXPORT_FORMAT;
  version: number;
  exportedAt: string;
  sourceEngine: 'node' | 'rust';
  kdf: typeof BACKUP_KDF;
  iterations: number;
  salt: string; // base64 (16 bytes)
  cipher: typeof BACKUP_CIPHER;
  iv: string; // base64 (12 bytes)
  tag: string; // base64 (16 bytes)
  ciphertext: string; // base64
}

export interface PortableUserExportJumpHost {
  ipAddress: string;
  port: number;
  sshUser: string;
  label?: string;
}

export interface PortableUserExportServer {
  label: string;
  ipAddress: string;
  bmcIpAddress: string;
  port: number;
  sshUser: string;
  notes: string;
  categories: string[];
  jumpHosts: PortableUserExportJumpHost[];
  pingEnabled: boolean;
  ignoreHostKey: boolean;
  postQuantumKex?: 'default' | 'off' | 'preferred' | 'strict';
}

export interface PortableUserExportCommand {
  name: string;
  category: string;
  kind: 'single' | 'chain' | 'workflow';
  command: string;
  steps: Array<{ command: string; sleepAfterSec: number }>;
  workflowJson?: string;
  stopOnError: boolean;
  description: string;
  timeoutSec: number;
  enabled: boolean;
}

export interface PortableUserExportCertificate {
  name: string;
  privateKeyFileName: string;
  publicKeyFileName: string;
  certFileName: string;
  privateKeyContent: string;
  publicKeyContent: string;
  certContent: string;
  passphrase: string | null;
}

export interface PortableUserExportPayload {
  schemaVersion: number;
  exportedAt: string;
  sourceEngine: 'node' | 'rust';
  serverCategories: string[];
  servers: PortableUserExportServer[];
  commands: PortableUserExportCommand[];
  certificates: PortableUserExportCertificate[];
}

export interface UserExportImportSummary {
  exportedAt: string;
  sourceEngine: string;
  serversImported: number;
  serversSkipped: number;
  categoriesCreated: number;
  commandsImported: number;
  commandsSkipped: number;
  certificatesImported: number;
  certificatesSkipped: number;
  warnings: string[];
}

export function encryptUserExport(
  payload: PortableUserExportPayload,
  password: string
): EncryptedUserExportEnvelope {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Das Export-Passwort muss mindestens 8 Zeichen lang sein.');
  }

  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(
    Buffer.from(password, 'utf8'),
    salt,
    BACKUP_PBKDF2_ITERATIONS,
    32,
    'sha256'
  );

  try {
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(USER_EXPORT_AAD);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    plaintext.fill(0);

    return {
      format: USER_EXPORT_FORMAT,
      version: USER_EXPORT_VERSION,
      exportedAt: payload.exportedAt,
      sourceEngine: 'node',
      kdf: BACKUP_KDF,
      iterations: BACKUP_PBKDF2_ITERATIONS,
      salt: salt.toString('base64'),
      cipher: BACKUP_CIPHER,
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    key.fill(0);
  }
}

export function decryptUserExport(
  rawText: string,
  password: string
): { envelope: EncryptedUserExportEnvelope; payload: PortableUserExportPayload } {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error('Die Export-Datei ist leer.');
  }
  if (Buffer.byteLength(rawText, 'utf8') > MAX_BACKUP_FILE_BYTES) {
    throw new Error('Die Export-Datei überschreitet die maximale Größe von 25 MB.');
  }
  if (typeof password !== 'string' || !password) {
    throw new Error('Bitte geben Sie das Passwort für die Export-Datei ein.');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Ungültiges Dateiformat (kein gültiges JSON-Archiv).');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Ungültige Struktur der Export-Datei.');
  }

  const env = parsed as Record<string, unknown>;
  if (env.format === BACKUP_FORMAT) {
    throw new Error(
      'Diese Datei ist ein vollständiges Admin-Systembackup (.sshbackup) und kein persönlicher Benutzer-Export. System-Backups können nur bei der Ersteinrichtung importiert werden.'
    );
  }
  if (env.format !== USER_EXPORT_FORMAT) {
    throw new Error('Diese Datei ist kein gültiger SSH-Console-Benutzerexport (.sshuserbackup).');
  }
  if (env.version !== USER_EXPORT_VERSION) {
    throw new Error(`Nicht unterstützte Export-Version (${String(env.version)}).`);
  }
  if (env.kdf !== BACKUP_KDF || env.cipher !== BACKUP_CIPHER) {
    throw new Error('Nicht unterstütztes Verschlüsselungsverfahren in der Export-Datei.');
  }

  const iterations = Number(env.iterations);
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_BACKUP_PBKDF2_ITERATIONS ||
    iterations > MAX_BACKUP_PBKDF2_ITERATIONS
  ) {
    throw new Error('Ungültige KDF-Parameter in der Export-Datei.');
  }

  if (
    typeof env.salt !== 'string' ||
    typeof env.iv !== 'string' ||
    typeof env.tag !== 'string' ||
    typeof env.ciphertext !== 'string'
  ) {
    throw new Error('Unvollständige Verschlüsselungsdaten in der Export-Datei.');
  }

  const salt = Buffer.from(env.salt, 'base64');
  const iv = Buffer.from(env.iv, 'base64');
  const tag = Buffer.from(env.tag, 'base64');
  const ciphertext = Buffer.from(env.ciphertext, 'base64');

  if (salt.length < 16 || salt.length > 64 || iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
    throw new Error('Ungültige Krypto-Parameter in der Export-Datei.');
  }

  const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
  let decryptedBuf: Buffer | null = null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(USER_EXPORT_AAD);
    decipher.setAuthTag(tag);
    decryptedBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Entschlüsselung fehlgeschlagen: Falsches Passwort oder beschädigte Export-Datei.');
  } finally {
    key.fill(0);
  }

  let payload: unknown;
  try {
    payload = JSON.parse(decryptedBuf.toString('utf8'));
  } catch {
    throw new Error('Die entschlüsselte Datei enthält beschädigte Exportdaten.');
  } finally {
    decryptedBuf.fill(0);
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Ungültiger Inhalt der entschlüsselten Export-Datei.');
  }

  const obj = payload as Record<string, unknown>;
  if (
    !Array.isArray(obj.servers) &&
    !Array.isArray(obj.commands) &&
    !Array.isArray(obj.certificates)
  ) {
    throw new Error('Die Export-Datei enthält keine gültigen Benutzerdaten.');
  }

  const normalizedPayload: PortableUserExportPayload = {
    schemaVersion: Number(obj.schemaVersion) || 1,
    exportedAt: typeof obj.exportedAt === 'string' ? obj.exportedAt : '',
    sourceEngine: obj.sourceEngine === 'rust' ? 'rust' : 'node',
    serverCategories: Array.isArray(obj.serverCategories)
      ? obj.serverCategories.filter((c): c is string => typeof c === 'string')
      : [],
    servers: Array.isArray(obj.servers) ? (obj.servers as PortableUserExportServer[]) : [],
    commands: Array.isArray(obj.commands) ? (obj.commands as PortableUserExportCommand[]) : [],
    certificates: Array.isArray(obj.certificates)
      ? (obj.certificates as PortableUserExportCertificate[])
      : [],
  };

  const envelope: EncryptedUserExportEnvelope = {
    format: USER_EXPORT_FORMAT,
    version: USER_EXPORT_VERSION,
    exportedAt: typeof env.exportedAt === 'string' ? env.exportedAt : normalizedPayload.exportedAt,
    sourceEngine: env.sourceEngine === 'rust' ? 'rust' : 'node',
    kdf: BACKUP_KDF,
    iterations,
    salt: env.salt,
    cipher: BACKUP_CIPHER,
    iv: env.iv,
    tag: env.tag,
    ciphertext: env.ciphertext,
  };

  return { envelope, payload: normalizedPayload };
}
