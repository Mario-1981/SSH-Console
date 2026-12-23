export type UserRole = 'admin' | 'user';
export type AuthProvider = 'local' | 'sso';
export type WebAuthnCredentialKind = 'security-key' | 'passkey';

export interface GroupCaAssignment {
  caId: string;
  principals: string[];
  includeOwnerPrincipal: boolean;
  validity: string;
  autoRenewBeforeSeconds?: number;
}

export interface GroupPermissions {
  manageOwnServers: boolean;
  createSingleCommands: boolean;
  createChainCommands: boolean;
  createWorkflowCommands: boolean;
  uploadCertificates: boolean;
  uploadSignedCert: boolean;
  generateTestCertificates: boolean;
  requireCertificatePassphrase: boolean;
  storeCertificatePassphrase: boolean;
  selfSignCertificates: boolean;
  autoRenewCertificates: boolean;
  useApi: boolean;
  shareResources: boolean;
  useSshShell: boolean;
  useSshShellCustomIp: boolean;
  executeCommands: boolean;
  viewOwnLogs: boolean;
  caSigningAssignments: GroupCaAssignment[];
}

export interface UserGroup {
  id: string;
  name: string;
  description: string;
  isSystem: boolean;
  isImmutable: boolean;
  isAdmin: boolean;
  permissions: GroupPermissions;
  memberCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface ShareableUser {
  id: string;
  username: string;
  displayName: string;
  role: UserRole;
  groupId: string;
  groupName: string;
  active: boolean;
}

export interface User {
  id: string;
  username: string;
  displayName: string;
  role: UserRole;
  groupId: string;
  groupName: string;
  permissions: GroupPermissions;
  authProvider: AuthProvider;
  email: string;
  defaultSshUser: string;
  active: boolean;
  pingEnabled: boolean;
  totpEnabled: boolean;
  securityKeyCount: number;
  passkeyCount: number;
  hasTwoFactor: boolean;
  mustSetupTwoFactor: boolean;
  mustSetupPasskey: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface UserApiKey {
  id: string;
  name: string;
  keyPrefix: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface WebAuthnCredentialItem {
  id: string;
  kind: WebAuthnCredentialKind;
  name: string;
  transports: string[];
  createdAt: string;
  lastUsedAt: string | null;
}

export interface UserSecurityStatus {
  totpEnabled: boolean;
  recoveryCodesRemaining: number;
  securityKeys: WebAuthnCredentialItem[];
  passkeys: WebAuthnCredentialItem[];
}

export type PostQuantumKexPolicy = 'preferred' | 'strict';
export type ServerPostQuantumKex = 'default' | PostQuantumKexPolicy;
export type SshKeyAlgorithm = 'ed25519' | 'mldsa44-ed25519';

export interface SshPqCapabilities {
  sshAvailable: boolean;
  sshVersion: string;
  supportedPqKex: string[];
  supportedPqSig?: string[];
  pqSigSupported?: boolean;
  pqCertSupported?: boolean;
}

export interface AppSettings {
  instanceName: string;
  initializedAt: string | null;
  pingAllowed: boolean;
  pingIntervalSec: number;
  pingOfflineThreshold?: number;
  pingOfflineMultiplier?: number;
  ssoEnabled: boolean;
  ssoProviderName: string;
  ssoAutoCreateUsers: boolean;
  ssoConfigured: boolean;
  ssoTestedAt: string | null;
  localLoginDisabled: boolean;
  twoFactorEnabled: boolean;
  twoFactorEnforced: boolean;
  passkeyEnabled: boolean;
  passkeyEnforced: boolean;
  allowInsecureHostKey: boolean;
  postQuantumKex?: PostQuantumKexPolicy;
  publicUrl?: string;
  maxBackgroundJobs?: number;
}

export interface SsoLogoutAction {
  endpoint: string;
  url: string;
  method: 'GET' | 'POST';
  params: Record<string, string>;
}

export interface AdminAuthSettings {
  ssoEnabled: boolean;
  ssoProviderName: string;
  ssoIssuerUrl: string;
  ssoAuthUrl: string;
  ssoTokenUrl: string;
  ssoUserinfoUrl: string;
  ssoJwksUrl?: string;
  ssoLogoutUrl?: string;
  ssoClientId: string;
  ssoHasClientSecret: boolean;
  ssoScopes: string;
  ssoAutoCreateUsers: boolean;
  ssoConfigured: boolean;
  ssoTestedAt: string | null;
  ssoLastVerifiedAlg?: string | null;
  supportedSsoSigningAlgs?: string[];
  localLoginDisabled: boolean;
  twoFactorEnabled: boolean;
  twoFactorEnforced: boolean;
  passkeyEnabled: boolean;
  passkeyEnforced: boolean;
  allowInsecureHostKey: boolean;
  postQuantumKex?: PostQuantumKexPolicy;
  sshCapabilities?: SshPqCapabilities;
  publicUrl: string;
  callbackUrl: string;
  logoutCallbackUrl?: string;
}

export type LoginResponse =
  | {
      requiresTwoFactor?: false;
      user: User;
      sessionToken?: string;
    }
  | {
      requiresTwoFactor: true;
      ticket: string;
      methods: {
        totp: boolean;
        securityKey: boolean;
      };
      webauthnOptions: Record<string, unknown> | null;
    };

export interface AppStatus {
  initialized: boolean;
  settings: AppSettings;
  user: User | null;
  opensshAvailable: boolean;
  sshCapabilities?: SshPqCapabilities;
}

export type CommandKind = 'single' | 'chain' | 'workflow';

export interface CommandStep {
  command: string;
  sleepAfterSec: number;
}

export interface SshCommand {
  id: string;
  userId: string;
  name: string;
  category: string;
  kind: CommandKind;
  command: string;
  steps: CommandStep[];
  workflowJson?: string;
  stopOnError: boolean;
  description: string;
  timeoutSec: number;
  enabled: boolean;
  createdBy: string;
  sharedWithAll: boolean;
  sharedWithUserIds: string[];
  createdAt: string;
  updatedAt: string;
}

export interface ServerCategory {
  id: string;
  userId: string;
  name: string;
  createdAt: string;
}

export interface JumpHost {
  ipAddress: string;
  port: number;
  sshUser: string;
  label?: string;
  serverId?: string;
}

export interface UserServer {
  id: string;
  userId: string;
  ownerUsername: string;
  label: string;
  ipAddress: string;
  bmcIpAddress: string;
  bmcIpAddress2: string;
  port: number;
  sshUser: string;
  notes: string;
  categories?: string[];
  jumpHosts?: JumpHost[];
  pingEnabled: boolean;
  ignoreHostKey?: boolean;
  postQuantumKex?: ServerPostQuantumKex;
  lastKexAlgorithm?: string | null;
  lastKexAt?: string | null;
  lastOnlineAt?: string | null;
  sharedWithAll: boolean;
  sharedWithUserIds: string[];
  createdAt: string;
}

export function isPostQuantumKexAlgorithm(alg?: string | null): boolean {
  if (!alg) return false;
  const lower = alg.trim().toLowerCase();
  return lower.startsWith('mlkem') || lower.startsWith('sntrup761');
}

export interface BmcCheckResult {
  serverId: string;
  slot?: 1 | 2;
  bmcIpAddress: string;
  url: string;
  port: number;
  reachable: boolean;
  httpStatus: number | null;
  tlsProtocol: string | null;
  latencyMs: number | null;
  checkedAt: string;
  error?: string;
}

export interface ParsedCertMetadata {
  hasCertificate?: boolean;
  certAlgorithm: string;
  pubKeyAlgorithm: string;
  serial: string;
  certType: 'user' | 'host' | 'keypair' | 'unknown';
  keyId: string;
  principals: string[];
  validAfter: string;
  validBefore: string;
  validAfterUnix: number;
  validBeforeUnix: number;
  isExpired: boolean;
  isNotYetValid: boolean;
  criticalOptions: string[];
  extensions: string[];
  pubKeyFingerprint: string;
  caFingerprint: string;
  privateKeyFormat: 'openssh-v1' | 'pem-rsa' | 'pem-ec' | 'pem-pkcs8' | 'unknown';
  privateKeyEncrypted: boolean;
  pubKeyMatchesCert: boolean;
  privateKeyMatchesPub: boolean | null;
  warnings: string[];
}

export type CertificateAutoRenewMode = 'admin' | 'user';

export interface CertificateAutoRenewConfig {
  enabled: boolean;
  mode: CertificateAutoRenewMode;
  caId: string;
  caName: string;
  principals: string[];
  includeOwnerPrincipal: boolean;
  validity: string;
  keyIdPrefix: string;
  renewBeforeSeconds: number;
  enabledByUserId: string;
  enabledByUsername: string;
  enabledAt: string;
  lastRenewedAt: string | null;
  lastCheckedAt: string | null;
  lastError: string | null;
  revokedAt: string | null;
  revokedReason: string | null;
}

export interface UserCertificate {
  id: string;
  userId: string;
  ownerUsername: string;
  name: string;
  privateKeyFileName: string;
  publicKeyFileName: string;
  certFileName: string;
  metadata: ParsedCertMetadata;
  hasStoredPassphrase?: boolean;
  autoRenew?: CertificateAutoRenewConfig | null;
  sharedWithAll: boolean;
  sharedWithUserIds: string[];
  uploadedAt: string;
}

export interface CertificateAuthority {
  id: string;
  name: string;
  description: string;
  privateKeyFileName: string;
  publicKeyFileName: string;
  publicKey: string;
  keyType: string;
  fingerprint: string;
  privateKeyFormat: 'openssh-v1' | 'pem-rsa' | 'pem-ec' | 'pem-pkcs8' | 'unknown';
  privateKeyEncrypted: boolean;
  hasStoredPassphrase: boolean;
  createdBy: string;
  createdByUsername: string;
  createdAt: string;
  updatedAt: string;
}

export interface AssignedSigningCa {
  id: string;
  name: string;
  description: string;
  keyType: string;
  fingerprint: string;
  hasStoredPassphrase: boolean;
  principals: string[];
  includeOwnerPrincipal: boolean;
  effectivePrincipals: string[];
  validity: string;
  autoRenewBeforeSeconds: number;
}

export interface ExecutionLog {
  id: string;
  userId: string;
  username: string;
  commandId: string;
  commandName: string;
  commandText: string;
  targetIp: string;
  targetPort: number;
  sshUser: string;
  serverLabel: string;
  certificateId: string;
  certificateKeyId: string;
  mode: 'openssh-live' | 'sandbox-dry-run';
  sshInvocation: string;
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  negotiatedKex?: string;
  executedAt: string;
}

export type BackgroundJobStatus = 'running' | 'completed' | 'partial' | 'failed';

export interface BackgroundJob {
  id: string;
  userId: string;
  username: string;
  title: string;
  commandNames: string[];
  targetLabels: string[];
  totalTargets: number;
  completedTargets: number;
  successCount: number;
  failedCount: number;
  status: BackgroundJobStatus;
  startedAt: string;
  finishedAt: string | null;
  durationMs: number | null;
  timeoutSec: number;
  estimatedTimeoutSec: number;
  read: boolean;
  errorMessage?: string | null;
  results: ExecutionLog[];
}

export interface BackgroundJobsResponse {
  jobs: BackgroundJob[];
  activeCount: number;
  totalActiveCount?: number;
  unreadCount: number;
  maxBackgroundJobs: number;
}

export interface AdminBackgroundJobsResponse {
  jobs: BackgroundJob[];
  activeCount: number;
  maxBackgroundJobs: number;
}

export interface RustProjectFile {
  path: string;
  size: number;
  content: string;
}

export interface ServerPingStatus {
  serverId: string;
  ipAddress: string;
  port: number;
  online: boolean;
  latencyMs: number | null;
  method: 'icmp-ping' | 'tcp-ping';
  checkedAt: string;
  lastOnlineAt?: string | null;
  consecutiveFailures?: number;
  backoffActive?: boolean;
  effectiveIntervalSec?: number;
  error?: string;
}

export interface DashboardPingResponse {
  statuses: Record<string, ServerPingStatus>;
  intervalSec: number;
  offlineThreshold?: number;
  offlineMultiplier?: number;
  backoffCount?: number;
  lastCycleAt: string | null;
  nextCycleAt: string | null;
  pacingMs?: number | null;
  activeTargetCount?: number;
  pingMode: 'icmp-ping' | 'tcp-ping';
  globalPingAllowed: boolean;
  userPingEnabled: boolean;
}

export type DatabaseEngine = 'sqlite' | 'mariadb';
export type MigrationDirection = 'sqlite-to-mariadb' | 'mariadb-to-sqlite';

export interface DatabaseTableCount {
  table: string;
  label: string;
  rows: number;
}

export interface MariaDbConfigPublic {
  configured: boolean;
  host: string;
  port: number;
  database: string;
  username: string;
  hasPassword: boolean;
  ssl: boolean;
  sslRejectUnauthorized: boolean;
}

export interface DatabaseStatus {
  engine: DatabaseEngine;
  runtime: 'nodejs' | 'rust';
  connected: boolean;
  mariadbVersion: string | null;
  sqlitePath: string;
  sqliteExists: boolean;
  sqliteSizeBytes: number;
  mariadb: MariaDbConfigPublic;
  tables: DatabaseTableCount[];
  totalRows: number;
  lastMigratedAt: string | null;
  lastMigrationDirection: MigrationDirection | null;
  lastSyncedAt: string | null;
  lastSyncError: string | null;
}

export interface MariaDbConfigPayload {
  host: string;
  port: number;
  database: string;
  username: string;
  password?: string;
  ssl: boolean;
  sslRejectUnauthorized: boolean;
}

export interface MariaDbTestResult {
  ok: boolean;
  version: string;
  database: string;
  latencyMs: number;
  existingTables: DatabaseTableCount[];
  existingRowCount: number;
}

export interface DatabaseMigrationResult {
  direction: MigrationDirection;
  engine: DatabaseEngine;
  migratedTables: DatabaseTableCount[];
  totalRows: number;
  durationMs: number;
  backupFileName: string | null;
  mariadbVersion: string | null;
}

export interface DatabaseMigrationResponse {
  migration: DatabaseMigrationResult;
  status: DatabaseStatus;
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

export interface UserExportCounts {
  servers: number;
  commands: number;
  certificates: number;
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

export interface ServerCsvImportError {
  lineNumber: number;
  rawLine: string;
  reason: string;
}

export interface ServerCsvImportResponse {
  importedCount: number;
  skippedDuplicatesCount: number;
  skippedHeader: boolean;
  errorCount: number;
  errors: ServerCsvImportError[];
  servers: UserServer[];
}

export type ActiveTab =
  | 'dashboard'
  | 'shell'
  | 'jobs'
  | 'servers'
  | 'certificates'
  | 'logs'
  | 'account'
  | 'admin-commands'
  | 'admin-users'
  | 'admin-ca'
  | 'admin-auth'
  | 'admin-database';
