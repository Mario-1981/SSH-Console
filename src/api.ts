import type {
  AdminAuthSettings,
  AdminBackgroundJobsResponse,
  AppSettings,
  AppStatus,
  AssignedSigningCa,
  BackgroundJob,
  BackgroundJobsResponse,
  BackupRestoreSummary,
  BmcCheckResult,
  CertificateAuthority,
  CommandKind,
  DashboardPingResponse,
  DatabaseMigrationResponse,
  DatabaseStatus,
  DatabaseTableCount,
  ExecutionLog,
  GroupPermissions,
  JumpHost,
  LoginResponse,
  MariaDbConfigPayload,
  MariaDbTestResult,
  MigrationDirection,
  PostQuantumKexPolicy,
  RustProjectFile,
  ServerCategory,
  ServerCsvImportResponse,
  ServerPostQuantumKex,
  ShareableUser,
  SshCommand,
  SsoLogoutAction,
  User,
  UserApiKey,
  UserCertificate,
  UserExportCounts,
  UserExportImportSummary,
  UserGroup,
  UserRole,
  UserSecurityStatus,
  UserServer,
  WebAuthnCredentialItem,
  WebAuthnCredentialKind,
} from './types';

export interface DatabaseMigrationConflictError extends Error {
  statusCode?: number;
  code?: string;
  existingRowCount?: number;
  existingTables?: DatabaseTableCount[];
}

const LEGACY_TOKEN_STORAGE_KEY = 'trixiessh_session_token';
let memoryToken: string | null = null;

// Purge any legacy browser-storage session token from earlier versions; rely on HttpOnly cookie + in-memory token.
try {
  window.localStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
  window.sessionStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
} catch {
  // ignore restricted storage
}

function getStoredToken(): string | null {
  return memoryToken;
}

export function setSessionToken(token: string | null) {
  setStoredToken(token);
}

function setStoredToken(token: string | null) {
  memoryToken = token;
  if (!token) {
    try {
      window.sessionStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
      window.localStorage.removeItem(LEGACY_TOKEN_STORAGE_KEY);
    } catch {
      // ignore restricted storage
    }
  }
}

function authHeaders(extra?: HeadersInit): Record<string, string> {
  const headers: Record<string, string> = {
    'X-Requested-With': 'SSHConsole',
  };
  if (extra) {
    if (extra instanceof Headers) {
      extra.forEach((v, k) => {
        headers[k] = v;
      });
    } else if (Array.isArray(extra)) {
      for (const [k, v] of extra) headers[k] = v;
    } else {
      Object.assign(headers, extra);
    }
  }
  const token = getStoredToken();
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
}

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

async function request<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    cache: 'no-store',
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...authHeaders(options?.headers),
    },
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (
      res.status === 401 &&
      !url.startsWith('/api/auth/login') &&
      !url.startsWith('/api/auth/passkey/login') &&
      !url.startsWith('/api/setup')
    ) {
      setStoredToken(null);
      unauthorizedHandler?.();
    }
    throw new Error((data as { error?: string }).error || `Anfrage fehlgeschlagen (${res.status})`);
  }
  return data as T;
}

export const api = {
  getStatus: () => request<AppStatus>('/api/status'),

  setupAdmin: async (payload: {
    username: string;
    displayName: string;
    password: string;
    instanceName: string;
  }) => {
    const res = await request<{ user: User; settings: AppSettings; sessionToken?: string }>('/api/setup', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.sessionToken) setStoredToken(res.sessionToken);
    return res;
  },

  restoreSetupBackup: (payload: { backupContent: string; password: string }) =>
    request<{ restored: BackupRestoreSummary; settings: AppSettings }>('/api/setup/restore', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  login: async (username: string, password: string): Promise<LoginResponse> => {
    const res = await request<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    if (!res.requiresTwoFactor && res.sessionToken) {
      setStoredToken(res.sessionToken);
    }
    return res;
  },

  verifyTwoFactorLogin: async (payload: {
    ticket: string;
    method: 'totp' | 'recovery' | 'security-key';
    code?: string;
    assertion?: unknown;
  }) => {
    const res = await request<{ user: User; sessionToken?: string }>('/api/auth/login/2fa', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (res.sessionToken) setStoredToken(res.sessionToken);
    return res;
  },

  getPasskeyLoginOptions: () =>
    request<{ challengeId: string; options: Record<string, unknown> }>(
      '/api/auth/passkey/login/options',
      { method: 'POST', body: JSON.stringify({}) }
    ),

  verifyPasskeyLogin: async (challengeId: string, response: unknown) => {
    const res = await request<{ user: User; sessionToken?: string }>(
      '/api/auth/passkey/login/verify',
      {
        method: 'POST',
        body: JSON.stringify({ challengeId, response }),
      }
    );
    if (res.sessionToken) setStoredToken(res.sessionToken);
    return res;
  },

  getSsoUrl: (mode: 'login' | 'test' = 'login') =>
    request<{ url: string; callbackUrl: string }>(
      `/api/auth/sso/url?mode=${encodeURIComponent(mode)}`
    ),

  logout: async () => {
    try {
      return await request<{ ok: boolean; ssoLogout?: SsoLogoutAction | null }>('/api/auth/logout', {
        method: 'POST',
      });
    } finally {
      setStoredToken(null);
    }
  },

  // Self-service 2FA & Passkeys
  getUserSecurity: () => request<UserSecurityStatus>('/api/auth/security'),

  setupTotp: () =>
    request<{ secret: string; otpauthUri: string }>('/api/auth/2fa/totp/setup', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  verifyTotp: (code: string) =>
    request<{ ok: boolean; recoveryCodes: string[]; user: User }>('/api/auth/2fa/totp/verify', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  disableTotp: () =>
    request<{ ok: boolean; user: User }>('/api/auth/2fa/totp', {
      method: 'DELETE',
    }),

  getWebAuthnRegisterOptions: (kind: WebAuthnCredentialKind, name: string) =>
    request<{ challengeId: string; options: Record<string, unknown> }>(
      '/api/auth/webauthn/register/options',
      {
        method: 'POST',
        body: JSON.stringify({ kind, name }),
      }
    ),

  verifyWebAuthnRegister: (challengeId: string, response: unknown, name: string) =>
    request<{ ok: boolean; credential: WebAuthnCredentialItem; user: User }>(
      '/api/auth/webauthn/register/verify',
      {
        method: 'POST',
        body: JSON.stringify({ challengeId, response, name }),
      }
    ),

  deleteWebAuthnCredential: (id: string) =>
    request<{ ok: boolean; user: User }>(`/api/auth/webauthn/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ ok: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),

  // Personal API Keys (curl certificate upload)
  listApiKeys: () => request<{ apiKeys: UserApiKey[] }>('/api/auth/api-keys'),

  createApiKey: (name: string) =>
    request<{ apiKey: UserApiKey; plainKey: string }>('/api/auth/api-keys', {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),

  deleteApiKey: (id: string) =>
    request<{ ok: boolean }>(`/api/auth/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Shareable user directory (for admins and groups with shareResources permission)
  listShareableUsers: () => request<{ users: ShareableUser[] }>('/api/users/shareable'),

  // Admin Users
  listUsers: () => request<{ users: User[] }>('/api/admin/users'),

  createUser: (payload: {
    username: string;
    displayName: string;
    password: string;
    role?: UserRole;
    groupId?: string;
    defaultSshUser: string;
  }) =>
    request<{ user: User }>('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateUser: (
    id: string,
    payload: {
      displayName?: string;
      role?: UserRole;
      groupId?: string;
      defaultSshUser?: string;
      active?: boolean;
      newPassword?: string;
    }
  ) =>
    request<{ user: User }>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  resetUserAuth: (id: string) =>
    request<{ ok: boolean; user: User }>(`/api/admin/users/${encodeURIComponent(id)}/reset-auth`, {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  deleteUser: (id: string) =>
    request<{ ok: boolean }>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Admin User Groups & Permissions
  listGroups: () => request<{ groups: UserGroup[] }>('/api/admin/groups'),

  createGroup: (payload: {
    name: string;
    description?: string;
    permissions: Partial<GroupPermissions>;
  }) =>
    request<{ group: UserGroup }>('/api/admin/groups', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateGroup: (
    id: string,
    payload: {
      name?: string;
      description?: string;
      permissions?: Partial<GroupPermissions>;
    }
  ) =>
    request<{ group: UserGroup }>(`/api/admin/groups/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteGroup: (id: string) =>
    request<{ ok: boolean; reassignedUsers: number }>(
      `/api/admin/groups/${encodeURIComponent(id)}`,
      {
        method: 'DELETE',
      }
    ),

  // Admin Authentication, SSO, 2FA & Passkey Policies
  getAdminAuthSettings: () =>
    request<{ authSettings: AdminAuthSettings; settings: AppSettings }>('/api/admin/auth/settings'),

  updateAdminAuthSettings: (payload: {
    ssoEnabled?: boolean;
    ssoProviderName?: string;
    ssoIssuerUrl?: string;
    ssoAuthUrl?: string;
    ssoTokenUrl?: string;
    ssoUserinfoUrl?: string;
    ssoJwksUrl?: string;
    ssoLogoutUrl?: string;
    ssoClientId?: string;
    ssoClientSecret?: string;
    clearSsoClientSecret?: boolean;
    ssoScopes?: string;
    ssoAutoCreateUsers?: boolean;
    localLoginDisabled?: boolean;
    twoFactorEnabled?: boolean;
    twoFactorEnforced?: boolean;
    passkeyEnabled?: boolean;
    passkeyEnforced?: boolean;
    allowInsecureHostKey?: boolean;
    postQuantumKex?: PostQuantumKexPolicy;
    publicUrl?: string;
  }) =>
    request<{ authSettings: AdminAuthSettings; settings: AppSettings; user: User | null }>(
      '/api/admin/auth/settings',
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }
    ),

  discoverOidc: (issuerUrl: string) =>
    request<{
      discovered: {
        issuer: string;
        authorizationEndpoint: string;
        tokenEndpoint: string;
        userinfoEndpoint: string;
        jwksUri?: string;
        endSessionEndpoint?: string;
        idTokenSigningAlgs?: string[];
      };
    }>('/api/admin/auth/sso/discover', {
      method: 'POST',
      body: JSON.stringify({ issuerUrl }),
    }),

  // Commands
  listCommands: (all = false) =>
    request<{ commands: SshCommand[] }>(`/api/commands${all ? '?all=1' : ''}`),

  createCommand: (payload: {
    name: string;
    category: string;
    kind: CommandKind;
    command: string;
    steps?: Array<{ command: string; sleepAfterSec: number }>;
    workflowJson?: string;
    stopOnError?: boolean;
    description: string;
    timeoutSec: number;
    enabled?: boolean;
    sharedWithAll?: boolean;
    sharedWithUserIds?: string[];
  }) =>
    request<{ command: SshCommand }>('/api/commands', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  loadPresetCommands: () =>
    request<{ added: SshCommand[]; commands: SshCommand[] }>('/api/commands/presets', {
      method: 'POST',
    }),

  updateCommand: (
    id: string,
    payload: Partial<
      Pick<
        SshCommand,
        | 'name'
        | 'category'
        | 'kind'
        | 'command'
        | 'steps'
        | 'workflowJson'
        | 'stopOnError'
        | 'description'
        | 'timeoutSec'
        | 'enabled'
        | 'sharedWithAll'
        | 'sharedWithUserIds'
      >
    >
  ) =>
    request<{ command: SshCommand }>(`/api/commands/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  shareCommand: (id: string, payload: { sharedWithAll: boolean; sharedWithUserIds: string[] }) =>
    request<{ command: SshCommand }>(`/api/commands/${encodeURIComponent(id)}/share`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  bulkUpdateCommands: (payload: {
    commandIds: string[];
    category?: string;
    enabled?: boolean;
    sharing?: { sharedWithAll: boolean; sharedWithUserIds: string[] };
  }) =>
    request<{ updatedCount: number; commands: SshCommand[] }>('/api/commands/bulk', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteCommand: (id: string) =>
    request<{ ok: boolean }>(`/api/commands/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Servers
  listServers: () => request<{ servers: UserServer[] }>('/api/servers'),

  // Server Categories
  listServerCategories: () =>
    request<{ categories: ServerCategory[] }>('/api/server-categories'),

  createServerCategory: (name: string) =>
    request<{ category: ServerCategory }>('/api/server-categories', {
      method: 'POST',
      body: JSON.stringify({ name }),
    }),

  deleteServerCategory: (id: string) =>
    request<{ ok: boolean }>(`/api/server-categories/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  createServer: (payload: {
    label: string;
    ipAddress: string;
    bmcIpAddress?: string;
    bmcIpAddress2?: string;
    port: number;
    sshUser: string;
    notes: string;
    categories?: string[];
    jumpHosts?: JumpHost[];
    pingEnabled?: boolean;
    ignoreHostKey?: boolean;
    postQuantumKex?: ServerPostQuantumKex;
    sharedWithAll?: boolean;
    sharedWithUserIds?: string[];
  }) =>
    request<{ server: UserServer }>('/api/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateServer: (
    id: string,
    payload: {
      label?: string;
      ipAddress?: string;
      bmcIpAddress?: string;
      bmcIpAddress2?: string;
      port?: number;
      sshUser?: string;
      notes?: string;
      categories?: string[];
      jumpHosts?: JumpHost[];
      pingEnabled?: boolean;
      ignoreHostKey?: boolean;
      postQuantumKex?: ServerPostQuantumKex;
    }
  ) =>
    request<{ server: UserServer }>(`/api/servers/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  checkServerBmc: (id: string, slot: 1 | 2 = 1) =>
    request<{ result: BmcCheckResult }>(`/api/servers/${encodeURIComponent(id)}/check-bmc`, {
      method: 'POST',
      body: JSON.stringify({ slot }),
    }),

  shareServer: (id: string, payload: { sharedWithAll: boolean; sharedWithUserIds: string[] }) =>
    request<{ server: UserServer }>(`/api/servers/${encodeURIComponent(id)}/share`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  bulkUpdateServers: (payload: {
    serverIds: string[];
    pingEnabled?: boolean;
    ignoreHostKey?: boolean;
    postQuantumKex?: ServerPostQuantumKex;
    categoriesAction?: 'add' | 'remove' | 'replace';
    categories?: string[];
    sharing?: { sharedWithAll: boolean; sharedWithUserIds: string[] };
  }) =>
    request<{ updatedCount: number; servers: UserServer[] }>('/api/servers/bulk', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteServer: (id: string) =>
    request<{ ok: boolean }>(`/api/servers/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  importServersCsv: (payload: {
    content: string;
    skipDuplicates?: boolean;
    pingEnabled?: boolean;
    postQuantumKex?: ServerPostQuantumKex;
    categories?: string[];
    sharedWithAll?: boolean;
  }) =>
    request<ServerCsvImportResponse>('/api/servers/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // SSH Host-Keys (known_hosts)
  resetHostKey: (payload: { serverId?: string; ipAddress?: string; port?: number }) =>
    request<{
      ok: boolean;
      ipAddress: string;
      port: number;
      removedCount: number;
      remainingCount: number;
    }>('/api/host-keys/reset', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getAdminHostKeyStats: () =>
    request<{ totalEntries: number; userFiles: number }>('/api/admin/host-keys'),

  clearAllAdminHostKeys: (filter?: { ipAddress?: string; port?: number }) =>
    request<{
      ok: boolean;
      removedCount: number;
      totalEntries: number;
      affectedFiles: number;
    }>('/api/admin/host-keys', {
      method: 'DELETE',
      body: JSON.stringify(filter ?? {}),
    }),

  // Certificates
  listCertificates: () => request<{ certificates: UserCertificate[] }>('/api/certificates'),

  uploadCertificate: (payload: {
    name: string;
    privateKeyFileName: string;
    publicKeyFileName: string;
    certFileName?: string;
    privateKeyContent: string;
    publicKeyContent: string;
    certContent?: string;
    passphrase?: string;
    overwrite?: boolean;
    sharedWithAll?: boolean;
    sharedWithUserIds?: string[];
  }) =>
    request<{ certificate: UserCertificate; replaced?: boolean }>('/api/certificates', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateCertificate: (
    id: string,
    payload: {
      name?: string;
      privateKeyFileName?: string;
      publicKeyFileName?: string;
      certFileName?: string;
      privateKeyContent?: string;
      publicKeyContent?: string;
      certContent?: string;
      removeCert?: boolean;
      passphrase?: string;
      clearPassphrase?: boolean;
    }
  ) =>
    request<{ ok: boolean; certificate: UserCertificate }>(
      `/api/certificates/${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }
    ),

  shareCertificate: (id: string, payload: { sharedWithAll: boolean; sharedWithUserIds: string[] }) =>
    request<{ certificate: UserCertificate }>(`/api/certificates/${encodeURIComponent(id)}/share`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  generateTestCertificate: (payload: {
    keyId: string;
    passphrase?: string;
    algorithm?: 'ed25519' | 'mldsa44-ed25519';
  }) =>
    request<{
      privateKey: string;
      publicKey: string;
      algorithm?: string;
    }>('/api/certificates/generate-test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  deleteCertificate: (id: string) =>
    request<{ ok: boolean }>(`/api/certificates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  listAdminCertificates: () =>
    request<{ certificates: UserCertificate[] }>('/api/admin/certificates'),

  deleteAdminCertificate: (id: string) =>
    request<{ ok: boolean }>(`/api/admin/certificates/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  signCertificatesWithCa: (payload: {
    caId: string;
    caPassphrase?: string;
    certificateIds: string[];
    principals: string;
    includeOwnerPrincipal?: boolean;
    validity?: string;
    keyId?: string;
    confirmOverwriteForeignCa?: boolean;
    autoRenew?: boolean;
    autoRenewBeforeSeconds?: number;
  }) =>
    request<{
      ok: boolean;
      caName: string;
      caFingerprint: string;
      principals: string[];
      validity: string;
      signedCount: number;
      failedCount: number;
      certificates: UserCertificate[];
      errors: Array<{ certificateId: string; certificateName?: string; error: string }>;
    }>('/api/admin/certificates/sign', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listAssignedSigningCas: () =>
    request<{ canSelfSign: boolean; cas: AssignedSigningCa[] }>('/api/certificates/signing-cas'),

  selfSignCertificatesWithCa: (payload: {
    caId: string;
    certificateIds: string[];
    confirmOverwriteForeignCa?: boolean;
    autoRenew?: boolean;
    autoRenewBeforeSeconds?: number;
  }) =>
    request<{
      ok: boolean;
      caName: string;
      caFingerprint: string;
      principals: string[];
      validity: string;
      signedCount: number;
      failedCount: number;
      certificates: UserCertificate[];
      errors: Array<{ certificateId: string; certificateName?: string; error: string }>;
    }>('/api/certificates/self-sign', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  revokeCertificateAutoRenew: (id: string) =>
    request<{ ok: boolean; certificate: UserCertificate }>(
      `/api/certificates/${encodeURIComponent(id)}/auto-renew`,
      {
        method: 'DELETE',
      }
    ),

  revokeCertificatesAutoRenewBatch: (certificateIds: string[]) =>
    request<{ ok: boolean; revokedCount: number; certificates: UserCertificate[] }>(
      '/api/certificates/auto-renew/revoke',
      {
        method: 'POST',
        body: JSON.stringify({ certificateIds }),
      }
    ),

  // Execution
  execute: (payload: {
    commandId: string;
    certificateId: string;
    targets: Array<
      | { serverId: string }
      | {
          ipAddress: string;
          port: number;
          sshUser: string;
          ignoreHostKey?: boolean;
          postQuantumKex?: ServerPostQuantumKex;
          jumpHosts?: JumpHost[];
        }
    >;
    passphrase?: string;
    workflowVars?: Record<string, string>;
    dryRun?: boolean;
  }) =>
    request<{ results: ExecutionLog[] }>('/api/execute', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeBatch: (payload: {
    certificateId: string;
    jobs: Array<{ serverId: string; commandId: string; workflowVars?: Record<string, string> }>;
    passphrase?: string;
    workflowVars?: Record<string, string>;
    dryRun?: boolean;
  }) =>
    request<{ results: ExecutionLog[] }>('/api/execute/batch', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  executeBatchAsync: (payload: {
    certificateId: string;
    jobs: Array<{ serverId: string; commandId: string; workflowVars?: Record<string, string> }>;
    passphrase?: string;
    workflowVars?: Record<string, string>;
    dryRun?: boolean;
  }) =>
    request<{ job: BackgroundJob; activeCount: number; maxBackgroundJobs: number }>(
      '/api/execute/batch/async',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    ),

  listBackgroundJobs: () => request<BackgroundJobsResponse>('/api/jobs'),

  listAdminBackgroundJobs: () => request<AdminBackgroundJobsResponse>('/api/admin/jobs'),

  getBackgroundJob: (id: string) =>
    request<{ job: BackgroundJob }>(`/api/jobs/${encodeURIComponent(id)}`),

  markBackgroundJobRead: (id: string) =>
    request<{ job: BackgroundJob; unreadCount: number }>(
      `/api/jobs/${encodeURIComponent(id)}/read`,
      { method: 'POST', body: JSON.stringify({}) }
    ),

  markAllBackgroundJobsRead: () =>
    request<{ ok: boolean; unreadCount: number }>('/api/jobs/read-all', {
      method: 'POST',
      body: JSON.stringify({}),
    }),

  deleteBackgroundJob: (id: string) =>
    request<{ ok: boolean }>(`/api/jobs/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  updateBackgroundJobSettings: (maxBackgroundJobs: number) =>
    request<{
      settings: AppSettings;
      maxBackgroundJobs: number;
      activeCount: number;
      totalActiveCount?: number;
    }>(
      '/api/admin/jobs/settings',
      {
        method: 'PATCH',
        body: JSON.stringify({ maxBackgroundJobs }),
      }
    ),

  // Interactive SSH Shell
  createShellTicket: (payload: {
    serverId?: string;
    ipAddress?: string;
    port?: number;
    sshUser?: string;
    ignoreHostKey?: boolean;
    postQuantumKex?: ServerPostQuantumKex;
    jumpHosts?: JumpHost[];
    certificateId: string;
    passphrase?: string;
    cols: number;
    rows: number;
  }) =>
    request<{
      ticket: string;
      targetIp: string;
      targetPort: number;
      sshUser: string;
      serverLabel: string;
      certificateName: string;
      opensshAvailable: boolean;
      jumpHosts?: JumpHost[];
      postQuantumKex?: PostQuantumKexPolicy;
    }>('/api/shell/ticket', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Dashboard Ping Monitor
  getDashboardStatus: () => request<DashboardPingResponse>('/api/dashboard/status'),

  triggerPing: (serverId?: string) =>
    request<DashboardPingResponse>('/api/dashboard/ping', {
      method: 'POST',
      body: JSON.stringify(serverId ? { serverId } : {}),
    }),

  updateUserPingSettings: (pingEnabled: boolean) =>
    request<{ user: User; dashboardStatus: DashboardPingResponse }>('/api/dashboard/ping-settings', {
      method: 'PATCH',
      body: JSON.stringify({ pingEnabled }),
    }),

  updateAdminPingSettings: (payload: {
    pingAllowed?: boolean;
    pingIntervalSec?: number;
    pingOfflineThreshold?: number;
    pingOfflineMultiplier?: number;
  }) =>
    request<{ settings: AppSettings; dashboardStatus: DashboardPingResponse }>('/api/admin/ping-settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  listLogs: () => request<{ logs: ExecutionLog[] }>('/api/logs'),

  // Admin: SSH Certificate Authorities (ca & ca.pub)
  listCertificateAuthorities: () =>
    request<{ cas: CertificateAuthority[] }>('/api/admin/ca'),

  generateCertificateAuthority: (payload: {
    name: string;
    description?: string;
    passphrase: string;
    storePassphrase: boolean;
    overwrite?: boolean;
    algorithm?: 'ed25519' | 'mldsa44-ed25519';
  }) =>
    request<{
      ca: CertificateAuthority;
      replaced: boolean;
      generated: { privateKey: string; publicKey: string };
    }>('/api/admin/ca/generate', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  uploadCertificateAuthority: (payload: {
    name: string;
    description?: string;
    privateKeyFileName: string;
    publicKeyFileName: string;
    privateKeyContent: string;
    publicKeyContent: string;
    passphrase?: string;
    overwrite?: boolean;
  }) =>
    request<{ ca: CertificateAuthority; replaced: boolean }>('/api/admin/ca', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateCertificateAuthority: (
    id: string,
    payload: {
      name?: string;
      description?: string;
      privateKeyFileName?: string;
      publicKeyFileName?: string;
      privateKeyContent?: string;
      publicKeyContent?: string;
      passphrase?: string;
      clearPassphrase?: boolean;
    }
  ) =>
    request<{ ca: CertificateAuthority }>(`/api/admin/ca/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  deleteCertificateAuthority: (id: string) =>
    request<{ ok: boolean }>(`/api/admin/ca/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Admin: Database Management (SQLite <-> MariaDB)
  getAdminDatabaseStatus: () => request<DatabaseStatus>('/api/admin/database'),

  saveAdminDatabaseConfig: (payload: MariaDbConfigPayload) =>
    request<DatabaseStatus>('/api/admin/database/config', {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  clearAdminMariaDbConfig: () =>
    request<DatabaseStatus>('/api/admin/database/mariadb-config', {
      method: 'DELETE',
    }),

  testAdminDatabase: (payload: Partial<MariaDbConfigPayload>) =>
    request<MariaDbTestResult>('/api/admin/database/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  migrateAdminDatabase: async (payload: {
    direction: MigrationDirection;
    mariadb?: Partial<MariaDbConfigPayload>;
    confirmOverwrite?: boolean;
  }): Promise<DatabaseMigrationResponse> => {
    const res = await fetch('/api/admin/database/migrate', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders(),
      },
      body: JSON.stringify(payload),
    });
    const data = (await res.json().catch(() => ({}))) as {
      error?: string;
      code?: string;
      existingRowCount?: number;
      existingTables?: DatabaseTableCount[];
    };
    if (!res.ok) {
      if (res.status === 401) {
        setStoredToken(null);
        unauthorizedHandler?.();
      }
      const err: DatabaseMigrationConflictError = new Error(
        data.error || `Migration fehlgeschlagen (${res.status})`
      );
      err.statusCode = res.status;
      err.code = data.code;
      err.existingRowCount = data.existingRowCount;
      err.existingTables = data.existingTables;
      throw err;
    }
    return data as unknown as DatabaseMigrationResponse;
  },

  exportAdminConfigBackup: async (payload: {
    password: string;
    includeLogs?: boolean;
  }): Promise<{ fileName: string; sizeBytes: number }> => {
    const res = await fetch('/api/admin/config/export', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders(),
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      if (res.status === 401) {
        setStoredToken(null);
        unauthorizedHandler?.();
      }
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error || `Export fehlgeschlagen (${res.status})`);
    }
    const headerName = res.headers.get('X-Backup-Filename');
    const dateStamp = new Date().toISOString().slice(0, 10);
    const fileName = headerName || `ssh-console-backup-${dateStamp}.sshbackup`;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { fileName, sizeBytes: blob.size };
  },

  exportUserData: async (payload: {
    password: string;
    includeServers?: boolean;
    includeCommands?: boolean;
    includeCertificates?: boolean;
  }): Promise<{ fileName: string; sizeBytes: number; counts: UserExportCounts | null }> => {
    const res = await fetch('/api/account/export', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders(),
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      if (res.status === 401) {
        setStoredToken(null);
        unauthorizedHandler?.();
      }
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error || `Export fehlgeschlagen (${res.status})`);
    }
    const headerName = res.headers.get('X-Backup-Filename');
    const countsRaw = res.headers.get('X-Export-Counts');
    let counts: UserExportCounts | null = null;
    if (countsRaw) {
      try {
        counts = JSON.parse(countsRaw) as UserExportCounts;
      } catch {
        counts = null;
      }
    }
    const dateStamp = new Date().toISOString().slice(0, 10);
    const fileName = headerName || `ssh-console-user-export-${dateStamp}.sshuserbackup`;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    return { fileName, sizeBytes: blob.size, counts };
  },

  importUserData: (payload: {
    backupContent: string;
    password: string;
    includeServers?: boolean;
    includeCommands?: boolean;
    includeCertificates?: boolean;
    skipDuplicates?: boolean;
  }) =>
    request<{ imported: UserExportImportSummary }>('/api/account/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Rust Project
  listRustFiles: () => request<{ files: RustProjectFile[] }>('/api/rust-project/files'),

  downloadRustArchive: async () => {
    const res = await fetch('/api/rust-project/download', {
      credentials: 'include',
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err as { error?: string }).error || 'Download fehlgeschlagen.');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ssh-console-debian-trixie-rust.tar.gz';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  },

  downloadDebPackage: async () => {
    const res = await fetch('/api/rust-project/download-deb', {
      credentials: 'include',
      headers: authHeaders(),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err as { error?: string }).error || 'Debian-Paket-Download fehlgeschlagen.');
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ssh-console_1.0.0_all.deb';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  },
};
