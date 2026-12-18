import crypto from 'node:crypto';
import type { Request } from 'express';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticatorTransport,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import type { StoredWebAuthnCredential, WebAuthnCredentialKind } from './store.ts';

// ── Ephemeral challenge stores (short TTL, single-use) ───────────────────────

export const POST_QUANTUM_OIDC_SIGNING_ALGS = ['ML-DSA-65', 'ML-DSA-87'] as const;

export const SUPPORTED_OIDC_SIGNING_ALGS = [
  'ML-DSA-65',
  'ML-DSA-87',
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const;

export type SupportedOidcSigningAlg = (typeof SUPPORTED_OIDC_SIGNING_ALGS)[number];

export function isPostQuantumOidcAlg(alg: string | null | undefined): boolean {
  return alg === 'ML-DSA-65' || alg === 'ML-DSA-87';
}

export interface SsoStateEntry {
  mode: 'login' | 'test';
  adminUserId?: string;
  codeVerifier: string;
  nonce?: string;
  redirectUri: string;
  expiresAt: number;
}

export interface PendingTwoFactorTicket {
  userId: string;
  webauthnChallenge?: string;
  expiresAt: number;
}

export interface PendingWebAuthnChallenge {
  challenge: string;
  userId?: string;
  kind: WebAuthnCredentialKind | 'passkey-login';
  name?: string;
  rpId: string;
  origin: string;
  expiresAt: number;
}

export interface PendingTotpSetup {
  userId: string;
  secret: string;
  expiresAt: number;
}

const ssoStates = new Map<string, SsoStateEntry>();
const twoFactorTickets = new Map<string, PendingTwoFactorTicket>();
const webauthnChallenges = new Map<string, PendingWebAuthnChallenge>();
const totpPending = new Map<string, PendingTotpSetup>();

function pruneMap<T extends { expiresAt: number }>(map: Map<string, T>) {
  const now = Date.now();
  for (const [k, v] of map.entries()) {
    if (v.expiresAt <= now) map.delete(k);
  }
}

export function createSsoState(entry: Omit<SsoStateEntry, 'expiresAt'>): {
  state: string;
  codeChallenge: string;
} {
  pruneMap(ssoStates);
  const state = crypto.randomBytes(24).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(entry.codeVerifier)
    .digest('base64url');
  ssoStates.set(state, { ...entry, expiresAt: Date.now() + 10 * 60_000 });
  return { state, codeChallenge };
}

export function consumeSsoState(state: string): SsoStateEntry | null {
  pruneMap(ssoStates);
  const entry = ssoStates.get(state);
  if (!entry) return null;
  ssoStates.delete(state);
  return entry.expiresAt > Date.now() ? entry : null;
}

export function createTwoFactorTicket(userId: string, webauthnChallenge?: string): string {
  pruneMap(twoFactorTickets);
  const ticket = crypto.randomBytes(24).toString('hex');
  twoFactorTickets.set(ticket, {
    userId,
    webauthnChallenge,
    expiresAt: Date.now() + 5 * 60_000,
  });
  return ticket;
}

export function peekTwoFactorTicket(ticket: string): PendingTwoFactorTicket | null {
  pruneMap(twoFactorTickets);
  const entry = twoFactorTickets.get(ticket);
  return entry && entry.expiresAt > Date.now() ? entry : null;
}

export function consumeTwoFactorTicket(ticket: string): PendingTwoFactorTicket | null {
  pruneMap(twoFactorTickets);
  const entry = twoFactorTickets.get(ticket);
  if (!entry) return null;
  twoFactorTickets.delete(ticket);
  return entry.expiresAt > Date.now() ? entry : null;
}

export function storePendingTotpSetup(userId: string, secret: string) {
  pruneMap(totpPending);
  totpPending.set(userId, { userId, secret, expiresAt: Date.now() + 15 * 60_000 });
}

export function consumePendingTotpSetup(userId: string): PendingTotpSetup | null {
  pruneMap(totpPending);
  const entry = totpPending.get(userId);
  if (!entry) return null;
  totpPending.delete(userId);
  return entry.expiresAt > Date.now() ? entry : null;
}

export function peekPendingTotpSetup(userId: string): PendingTotpSetup | null {
  pruneMap(totpPending);
  const entry = totpPending.get(userId);
  return entry && entry.expiresAt > Date.now() ? entry : null;
}

export function storeWebAuthnChallenge(
  entry: Omit<PendingWebAuthnChallenge, 'expiresAt'>
): string {
  pruneMap(webauthnChallenges);
  const challengeId = crypto.randomBytes(20).toString('hex');
  webauthnChallenges.set(challengeId, {
    ...entry,
    expiresAt: Date.now() + 5 * 60_000,
  });
  return challengeId;
}

export function consumeWebAuthnChallenge(challengeId: string): PendingWebAuthnChallenge | null {
  pruneMap(webauthnChallenges);
  const entry = webauthnChallenges.get(challengeId);
  if (!entry) return null;
  webauthnChallenges.delete(challengeId);
  return entry.expiresAt > Date.now() ? entry : null;
}

// ── Origin / RP ID helpers ───────────────────────────────────────────────────

export function getPublicAppOrigin(req: Request): string {
  const envUrl = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
  if (envUrl) return envUrl;
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  if (originHeader && /^https?:\/\/[^/\s]+$/i.test(originHeader)) {
    return originHeader.replace(/\/+$/, '');
  }
  const proto =
    String(req.headers['x-forwarded-proto'] ?? '').split(',')[0].trim() ||
    (req.secure ? 'https' : 'http');
  const host =
    String(req.headers['x-forwarded-host'] ?? '').split(',')[0].trim() ||
    String(req.headers.host ?? 'localhost:3000').trim();
  return `${proto}://${host}`;
}

export function getSsoCallbackUrl(req: Request): string {
  return `${getPublicAppOrigin(req)}/api/auth/sso/callback`;
}

export function getSsoLogoutCallbackUrl(req: Request): string {
  return `${getPublicAppOrigin(req)}/api/auth/sso/logout-callback`;
}

// Ephemeral server-side-only SSO session metadata (keeps id_token_hint strictly
// in process memory — never in browser cookies, localStorage, or disk/DB).
interface SsoSessionHintEntry {
  isSso: boolean;
  idToken?: string;
  expiresAt: number;
}

const SSO_SESSION_HINT_TTL_MS = 24 * 60 * 60_000;
const MAX_SSO_SESSION_HINTS = 5000;
const ssoSessionHints = new Map<string, SsoSessionHintEntry>();

export function storeSsoSessionHint(sessionToken: string, idToken?: string): void {
  if (!sessionToken) return;
  pruneMap(ssoSessionHints);
  if (ssoSessionHints.size >= MAX_SSO_SESSION_HINTS) {
    const oldestKey = ssoSessionHints.keys().next().value;
    if (oldestKey) ssoSessionHints.delete(oldestKey);
  }
  ssoSessionHints.set(sessionToken, {
    isSso: true,
    idToken: idToken && idToken.trim() ? idToken.trim() : undefined,
    expiresAt: Date.now() + SSO_SESSION_HINT_TTL_MS,
  });
}

export function consumeSsoSessionHint(
  sessionToken: string | null | undefined
): { isSso: boolean; idToken?: string } | null {
  if (!sessionToken) return null;
  pruneMap(ssoSessionHints);
  const entry = ssoSessionHints.get(sessionToken);
  if (!entry) return null;
  ssoSessionHints.delete(sessionToken);
  if (entry.expiresAt <= Date.now()) return null;
  return { isSso: entry.isSso, idToken: entry.idToken };
}

export function getWebAuthnContext(req: Request): { origin: string; rpId: string } {
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const baseOrigin =
    originHeader && /^https?:\/\/[^/\s]+$/i.test(originHeader)
      ? originHeader.replace(/\/+$/, '')
      : getPublicAppOrigin(req);
  try {
    const parsed = new URL(baseOrigin);
    return {
      origin: parsed.origin,
      rpId: parsed.hostname,
    };
  } catch {
    return {
      origin: 'http://localhost:3000',
      rpId: 'localhost',
    };
  }
}

// ── OIDC Discovery, JWKS & Post-Quantum ML-DSA-65 / ML-DSA-87 Verification ──

export interface OidcJwk {
  kty?: string;
  alg?: string;
  use?: string;
  kid?: string;
  key_ops?: string[];
  // RFC 9964 / draft-ietf-cose-dilithium AKP public key (ML-DSA-65 / ML-DSA-87)
  pub?: string;
  // Classical RSA / EC / OKP parameters
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
  x5c?: string[];
  [key: string]: unknown;
}

const JWKS_CACHE_TTL_MS = 5 * 60_000;
const DISCOVERY_CACHE_TTL_MS = 10 * 60_000;
const MAX_JWKS_BYTES = 512 * 1024;
const ML_DSA_65_PK_LEN = 1952;
const ML_DSA_65_SIG_LEN = 3309;
const ML_DSA_87_PK_LEN = 2592;
const ML_DSA_87_SIG_LEN = 4627;

const jwksCache = new Map<string, { keys: OidcJwk[]; expiresAt: number }>();
const discoveryMetaCache = new Map<
  string,
  { jwksUri: string; endSessionEndpoint: string; expiresAt: number }
>();

export function validateExternalEndpointUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Ungültige URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('SSO-Endpunkte müssen mit https:// (oder http:// im lokalen Netz) beginnen.');
  }
  const host = parsed.hostname.toLowerCase();
  // Block cloud metadata endpoints
  if (host === '169.254.169.254' || host === 'metadata.google.internal' || host === 'fd00:ec2::254') {
    throw new Error('Metadaten-Adressen sind als SSO-Endpunkt nicht zulässig.');
  }
  return parsed.toString();
}

export async function discoverOidcConfiguration(issuerUrl: string): Promise<{
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string;
  jwksUri: string;
  endSessionEndpoint: string;
  idTokenSigningAlgs: string[];
}> {
  const cleanIssuer = validateExternalEndpointUrl(issuerUrl).replace(/\/+$/, '');
  const discoveryUrl = cleanIssuer.endsWith('/.well-known/openid-configuration')
    ? cleanIssuer
    : `${cleanIssuer}/.well-known/openid-configuration`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(discoveryUrl, {
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`OIDC Discovery fehlgeschlagen (HTTP ${res.status}).`);
    }
    const data = (await res.json()) as {
      issuer?: string;
      authorization_endpoint?: string;
      token_endpoint?: string;
      userinfo_endpoint?: string;
      jwks_uri?: string;
      end_session_endpoint?: string;
      id_token_signing_alg_values_supported?: unknown;
    };
    if (!data.authorization_endpoint || !data.token_endpoint) {
      throw new Error('OIDC Discovery-Antwort enthält keine gültigen Authorization/Token-Endpunkte.');
    }
    const jwksUri = data.jwks_uri ? validateExternalEndpointUrl(data.jwks_uri) : '';
    const endSessionEndpoint = data.end_session_endpoint
      ? validateExternalEndpointUrl(data.end_session_endpoint)
      : '';
    const idTokenSigningAlgs = Array.isArray(data.id_token_signing_alg_values_supported)
      ? data.id_token_signing_alg_values_supported
          .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
          .map((v) => v.trim())
      : [];
    const resolvedIssuer = data.issuer || cleanIssuer;
    const cacheEntry = {
      jwksUri,
      endSessionEndpoint,
      expiresAt: Date.now() + DISCOVERY_CACHE_TTL_MS,
    };
    discoveryMetaCache.set(resolvedIssuer.replace(/\/+$/, ''), cacheEntry);
    discoveryMetaCache.set(cleanIssuer, cacheEntry);
    return {
      issuer: resolvedIssuer,
      authorizationEndpoint: validateExternalEndpointUrl(data.authorization_endpoint),
      tokenEndpoint: validateExternalEndpointUrl(data.token_endpoint),
      userinfoEndpoint: data.userinfo_endpoint
        ? validateExternalEndpointUrl(data.userinfo_endpoint)
        : '',
      jwksUri,
      endSessionEndpoint,
      idTokenSigningAlgs,
    };
  } finally {
    clearTimeout(timer);
  }
}

async function resolveJwksUri(jwksUrl: string | undefined, issuerUrl: string | undefined): Promise<string> {
  const direct = (jwksUrl || '').trim();
  if (direct) return validateExternalEndpointUrl(direct);
  const issuer = (issuerUrl || '').trim().replace(/\/+$/, '');
  if (!issuer) return '';
  const cached = discoveryMetaCache.get(issuer);
  if (cached && cached.expiresAt > Date.now() && cached.jwksUri) {
    return cached.jwksUri;
  }
  const discovered = await discoverOidcConfiguration(issuer);
  return discovered.jwksUri;
}

export async function resolveEndSessionEndpoint(
  logoutUrl: string | undefined,
  issuerUrl: string | undefined
): Promise<string> {
  const direct = (logoutUrl || '').trim();
  if (direct) {
    try {
      return validateExternalEndpointUrl(direct);
    } catch {
      return '';
    }
  }
  const issuer = (issuerUrl || '').trim().replace(/\/+$/, '');
  if (!issuer) return '';
  const cached = discoveryMetaCache.get(issuer);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.endSessionEndpoint;
  }
  try {
    const discovered = await discoverOidcConfiguration(issuer);
    return discovered.endSessionEndpoint;
  } catch {
    return '';
  }
}

export interface SsoLogoutAction {
  endpoint: string;
  url: string;
  method: 'GET' | 'POST';
  params: Record<string, string>;
}

export async function buildSsoLogoutAction(params: {
  logoutUrl?: string;
  issuerUrl?: string;
  clientId: string;
  postLogoutRedirectUri: string;
  idTokenHint?: string;
}): Promise<SsoLogoutAction | null> {
  const endpoint = await resolveEndSessionEndpoint(params.logoutUrl, params.issuerUrl);
  if (!endpoint) return null;

  // Always use top-level GET navigation for RP-Initiated Logout:
  // browsers strip SameSite=Lax IdP session cookies on cross-site POST forms,
  // which prevents providers like Pocket ID from recognizing and terminating
  // the active browser session. Standard reverse proxies (Nginx/Caddy/Traefik)
  // accept >= 8 KB GET URLs, which fits classical JWTs as well as ML-DSA-65 (~4.9 KB)
  // and ML-DSA-87 (~6.6 KB) id_token_hint values.
  const MAX_GET_ID_TOKEN_HINT_LEN = 7500;

  const trimmedHint = (params.idTokenHint || '').trim();
  const includeHint = trimmedHint.length > 0 && trimmedHint.length <= MAX_GET_ID_TOKEN_HINT_LEN;
  const trimmedClientId = (params.clientId || '').trim();
  const trimmedPostUri = (params.postLogoutRedirectUri || '').trim();

  const queryParams: Record<string, string> = {};
  const getUrl = new URL(endpoint);

  if (includeHint) {
    queryParams.id_token_hint = trimmedHint;
    getUrl.searchParams.set('id_token_hint', trimmedHint);
  }
  if (trimmedClientId) {
    queryParams.client_id = trimmedClientId;
    getUrl.searchParams.set('client_id', trimmedClientId);
  }
  if (trimmedPostUri) {
    queryParams.post_logout_redirect_uri = trimmedPostUri;
    getUrl.searchParams.set('post_logout_redirect_uri', trimmedPostUri);
  }

  return {
    endpoint,
    url: getUrl.toString(),
    method: 'GET',
    params: queryParams,
  };
}

async function fetchJwksKeys(jwksUri: string, forceRefresh = false): Promise<OidcJwk[]> {
  const safeUri = validateExternalEndpointUrl(jwksUri);
  const now = Date.now();
  if (!forceRefresh) {
    const cached = jwksCache.get(safeUri);
    if (cached && cached.expiresAt > now) {
      return cached.keys;
    }
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const res = await fetch(safeUri, {
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    if (!res.ok) {
      throw new Error(`JWKS-Abruf fehlgeschlagen (HTTP ${res.status}).`);
    }
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_JWKS_BYTES) {
      throw new Error('JWKS-Antwort überschreitet die maximal zulässige Größe.');
    }
    const parsed = JSON.parse(text) as { keys?: unknown };
    if (!parsed || !Array.isArray(parsed.keys)) {
      throw new Error('JWKS-Antwort enthält kein gültiges keys-Array.');
    }
    const keys = parsed.keys.filter(
      (k): k is OidcJwk => Boolean(k && typeof k === 'object' && !Array.isArray(k))
    );
    jwksCache.set(safeUri, { keys, expiresAt: now + JWKS_CACHE_TTL_MS });
    return keys;
  } finally {
    clearTimeout(timer);
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function extractMlDsaPublicKeyFromJwk(
  jwk: OidcJwk,
  alg: 'ML-DSA-65' | 'ML-DSA-87'
): Uint8Array | null {
  const expectedLen = alg === 'ML-DSA-65' ? ML_DSA_65_PK_LEN : ML_DSA_87_PK_LEN;
  if (jwk.alg && jwk.alg !== alg) return null;

  // Standard RFC 9964 / draft-ietf-cose-dilithium / Pocket ID format: kty="AKP", pub="<base64url>"
  if (jwk.kty === 'AKP') {
    const rawB64 = typeof jwk.pub === 'string' && jwk.pub.trim()
      ? jwk.pub.trim()
      : typeof jwk.x === 'string' && jwk.x.trim()
        ? jwk.x.trim()
        : '';
    if (rawB64) {
      const bytes = Buffer.from(rawB64, 'base64url');
      if (bytes.length === expectedLen) {
        return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      }
    }
  } else if (jwk.kty === 'OKP' && jwk.alg === alg && typeof jwk.x === 'string' && jwk.x.trim()) {
    // Interop fallback if an IdP encodes raw ML-DSA public key under OKP + exact alg
    const bytes = Buffer.from(jwk.x.trim(), 'base64url');
    if (bytes.length === expectedLen) {
      return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    }
  }

  return null;
}

export function verifyJwsSignatureWithJwk(
  alg: SupportedOidcSigningAlg,
  signingInput: Uint8Array,
  signature: Uint8Array,
  jwk: OidcJwk
): boolean {
  if (jwk.use && jwk.use !== 'sig') return false;
  if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) return false;
  if (jwk.alg && jwk.alg !== alg) return false;

  if (alg === 'ML-DSA-65') {
    if (signature.length !== ML_DSA_65_SIG_LEN) return false;
    const pubKey = extractMlDsaPublicKeyFromJwk(jwk, 'ML-DSA-65');
    if (!pubKey) return false;
    try {
      // FIPS 204 pure ML-DSA (empty context) per RFC 9964 / JOSE ML-DSA
      return ml_dsa65.verify(signature, signingInput, pubKey);
    } catch {
      return false;
    }
  }

  if (alg === 'ML-DSA-87') {
    if (signature.length !== ML_DSA_87_SIG_LEN) return false;
    const pubKey = extractMlDsaPublicKeyFromJwk(jwk, 'ML-DSA-87');
    if (!pubKey) return false;
    try {
      // FIPS 204 pure ML-DSA (empty context) per RFC 9964 / JOSE ML-DSA
      return ml_dsa87.verify(signature, signingInput, pubKey);
    } catch {
      return false;
    }
  }

  // Classical JWS verification via Node.js crypto
  try {
    if (alg === 'RS256' || alg === 'RS384' || alg === 'RS512') {
      if (jwk.kty !== 'RSA') return false;
      const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      const digest = alg === 'RS256' ? 'sha256' : alg === 'RS384' ? 'sha384' : 'sha512';
      return crypto.verify(digest, signingInput, keyObj, signature);
    }
    if (alg === 'PS256' || alg === 'PS384' || alg === 'PS512') {
      if (jwk.kty !== 'RSA') return false;
      const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      const digest = alg === 'PS256' ? 'sha256' : alg === 'PS384' ? 'sha384' : 'sha512';
      return crypto.verify(
        digest,
        signingInput,
        {
          key: keyObj,
          padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
          saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
        },
        signature
      );
    }
    if (alg === 'ES256' || alg === 'ES384' || alg === 'ES512') {
      const expectedCrv = alg === 'ES256' ? 'P-256' : alg === 'ES384' ? 'P-384' : 'P-521';
      if (jwk.kty !== 'EC' || jwk.crv !== expectedCrv) return false;
      const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      const digest = alg === 'ES256' ? 'sha256' : alg === 'ES384' ? 'sha384' : 'sha512';
      return crypto.verify(
        digest,
        signingInput,
        { key: keyObj, dsaEncoding: 'ieee-p1363' },
        signature
      );
    }
    if (alg === 'EdDSA') {
      if (jwk.kty !== 'OKP' || (jwk.crv !== 'Ed25519' && jwk.crv !== 'Ed448')) return false;
      const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
      return crypto.verify(null, signingInput, keyObj, signature);
    }
  } catch {
    return false;
  }

  return false;
}

export function verifyOidcIdTokenWithKeys(params: {
  idToken: string;
  keys: OidcJwk[];
  issuerUrl?: string;
  clientId: string;
  expectedNonce?: string;
  nowSec?: number;
}): { claims: Record<string, unknown>; alg: SupportedOidcSigningAlg; kid?: string } {
  const parts = params.idToken.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error('Ungültiges ID-Token-Format (erwartet kompaktes JWS mit 3 Segmenten).');
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: unknown; kid?: unknown; typ?: unknown };
  let claims: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as typeof header;
    const rawClaims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as unknown;
    if (!rawClaims || typeof rawClaims !== 'object' || Array.isArray(rawClaims)) {
      throw new Error('claims');
    }
    claims = rawClaims as Record<string, unknown>;
  } catch {
    throw new Error('ID-Token-Header oder Payload konnte nicht dekodiert werden.');
  }

  const algRaw = typeof header.alg === 'string' ? header.alg.trim() : '';
  if (!algRaw || algRaw.toLowerCase() === 'none') {
    throw new Error('Unsignierte ID-Tokens (alg=none) werden aus Sicherheitsgründen abgelehnt.');
  }
  if (!(SUPPORTED_OIDC_SIGNING_ALGS as readonly string[]).includes(algRaw)) {
    throw new Error(
      `Nicht unterstützter ID-Token-Signaturalgorithmus „${algRaw}“. Unterstützt werden ML-DSA-65, ML-DSA-87, RS256/384/512, PS256/384/512, ES256/384/512 und EdDSA.`
    );
  }
  const alg = algRaw as SupportedOidcSigningAlg;
  const kid = typeof header.kid === 'string' && header.kid.trim() ? header.kid.trim() : undefined;

  const sigBuf = Buffer.from(sigB64, 'base64url');
  const signature = new Uint8Array(sigBuf.buffer, sigBuf.byteOffset, sigBuf.byteLength);
  const signingInputBuf = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
  const signingInput = new Uint8Array(
    signingInputBuf.buffer,
    signingInputBuf.byteOffset,
    signingInputBuf.byteLength
  );

  const candidates = kid
    ? params.keys.filter((k) => k.kid === kid)
    : params.keys;

  if (candidates.length === 0) {
    throw new Error(
      kid
        ? `Kein passender öffentlicher Schlüssel (kid=„${kid}“) im JWKS des SSO-Anbieters gefunden.`
        : 'JWKS des SSO-Anbieters enthält keine passenden Signaturschlüssel.'
    );
  }

  const verified = candidates.some((jwk) =>
    verifyJwsSignatureWithJwk(alg, signingInput, signature, jwk)
  );
  if (!verified) {
    throw new Error(
      `Kryptografische Verifikation der ID-Token-Signatur (${alg}) ist fehlgeschlagen.`
    );
  }

  // Standard OIDC claims validation
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const skewSec = 60;

  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    throw new Error('ID-Token enthält keinen gültigen Ablaufzeitpunkt (exp).');
  }
  if (nowSec > claims.exp + skewSec) {
    throw new Error('ID-Token ist abgelaufen (exp).');
  }
  if (typeof claims.nbf === 'number' && Number.isFinite(claims.nbf) && nowSec + skewSec < claims.nbf) {
    throw new Error('ID-Token ist noch nicht gültig (nbf).');
  }

  // Audience validation
  const aud = claims.aud;
  const audValid =
    typeof aud === 'string'
      ? aud === params.clientId
      : Array.isArray(aud) &&
        aud.includes(params.clientId) &&
        (aud.length === 1 ||
          claims.azp === undefined ||
          claims.azp === params.clientId);
  if (!audValid) {
    throw new Error('ID-Token Audience (aud) stimmt nicht mit der konfigurierten Client-ID überein.');
  }

  // Issuer validation when issuerUrl is configured
  const expectedIssuer = (params.issuerUrl || '').trim().replace(/\/+$/, '');
  if (expectedIssuer) {
    const tokenIssuer = typeof claims.iss === 'string' ? claims.iss.trim().replace(/\/+$/, '') : '';
    if (!tokenIssuer || tokenIssuer !== expectedIssuer) {
      throw new Error(
        `ID-Token Issuer (iss) stimmt nicht überein (erwartet: ${expectedIssuer}).`
      );
    }
  }

  // Nonce validation
  if (params.expectedNonce) {
    const tokenNonce = typeof claims.nonce === 'string' ? claims.nonce : '';
    if (!tokenNonce || !timingSafeStringEqual(tokenNonce, params.expectedNonce)) {
      throw new Error('ID-Token Nonce stimmt nicht mit der SSO-Anfrage überein.');
    }
  }

  return { claims, alg, kid };
}

export async function verifyOidcIdToken(params: {
  idToken: string;
  jwksUrl?: string;
  issuerUrl?: string;
  clientId: string;
  expectedNonce?: string;
}): Promise<{ claims: Record<string, unknown>; alg: SupportedOidcSigningAlg; kid?: string }> {
  const jwksUri = await resolveJwksUri(params.jwksUrl, params.issuerUrl);
  if (!jwksUri) {
    throw new Error(
      'Keine JWKS-URL verfügbar. Bitte OIDC Issuer-URL oder JWKS-URL konfigurieren, damit ID-Token-Signaturen (inkl. ML-DSA-65 / ML-DSA-87) verifiziert werden können.'
    );
  }
  const keys = await fetchJwksKeys(jwksUri, false);
  try {
    return verifyOidcIdTokenWithKeys({
      idToken: params.idToken,
      keys,
      issuerUrl: params.issuerUrl,
      clientId: params.clientId,
      expectedNonce: params.expectedNonce,
    });
  } catch (firstErr) {
    // Handle IdP key rotation (e.g. `pocket-id key-rotate --alg ML-DSA-65`) with a single forced JWKS refresh
    const msg = firstErr instanceof Error ? firstErr.message : '';
    if (msg.includes('JWKS') || msg.includes('Signatur')) {
      const freshKeys = await fetchJwksKeys(jwksUri, true);
      return verifyOidcIdTokenWithKeys({
        idToken: params.idToken,
        keys: freshKeys,
        issuerUrl: params.issuerUrl,
        clientId: params.clientId,
        expectedNonce: params.expectedNonce,
      });
    }
    throw firstErr;
  }
}

export interface SsoUserProfile {
  sub: string;
  username: string;
  displayName: string;
  email: string;
  idToken?: string;
  idTokenAlg?: SupportedOidcSigningAlg;
  idTokenPostQuantum?: boolean;
}

export async function exchangeSsoCodeForProfile(params: {
  issuerUrl?: string;
  jwksUrl?: string;
  tokenUrl: string;
  userinfoUrl: string;
  clientId: string;
  clientSecret: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
  expectedNonce?: string;
}): Promise<SsoUserProfile> {
  const tokenEndpoint = validateExternalEndpointUrl(params.tokenUrl);
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: params.code,
    redirect_uri: params.redirectUri,
    client_id: params.clientId,
    code_verifier: params.codeVerifier,
  });
  if (params.clientSecret) {
    body.set('client_secret', params.clientSecret);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  let tokenJson: {
    access_token?: string;
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  try {
    const tokenRes = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
      signal: controller.signal,
    });
    tokenJson = (await tokenRes.json().catch(() => ({}))) as typeof tokenJson;
    if (!tokenRes.ok || tokenJson.error) {
      throw new Error(
        tokenJson.error_description ||
          tokenJson.error ||
          `SSO Token-Austausch fehlgeschlagen (HTTP ${tokenRes.status}).`
      );
    }
  } finally {
    clearTimeout(timer);
  }

  let claims: Record<string, unknown> = {};
  let verifiedAlg: SupportedOidcSigningAlg | undefined;
  let verifiedSub: string | undefined;

  if (tokenJson.id_token) {
    const hasVerificationSource = Boolean(
      (params.jwksUrl && params.jwksUrl.trim()) || (params.issuerUrl && params.issuerUrl.trim())
    );
    if (hasVerificationSource) {
      const verified = await verifyOidcIdToken({
        idToken: tokenJson.id_token,
        jwksUrl: params.jwksUrl,
        issuerUrl: params.issuerUrl,
        clientId: params.clientId,
        expectedNonce: params.expectedNonce,
      });
      claims = { ...claims, ...verified.claims };
      verifiedAlg = verified.alg;
      if (typeof verified.claims.sub === 'string' && verified.claims.sub.trim()) {
        verifiedSub = verified.claims.sub.trim();
      }
    } else if (!params.userinfoUrl || !params.userinfoUrl.trim()) {
      throw new Error(
        'ID-Token kann ohne konfigurierte OIDC Issuer-URL oder JWKS-URL nicht kryptografisch geprüft werden.'
      );
    }
  }

  if (params.userinfoUrl && tokenJson.access_token) {
    const userinfoEndpoint = validateExternalEndpointUrl(params.userinfoUrl);
    const uiCtrl = new AbortController();
    const uiTimer = setTimeout(() => uiCtrl.abort(), 10_000);
    try {
      const uiRes = await fetch(userinfoEndpoint, {
        headers: {
          Authorization: `Bearer ${tokenJson.access_token}`,
          Accept: 'application/json',
        },
        signal: uiCtrl.signal,
      });
      if (uiRes.ok) {
        const uiJson = (await uiRes.json().catch(() => ({}))) as Record<string, unknown>;
        // OIDC Core §5.3.4: if id_token was verified, userinfo sub MUST match id_token sub
        if (verifiedSub && typeof uiJson.sub === 'string' && uiJson.sub.trim() && uiJson.sub.trim() !== verifiedSub) {
          throw new Error('UserInfo-Subjekt (sub) stimmt nicht mit dem verifizierten ID-Token überein.');
        }
        claims = { ...claims, ...uiJson };
      }
    } finally {
      clearTimeout(uiTimer);
    }
  }

  const sub = String(verifiedSub || claims.sub || claims.id || '').trim();
  if (!sub) {
    throw new Error('SSO-Anbieter hat keine eindeutige Benutzer-ID (sub) zurückgegeben.');
  }

  const email = typeof claims.email === 'string' ? claims.email.trim() : '';
  const preferred =
    typeof claims.preferred_username === 'string' && claims.preferred_username.trim()
      ? claims.preferred_username.trim()
      : typeof claims.login === 'string' && claims.login.trim()
        ? claims.login.trim()
        : email
          ? email.split('@')[0]
          : `sso-${sub.slice(0, 10)}`;

  const sanitizedUsername = preferred
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '_')
    .replace(/^[^a-z0-9]+/, '')
    .slice(0, 32) || `sso_${crypto.createHash('sha256').update(sub).digest('hex').slice(0, 8)}`;

  const displayName =
    (typeof claims.name === 'string' && claims.name.trim()) ||
    (typeof claims.given_name === 'string' && claims.given_name.trim()) ||
    sanitizedUsername;

  return {
    sub,
    username: sanitizedUsername,
    displayName: displayName.slice(0, 64),
    email,
    idToken: typeof tokenJson.id_token === 'string' && tokenJson.id_token.trim()
      ? tokenJson.id_token.trim()
      : undefined,
    idTokenAlg: verifiedAlg,
    idTokenPostQuantum: isPostQuantumOidcAlg(verifiedAlg),
  };
}

// ── WebAuthn Registration & Authentication (@simplewebauthn/server v14) ─────

export async function createWebAuthnRegistrationOptions(params: {
  rpName: string;
  rpId: string;
  userId: string;
  username: string;
  displayName: string;
  kind: WebAuthnCredentialKind;
  existingCredentials: StoredWebAuthnCredential[];
}) {
  const isPasskey = params.kind === 'passkey';
  return generateRegistrationOptions({
    rpName: params.rpName || 'SSH Console',
    rpID: params.rpId,
    userID: Buffer.from(params.userId, 'utf8'),
    userName: params.username,
    userDisplayName: params.displayName || params.username,
    attestationType: 'none',
    excludeCredentials: params.existingCredentials.map((c) => ({
      id: c.credentialId,
      transports: c.transports as AuthenticatorTransport[],
    })),
    authenticatorSelection: isPasskey
      ? {
          residentKey: 'required',
          requireResidentKey: true,
          userVerification: 'required',
        }
      : {
          residentKey: 'discouraged',
          userVerification: 'preferred',
        },
  });
}

export async function verifyWebAuthnRegistration(params: {
  response: RegistrationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRPID: string;
  kind: WebAuthnCredentialKind;
}) {
  const verification = await verifyRegistrationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRPID,
    requireUserPresence: true,
    requireUserVerification: params.kind === 'passkey',
  });
  if (!verification.verified || !verification.registrationInfo) {
    throw new Error('WebAuthn-Registrierung konnte nicht verifiziert werden.');
  }
  const { credential } = verification.registrationInfo;
  return {
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey).toString('base64url'),
    counter: credential.counter,
    transports: (credential.transports ?? []) as string[],
  };
}

export async function createWebAuthnAuthenticationOptions(params: {
  rpId: string;
  allowCredentials?: StoredWebAuthnCredential[];
  requireUserVerification: boolean;
}) {
  return generateAuthenticationOptions({
    rpID: params.rpId,
    userVerification: params.requireUserVerification ? 'required' : 'preferred',
    ...(params.allowCredentials && params.allowCredentials.length > 0
      ? {
          allowCredentials: params.allowCredentials.map((c) => ({
            id: c.credentialId,
            transports: c.transports as AuthenticatorTransport[],
          })),
        }
      : {}),
  });
}

export async function verifyWebAuthnAuthentication(params: {
  response: AuthenticationResponseJSON;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRPID: string;
  credential: StoredWebAuthnCredential;
  requireUserVerification: boolean;
}) {
  const verification = await verifyAuthenticationResponse({
    response: params.response,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: params.expectedOrigin,
    expectedRPID: params.expectedRPID,
    requireUserVerification: params.requireUserVerification,
    credential: {
      id: params.credential.credentialId,
      publicKey: new Uint8Array(Buffer.from(params.credential.publicKey, 'base64url')),
      counter: params.credential.counter,
      transports: params.credential.transports as AuthenticatorTransport[],
    },
  });
  if (!verification.verified) {
    throw new Error('WebAuthn-Signatur konnte nicht verifiziert werden.');
  }
  return {
    newCounter: verification.authenticationInfo.newCounter,
  };
}
