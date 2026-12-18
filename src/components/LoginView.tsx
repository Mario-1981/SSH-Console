import React, { useEffect, useRef, useState } from 'react';
import { startAuthentication } from '@simplewebauthn/browser';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
import {
  ArrowLeft,
  Fingerprint,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Smartphone,
} from 'lucide-react';
import { api, setSessionToken } from '../api';
import { LanguageSwitcher, useI18n } from '../i18n';
import { ThemeSwitcher } from '../theme';
import { PWAInstallButton } from './PWAInstallButton';
import type { AppSettings, User } from '../types';

interface LoginViewProps {
  settings: AppSettings;
  onLogin: (user: User) => void;
  initialNotice?: string | null;
  suppressAutoSso?: boolean;
}

interface TwoFactorChallengeState {
  ticket: string;
  methods: {
    totp: boolean;
    securityKey: boolean;
  };
  webauthnOptions: Record<string, unknown> | null;
}

function isSafeHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function LoginView({
  settings,
  onLogin,
  initialNotice = null,
  suppressAutoSso = false,
}: LoginViewProps) {
  const { tr } = useI18n();
  const initialQuery = (() => {
    try {
      const params = new URLSearchParams(window.location.search);
      const ssoLoggedOut = params.get('sso_logged_out') === '1';
      const ssoErrorRaw = params.get('sso_error');
      const ssoError = ssoErrorRaw ? ssoErrorRaw.slice(0, 300) : null;
      const noRedirect = params.get('no_sso_redirect') === '1';
      return { ssoLoggedOut, ssoError, noRedirect };
    } catch {
      return { ssoLoggedOut: false, ssoError: null, noRedirect: false };
    }
  })();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(initialQuery.ssoError);
  const [notice, setNotice] = useState<string | null>(
    initialNotice ||
      (initialQuery.ssoLoggedOut
        ? tr(
            'Sie wurden erfolgreich von SSH Console und Ihrem SSO-Anbieter abgemeldet.',
            'You have been signed out from SSH Console and your SSO provider.'
          )
        : null)
  );
  const [submitting, setSubmitting] = useState(false);
  const [ssoBusy, setSsoBusy] = useState(false);
  const [autoRedirecting, setAutoRedirecting] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const autoRedirectStartedRef = useRef(false);

  // Step 2: 2FA Verification State
  const [twoFactor, setTwoFactor] = useState<TwoFactorChallengeState | null>(null);
  const [twoFactorTab, setTwoFactorTab] = useState<'totp' | 'recovery' | 'security-key'>('totp');
  const [twoFactorCode, setTwoFactorCode] = useState('');

  const ssoAvailable = Boolean(settings.ssoEnabled && settings.ssoConfigured);
  const localEnabled = !settings.localLoginDisabled;
  const passkeyAvailable = localEnabled && settings.passkeyEnabled;
  const shouldAutoRedirect =
    ssoAvailable &&
    !localEnabled &&
    !suppressAutoSso &&
    !initialNotice &&
    !initialQuery.ssoLoggedOut &&
    !initialQuery.ssoError &&
    !initialQuery.noRedirect;

  useEffect(() => {
    if (initialQuery.ssoLoggedOut || initialQuery.ssoError) {
      try {
        const url = new URL(window.location.href);
        url.searchParams.delete('sso_logged_out');
        url.searchParams.delete('sso_error');
        const cleaned = `${url.pathname}${url.search}${url.hash}` || '/';
        window.history.replaceState({}, '', cleaned);
      } catch {
        // ignore history errors
      }
    }
  }, [initialQuery.ssoLoggedOut, initialQuery.ssoError]);

  useEffect(() => {
    if (!shouldAutoRedirect || autoRedirectStartedRef.current) return;
    autoRedirectStartedRef.current = true;
    setAutoRedirecting(true);
    setSsoBusy(true);
    setError(null);

    void api
      .getSsoUrl('login')
      .then(({ url }) => {
        if (!isSafeHttpUrl(url)) {
          throw new Error(tr('Ungültige SSO-Weiterleitungs-URL.', 'Invalid SSO redirect URL.'));
        }
        window.location.assign(url);
      })
      .catch((err) => {
        setAutoRedirecting(false);
        setSsoBusy(false);
        setError(
          err instanceof Error
            ? err.message
            : tr('Automatische SSO-Weiterleitung fehlgeschlagen.', 'Automatic SSO redirect failed.')
        );
      });
  }, [shouldAutoRedirect, tr]);

  useEffect(() => {
    function handleMessage(event: MessageEvent) {
      if (event.origin !== window.location.origin) return;
      const data = event.data as {
        type?: string;
        sessionToken?: string;
        error?: string;
      };
      if (!data || typeof data.type !== 'string') return;
      if (data.type === 'SSO_LOGIN_SUCCESS') {
        if (data.sessionToken) {
          setSessionToken(data.sessionToken);
        }
        void api
          .getStatus()
          .then((status) => {
            setSsoBusy(false);
            if (status.user) {
              onLogin(status.user);
            } else {
              setError(
                tr(
                  'SSO-Sitzung konnte nicht übernommen werden. Bitte erneut versuchen.',
                  'Could not complete SSO session. Please try again.'
                )
              );
            }
          })
          .catch((err) => {
            setSsoBusy(false);
            setError(
              err instanceof Error ? err.message : tr('SSO-Anmeldung fehlgeschlagen.', 'SSO sign-in failed.')
            );
          });
      } else if (data.type === 'SSO_ERROR') {
        setSsoBusy(false);
        setError(data.error || tr('SSO-Anmeldung fehlgeschlagen.', 'SSO sign-in failed.'));
      }
    }
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [onLogin, tr]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login(username, password);
      if (res.requiresTwoFactor) {
        setTwoFactor({
          ticket: res.ticket,
          methods: res.methods,
          webauthnOptions: res.webauthnOptions,
        });
        setTwoFactorTab(res.methods.totp ? 'totp' : 'security-key');
        setTwoFactorCode('');
      } else {
        onLogin(res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : tr('Anmeldung fehlgeschlagen.', 'Sign-in failed.'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifyTotpOrRecovery(e: React.FormEvent) {
    e.preventDefault();
    if (!twoFactor) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.verifyTwoFactorLogin({
        ticket: twoFactor.ticket,
        method: twoFactorTab === 'recovery' ? 'recovery' : 'totp',
        code: twoFactorCode.trim(),
      });
      onLogin(res.user);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tr('2FA-Prüfung fehlgeschlagen.', '2FA verification failed.')
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleVerifySecurityKey() {
    if (!twoFactor || !twoFactor.webauthnOptions) return;
    setError(null);
    setSubmitting(true);
    try {
      const assertion = await startAuthentication({
        optionsJSON: twoFactor.webauthnOptions as unknown as PublicKeyCredentialRequestOptionsJSON,
      });
      const res = await api.verifyTwoFactorLogin({
        ticket: twoFactor.ticket,
        method: 'security-key',
        assertion,
      });
      onLogin(res.user);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tr('Hardware-Sicherheitsschlüssel fehlgeschlagen.', 'Hardware security key failed.')
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handlePasskeyLogin() {
    setError(null);
    setPasskeyBusy(true);
    try {
      const { challengeId, options } = await api.getPasskeyLoginOptions();
      const assertion = await startAuthentication({
        optionsJSON: options as unknown as PublicKeyCredentialRequestOptionsJSON,
      });
      const res = await api.verifyPasskeyLogin(challengeId, assertion);
      onLogin(res.user);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tr('Passkey-Anmeldung abgebrochen oder fehlgeschlagen.', 'Passkey sign-in cancelled or failed.')
      );
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handleSsoLogin() {
    setError(null);
    setNotice(null);
    setSsoBusy(true);
    try {
      const { url } = await api.getSsoUrl('login');
      if (!isSafeHttpUrl(url)) {
        throw new Error(tr('Ungültige SSO-Weiterleitungs-URL.', 'Invalid SSO redirect URL.'));
      }
      const isTopLevel = (() => {
        try {
          return window.self === window.top;
        } catch {
          return false;
        }
      })();
      if (!localEnabled || isTopLevel) {
        setAutoRedirecting(true);
        window.location.assign(url);
        return;
      }
      const popup = window.open(
        url,
        'ssh_console_sso_login',
        'width=560,height=700,noopener=no,noreferrer=no'
      );
      if (!popup) {
        setAutoRedirecting(true);
        window.location.assign(url);
      }
    } catch (err) {
      setAutoRedirecting(false);
      setSsoBusy(false);
      setError(
        err instanceof Error ? err.message : tr('SSO konnte nicht gestartet werden.', 'Could not start SSO.')
      );
    }
  }

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 flex flex-col pb-safe">
      <header className="pt-safe border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 sm:px-8 py-3 sm:py-4 flex items-center justify-between gap-3">
        <span className="font-display text-base sm:text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0 truncate">
          {settings.instanceName}
        </span>
        <div className="flex items-center gap-2 sm:gap-3 shrink-0">
          <span className="hidden md:inline text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {tr('SSH-Befehls- & Zertifikatskonsole', 'SSH Command & Certificate Console')}
          </span>
          <PWAInstallButton variant="header" />
          <ThemeSwitcher compact />
          <LanguageSwitcher />
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-4 sm:px-6 py-6 sm:py-12">
        <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-5 sm:p-8">
          {twoFactor ? (
            /* Step 2: 2FA Verification */
            <div>
              <button
                type="button"
                onClick={() => {
                  setTwoFactor(null);
                  setError(null);
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 mb-4 cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                {tr('Zurück zur Anmeldung', 'Back to sign in')}
              </button>

              <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {tr('2-Faktor-Bestätigung', 'Two-Factor Verification')}
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-1.5">
                {tr(
                  'Bestätigen Sie Ihre Anmeldung mit Ihrem zweiten Faktor.',
                  'Confirm your sign-in using your second authentication factor.'
                )}
              </p>

              {error && (
                <div
                  role="alert"
                  className="mt-5 px-4 py-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-sm text-red-800 dark:text-red-300"
                >
                  {error}
                </div>
              )}

              {/* Method selector tabs */}
              <div className="mt-5 flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
                {twoFactor.methods.totp && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        setTwoFactorTab('totp');
                        setTwoFactorCode('');
                        setError(null);
                      }}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                        twoFactorTab === 'totp'
                          ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800/70'
                          : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                      }`}
                    >
                      <Smartphone className="w-3.5 h-3.5" />
                      {tr('Authenticator-App', 'Authenticator App')}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setTwoFactorTab('recovery');
                        setTwoFactorCode('');
                        setError(null);
                      }}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                        twoFactorTab === 'recovery'
                          ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800/70'
                          : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                      }`}
                    >
                      {tr('Backup-Code', 'Recovery Code')}
                    </button>
                  </>
                )}
                {twoFactor.methods.securityKey && (
                  <button
                    type="button"
                    onClick={() => {
                      setTwoFactorTab('security-key');
                      setError(null);
                    }}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md cursor-pointer ${
                      twoFactorTab === 'security-key'
                        ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800/70'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                    }`}
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    {tr('Sicherheitsschlüssel', 'Security Key')}
                  </button>
                )}
              </div>

              {twoFactorTab === 'security-key' ? (
                <div className="mt-5 space-y-4">
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    {tr(
                      'Stecken Sie Ihren Hardware-Sicherheitsschlüssel (z. B. YubiKey) an und tippen Sie ihn an, sobald Ihr Browser dazu auffordert.',
                      'Insert your hardware security key (e.g. YubiKey) and touch it when prompted by your browser.'
                    )}
                  </p>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={handleVerifySecurityKey}
                    className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors cursor-pointer"
                  >
                    <KeyRound className="w-4 h-4" />
                    {submitting
                      ? tr('Warte auf Schlüssel...', 'Waiting for key...')
                      : tr('Mit Sicherheitsschlüssel bestätigen', 'Verify with Security Key')}
                  </button>
                </div>
              ) : (
                <form onSubmit={handleVerifyTotpOrRecovery} className="mt-5 space-y-4">
                  <div>
                    <label
                      htmlFor="login-2fa-code"
                      className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      {twoFactorTab === 'recovery'
                        ? tr('Einmal-Wiederherstellungscode', 'One-time Recovery Code')
                        : tr('6-stelliger Code aus Ihrer App', '6-digit code from your app')}
                    </label>
                    <input
                      id="login-2fa-code"
                      type="text"
                      inputMode={twoFactorTab === 'recovery' ? 'text' : 'numeric'}
                      autoComplete="one-time-code"
                      value={twoFactorCode}
                      onChange={(e) => setTwoFactorCode(e.target.value)}
                      placeholder={twoFactorTab === 'recovery' ? 'ABCD-EFGH' : '123456'}
                      className="w-full px-3.5 py-2.5 text-sm font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                      autoFocus
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full py-2.5 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors cursor-pointer"
                  >
                    {submitting
                      ? tr('Wird geprüft...', 'Verifying...')
                      : tr('Anmeldung abschließen', 'Complete Sign-In')}
                  </button>
                </form>
              )}
            </div>
          ) : autoRedirecting ? (
            /* Automatic full-page redirect to SSO Provider */
            <div className="py-4 text-center space-y-4">
              <div className="inline-flex items-center justify-center w-11 h-11 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 mx-auto">
                <Loader2 className="w-5 h-5 animate-spin" />
              </div>
              <div>
                <h1 className="font-display text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  {tr(
                    `Weiterleitung zu ${settings.ssoProviderName || 'SSO'}...`,
                    `Redirecting to ${settings.ssoProviderName || 'SSO'}...`
                  )}
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400 mt-1.5">
                  {tr(
                    'Die lokale Anmeldung ist deaktiviert. Sie werden automatisch zum SSO-Anmeldeprozess weitergeleitet.',
                    'Local login is disabled. You are being redirected to the SSO sign-in flow automatically.'
                  )}
                </p>
              </div>
              <button
                type="button"
                onClick={handleSsoLogin}
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-700 dark:hover:bg-slate-600 rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                <Globe className="w-4 h-4" />
                {tr(
                  `Jetzt mit ${settings.ssoProviderName || 'SSO'} anmelden`,
                  `Sign in with ${settings.ssoProviderName || 'SSO'} now`
                )}
              </button>
            </div>
          ) : (
            /* Step 1: Primary Login */
            <div>
              <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {tr('Anmelden', 'Sign in')}
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 mt-1.5">
                {localEnabled
                  ? tr(
                      'Melden Sie sich mit Ihrem Benutzerkonto, einem Passkey oder über SSO an.',
                      'Sign in with your user account, Passkey, or SSO.'
                    )
                  : tr(
                      'Die lokale Anmeldung ist deaktiviert. Bitte melden Sie sich über Ihren SSO-Anbieter an.',
                      'Local login is disabled. Please sign in using your SSO provider.'
                    )}
              </p>

              {notice && (
                <div
                  role="status"
                  className="mt-5 px-4 py-3 rounded-md bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 text-sm text-emerald-800 dark:text-emerald-300"
                >
                  {notice}
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="mt-5 px-4 py-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-sm text-red-800 dark:text-red-300"
                >
                  {error}
                </div>
              )}

              {/* SSO & Passkey Quick Buttons */}
              {(ssoAvailable || passkeyAvailable) && (
                <div className="mt-6 space-y-2.5">
                  {ssoAvailable && (
                    <button
                      type="button"
                      disabled={ssoBusy}
                      onClick={handleSsoLogin}
                      className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 dark:bg-slate-700 dark:hover:bg-slate-600 disabled:opacity-50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Globe className="w-4 h-4" />
                      {ssoBusy
                        ? tr('SSO-Anmeldung läuft...', 'Signing in via SSO...')
                        : tr(
                            `Mit ${settings.ssoProviderName || 'SSO'} anmelden (SSO)`,
                            `Sign in with ${settings.ssoProviderName || 'SSO'} (SSO)`
                          )}
                    </button>
                  )}

                  {passkeyAvailable && (
                    <button
                      type="button"
                      disabled={passkeyBusy}
                      onClick={handlePasskeyLogin}
                      className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800/60 border border-slate-300 dark:border-slate-700 disabled:opacity-50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <Fingerprint className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                      {passkeyBusy
                        ? tr('Warte auf Passkey...', 'Waiting for Passkey...')
                        : tr('Mit Passkey anmelden', 'Sign in with Passkey')}
                    </button>
                  )}
                </div>
              )}

              {localEnabled && (ssoAvailable || passkeyAvailable) && (
                <div className="my-5 flex items-center gap-3 text-xs text-slate-400">
                  <div className="flex-1 h-px bg-slate-200 dark:bg-slate-700" />
                  <span>{tr('oder lokal mit Passwort', 'or local with password')}</span>
                  <div className="flex-1 h-px bg-slate-200 dark:bg-slate-700" />
                </div>
              )}

              {localEnabled && (
                <form onSubmit={handleSubmit} className={ssoAvailable || passkeyAvailable ? 'space-y-4' : 'mt-6 space-y-4'}>
                  <div>
                    <label htmlFor="login-user" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Benutzername', 'Username')}
                    </label>
                    <input
                      id="login-user"
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      autoComplete="username"
                      className="w-full px-3.5 py-2.5 text-sm font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                    />
                  </div>

                  <div>
                    <label htmlFor="login-pass" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Passwort', 'Password')}
                    </label>
                    <input
                      id="login-pass"
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="current-password"
                      className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={submitting}
                    className="w-full py-2.5 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {submitting ? tr('Wird geprüft...', 'Verifying...') : tr('Anmelden', 'Sign in')}
                  </button>
                </form>
              )}

              <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800 flex items-start gap-2.5 text-xs text-slate-500 dark:text-slate-400">
                <Lock className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>
                  {ssoAvailable && settings.ssoAutoCreateUsers
                    ? tr(
                        'Neue SSO-Benutzer werden bei der ersten Anmeldung automatisch als Benutzer angelegt.',
                        'New SSO users are created automatically with the User role on first sign-in.'
                      )
                    : tr(
                        'Selbstregistrierung ist deaktiviert. Wenden Sie sich für neue Zugänge an Ihren Administrator.',
                        'Self-registration is disabled. Contact your administrator to request an account.'
                      )}
                </span>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
