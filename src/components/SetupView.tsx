import React, { useRef, useState } from 'react';
import {
  ShieldCheck,
  Terminal,
  KeyRound,
  Lock,
  Upload,
  FileArchive,
  UserPlus,
  CheckCircle2,
} from 'lucide-react';
import { api } from '../api';
import { LanguageSwitcher, useI18n } from '../i18n';
import { ThemeSwitcher } from '../theme';
import { getPasswordComplexityError } from '../passwordPolicy';
import { PasswordStrengthHint } from './PasswordStrengthHint';
import type { AppSettings, BackupRestoreSummary, User } from '../types';

interface SetupViewProps {
  onComplete: (user: User, settings: AppSettings) => void;
  onRestored: (summary: BackupRestoreSummary, settings: AppSettings) => void;
}

interface ParsedBackupPreview {
  exportedAt: string;
  sourceEngine: string;
  fileSizeBytes: number;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SetupView({ onComplete, onRestored }: SetupViewProps) {
  const { tr, formatDateTime } = useI18n();
  const [mode, setMode] = useState<'create' | 'restore'>('create');

  // Fresh admin setup fields
  const [instanceName, setInstanceName] = useState('SSH Console');
  const [username, setUsername] = useState('admin');
  const [displayName, setDisplayName] = useState('Administrator');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  // Backup restore fields
  const [backupFileName, setBackupFileName] = useState('');
  const [backupContent, setBackupContent] = useState('');
  const [backupPreview, setBackupPreview] = useState<ParsedBackupPreview | null>(null);
  const [backupPassword, setBackupPassword] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const passwordError = getPasswordComplexityError(password, tr);
    if (passwordError) {
      setError(passwordError);
      return;
    }
    if (password !== confirmPassword) {
      setError(
        tr(
          'Die beiden Passwort-Eingaben stimmen nicht überein.',
          'The two password entries do not match.'
        )
      );
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.setupAdmin({
        username,
        displayName,
        password,
        instanceName,
      });
      onComplete(res.user, res.settings);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : tr('Ersteinrichtung fehlgeschlagen.', 'Initial setup failed.')
      );
    } finally {
      setSubmitting(false);
    }
  }

  async function handleBackupFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) {
      setBackupFileName('');
      setBackupContent('');
      setBackupPreview(null);
      return;
    }

    if (file.size > 25 * 1024 * 1024) {
      setError(
        tr(
          'Die Backup-Datei ist zu groß (maximal 25 MB erlaubt).',
          'Backup file is too large (maximum 25 MB allowed).'
        )
      );
      setBackupFileName('');
      setBackupContent('');
      setBackupPreview(null);
      return;
    }

    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (parsed.format !== 'ssh-console-encrypted-backup' || parsed.version !== 1) {
        throw new Error(
          tr(
            'Die gewählte Datei ist kein gültiger verschlüsselter SSH-Console-Konfigurationsexport.',
            'The selected file is not a valid encrypted SSH Console configuration export.'
          )
        );
      }
      setBackupFileName(file.name);
      setBackupContent(text);
      setBackupPreview({
        exportedAt: typeof parsed.exportedAt === 'string' ? parsed.exportedAt : '',
        sourceEngine: parsed.sourceEngine === 'rust' ? 'Rust' : 'Node.js',
        fileSizeBytes: file.size,
      });
    } catch (err) {
      setBackupFileName('');
      setBackupContent('');
      setBackupPreview(null);
      setError(
        err instanceof Error
          ? err.message
          : tr('Backup-Datei konnte nicht gelesen werden.', 'Could not read backup file.')
      );
    }
  }

  async function handleRestoreSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!backupContent) {
      setError(
        tr(
          'Bitte wählen Sie zuerst eine verschlüsselte Konfigurationsdatei aus.',
          'Please select an encrypted configuration backup file first.'
        )
      );
      return;
    }
    if (!backupPassword) {
      setError(
        tr(
          'Bitte geben Sie das Passwort zum Entschlüsseln der Backup-Datei ein.',
          'Please enter the password to decrypt the backup file.'
        )
      );
      return;
    }

    setSubmitting(true);
    try {
      const res = await api.restoreSetupBackup({
        backupContent,
        password: backupPassword,
      });
      setBackupPassword('');
      onRestored(res.restored, res.settings);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tr('Wiederherstellung fehlgeschlagen.', 'Configuration restore failed.')
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col">
      <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-8 py-4 flex items-center justify-between gap-4">
        <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
          SSH Console
        </span>
        <div className="flex items-center gap-3 shrink-0">
          <span className="hidden sm:inline text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
            {tr('Debian 13 (Trixie) · Ersteinrichtung', 'Debian 13 (Trixie) · Initial Setup')}
          </span>
          <ThemeSwitcher />
          <LanguageSwitcher />
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-5xl grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
          <section className="lg:col-span-6 flex flex-col justify-between py-2">
            <div>
              <p className="text-xs font-medium text-blue-700 dark:text-blue-400 mb-3">
                {tr('Einmalige Systeminitialisierung', 'One-Time System Initialization')}
              </p>
              <h1 className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-100 leading-tight">
                {mode === 'create'
                  ? tr(
                      'Administrator-Konto für SSH Console einrichten',
                      'Set up the administrator account for SSH Console'
                    )
                  : tr(
                      'Instanz aus verschlüsseltem Backup wiederherstellen',
                      'Restore instance from an encrypted backup'
                    )}
              </h1>
              <p className="mt-4 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed max-w-xl">
                {mode === 'create'
                  ? tr(
                      'Legen Sie das erste Administratorkonto fest oder importieren Sie eine verschlüsselte Konfigurationssicherung einer bestehenden Instanz. Nach Abschluss wird die Setup-Route dauerhaft gesperrt.',
                      'Create the initial administrator account or restore an encrypted configuration export from an existing instance. Once completed, this setup route is permanently locked.'
                    )
                  : tr(
                      'Stellen Sie Benutzer, Gruppen, Server (inkl. Jumphosts), Befehle, SSH-Zertifikate, CAs und Sicherheitseinstellungen aus einer passwortgeschützten Exportdatei wieder her.',
                      'Restore users, groups, servers (including jump hosts), commands, SSH certificates, CAs, and security settings from a password-protected export file.'
                    )}
              </p>

              <div className="mt-8 space-y-5 border-t border-slate-200 dark:border-slate-800 pt-6">
                <div className="flex items-start gap-3.5">
                  <ShieldCheck className="w-5 h-5 text-slate-700 dark:text-slate-300 shrink-0 mt-0.5" />
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {tr('01. Zentrale Befehlsfreigabe', '01. Central Command Management')}
                    </h2>
                    <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
                      {tr(
                        'Definieren Sie Einzelbefehle und Befehlsketten. Administratoren können Einträge gezielt oder für alle Benutzer freigeben.',
                        'Define reusable single commands and multi-step command chains. Administrators can share entries with selected users or everyone.'
                      )}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3.5">
                  <KeyRound className="w-5 h-5 text-slate-700 dark:text-slate-300 shrink-0 mt-0.5" />
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {tr('02. Passwortlose OpenSSH-Schlüssel & Zertifikate', '02. Passwordless OpenSSH Keys & Certificates')}
                    </h2>
                    <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
                      {tr(
                        'Unterstützt sowohl klassische Schlüsselpaare (2 Dateien) als auch CA-signierte OpenSSH-Zertifikate (3 Dateien) inklusive curl-Upload-API.',
                        'Supports both classic SSH keypairs (2 files) and CA-signed OpenSSH certificates (3 files), including a curl upload API.'
                      )}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-3.5">
                  <Terminal className="w-5 h-5 text-slate-700 dark:text-slate-300 shrink-0 mt-0.5" />
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {tr('03. Verschlüsselte Portabilität', '03. Encrypted Portability')}
                    </h2>
                    <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">
                      {tr(
                        'Alle privaten Schlüssel und Zugangsdaten werden beim Import entschlüsselt und direkt mit dem eigenen Master-Key dieser Instanz neu verschlüsselt.',
                        'All private keys and secrets are decrypted on import and immediately re-encrypted with this instance’s own master key.'
                      )}
                    </p>
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-8 pt-6 border-t border-slate-200 dark:border-slate-800 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span>
                {tr(
                  'Private Schlüssel werden verschlüsselt gespeichert und nur für die Dauer der SSH-Sitzung (0600) bereitgestellt.',
                  'Private keys are stored encrypted at rest and materialized with 0600 permissions strictly for the duration of each SSH session.'
                )}
              </span>
            </div>
          </section>

          <section className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-8 flex flex-col justify-center">
            {/* Mode Switcher */}
            <div className="grid grid-cols-2 gap-2 p-1 rounded-md bg-slate-100 dark:bg-slate-800/80 mb-6">
              <button
                type="button"
                onClick={() => {
                  setMode('create');
                  setError(null);
                }}
                className={`inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold rounded transition-colors cursor-pointer ${
                  mode === 'create'
                    ? 'bg-white dark:bg-slate-900 text-blue-700 dark:text-blue-400 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <UserPlus className="w-3.5 h-3.5 shrink-0" />
                {tr('Neu einrichten', 'Fresh Setup')}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('restore');
                  setError(null);
                }}
                className={`inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold rounded transition-colors cursor-pointer ${
                  mode === 'restore'
                    ? 'bg-white dark:bg-slate-900 text-blue-700 dark:text-blue-400 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <FileArchive className="w-3.5 h-3.5 shrink-0" />
                {tr('Backup importieren', 'Restore Backup')}
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="mb-5 px-4 py-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-sm text-red-800 dark:text-red-300"
              >
                {error}
              </div>
            )}

            {mode === 'create' ? (
              <>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {tr('Ersten Administrator erstellen', 'Create Initial Administrator')}
                </h2>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
                  {tr(
                    'Alle Felder können später in der Benutzerverwaltung angepasst werden.',
                    'All fields can be adjusted later in User Management.'
                  )}
                </p>

                <form onSubmit={handleSubmit} className="mt-6 space-y-4">
                  <div>
                    <label htmlFor="setup-instance" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Instanzbezeichnung', 'Instance Name')}
                    </label>
                    <input
                      id="setup-instance"
                      type="text"
                      value={instanceName}
                      onChange={(e) => setInstanceName(e.target.value)}
                      placeholder={tr('z. B. SSH Console Produktion', 'e.g. SSH Console Production')}
                      className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                    />
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label htmlFor="setup-username" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        {tr('Admin-Benutzername', 'Admin Username')}
                      </label>
                      <input
                        id="setup-username"
                        type="text"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        placeholder="admin"
                        autoComplete="username"
                        className="w-full px-3.5 py-2.5 text-sm font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                        required
                      />
                    </div>
                    <div>
                      <label htmlFor="setup-display" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                        {tr('Anzeigename', 'Display Name')}
                      </label>
                      <input
                        id="setup-display"
                        type="text"
                        value={displayName}
                        onChange={(e) => setDisplayName(e.target.value)}
                        placeholder={tr('Systemadministrator', 'System Administrator')}
                        className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                        required
                      />
                    </div>
                  </div>

                  <div>
                    <label htmlFor="setup-password" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Passwort (mindestens 8 Zeichen)', 'Password (at least 8 characters)')}
                    </label>
                    <input
                      id="setup-password"
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      autoComplete="new-password"
                      className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                      minLength={8}
                    />
                    <PasswordStrengthHint password={password} />
                  </div>

                  <div>
                    <label htmlFor="setup-password-confirm" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Passwort bestätigen', 'Confirm Password')}
                    </label>
                    <input
                      id="setup-password-confirm"
                      type="password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      autoComplete="new-password"
                      className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                      minLength={8}
                    />
                  </div>

                  <div className="pt-2">
                    <button
                      type="submit"
                      disabled={submitting}
                      className="w-full py-2.5 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                    >
                      {submitting
                        ? tr('Einrichtung wird abgeschlossen...', 'Completing setup...')
                        : tr('Ersteinrichtung abschließen', 'Complete Setup')}
                    </button>
                  </div>
                </form>
              </>
            ) : (
              <>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {tr('Verschlüsselte Konfiguration wiederherstellen', 'Restore Encrypted Configuration')}
                </h2>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
                  {tr(
                    'Wählen Sie eine über „Datenbank & Backup“ exportierte .sshbackup-Datei und geben Sie das Export-Passwort ein.',
                    'Select a .sshbackup file exported via "Database & Backup" and enter the export password.'
                  )}
                </p>

                <form onSubmit={handleRestoreSubmit} className="mt-6 space-y-4">
                  <div>
                    <label htmlFor="setup-backup-file" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Verschlüsselte Exportdatei (.sshbackup / .json)', 'Encrypted Export File (.sshbackup / .json)')}
                    </label>
                    <input
                      ref={fileInputRef}
                      id="setup-backup-file"
                      type="file"
                      accept=".sshbackup,.json,.enc,.txt"
                      onChange={(e) => void handleBackupFileChange(e)}
                      className="hidden"
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="w-full flex flex-col items-center justify-center gap-2 px-4 py-6 rounded-md border-2 border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/40 hover:border-blue-500 dark:hover:border-blue-500 hover:bg-blue-50/30 dark:hover:bg-blue-950/20 transition-colors cursor-pointer"
                    >
                      <Upload className="w-5 h-5 text-blue-700 dark:text-blue-400" />
                      <span className="text-sm font-medium text-slate-800 dark:text-slate-200">
                        {backupFileName
                          ? backupFileName
                          : tr('Konfigurationsdatei auswählen...', 'Select configuration file...')}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {tr(
                          'AES-256-GCM verschlüsselter Export (max. 25 MB)',
                          'AES-256-GCM encrypted export (max 25 MB)'
                        )}
                      </span>
                    </button>

                    {backupPreview && (
                      <div className="mt-2.5 px-3.5 py-2.5 rounded-md bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800/60 text-xs text-emerald-900 dark:text-emerald-300 flex items-start gap-2">
                        <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
                        <div className="space-y-0.5">
                          <p className="font-medium">
                            {tr('Gültige verschlüsselte Backup-Datei erkannt', 'Valid encrypted backup file detected')}
                          </p>
                          <p className="text-[11px] opacity-90">
                            {formatBytes(backupPreview.fileSizeBytes)} · {backupPreview.sourceEngine}
                            {backupPreview.exportedAt
                              ? ` · ${tr('Exportiert am', 'Exported')} ${formatDateTime(backupPreview.exportedAt)}`
                              : ''}
                          </p>
                        </div>
                      </div>
                    )}
                  </div>

                  <div>
                    <label htmlFor="setup-backup-password" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                      {tr('Backup-Passwort', 'Backup Password')}
                    </label>
                    <input
                      id="setup-backup-password"
                      type="password"
                      value={backupPassword}
                      onChange={(e) => setBackupPassword(e.target.value)}
                      autoComplete="off"
                      placeholder={tr('Passwort der verschlüsselten Exportdatei', 'Password of the encrypted export file')}
                      className="w-full px-3.5 py-2.5 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
                      required
                    />
                  </div>

                  <div className="p-3 rounded-md bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
                    {tr(
                      'Nach der Wiederherstellung werden Sie zur Anmeldeseite weitergeleitet und können sich mit jedem wiederhergestellten Konto anmelden.',
                      'After restoring, you will be taken to the sign-in screen and can log in with any restored account.'
                    )}
                  </div>

                  <div className="pt-2">
                    <button
                      type="submit"
                      disabled={submitting || !backupContent || !backupPassword}
                      className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <FileArchive className="w-4 h-4" />
                      {submitting
                        ? tr('Konfiguration wird wiederhergestellt...', 'Restoring configuration...')
                        : tr('Konfiguration wiederherstellen', 'Restore Configuration')}
                    </button>
                  </div>
                </form>
              </>
            )}
          </section>
        </div>
      </main>
    </div>
  );
}
