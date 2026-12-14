import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  FileArchive,
  KeyRound,
  Lock,
  Server,
  Terminal,
  Upload,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import { getPasswordComplexityError } from '../passwordPolicy';
import { PasswordStrengthHint } from './PasswordStrengthHint';
import type { User, UserExportCounts, UserExportImportSummary } from '../types';

interface UserDataBackupPanelProps {
  user: User;
  ownCounts: UserExportCounts;
  onDataImported?: () => Promise<void> | void;
}

const MAX_IMPORT_FILE_BYTES = 25 * 1024 * 1024;

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function UserDataBackupPanel({
  user,
  ownCounts,
  onDataImported,
}: UserDataBackupPanelProps) {
  const { tr } = useI18n();
  const [mode, setMode] = useState<'export' | 'import'>('export');

  // Export state
  const [exportServers, setExportServers] = useState(true);
  const [exportCommands, setExportCommands] = useState(true);
  const [exportCertificates, setExportCertificates] = useState(true);
  const [exportPassword, setExportPassword] = useState('');
  const [exportPasswordConfirm, setExportPasswordConfirm] = useState('');
  const [showExportPw, setShowExportPw] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exportSuccess, setExportSuccess] = useState<string | null>(null);

  // Import state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [importFileName, setImportFileName] = useState('');
  const [importFileSize, setImportFileSize] = useState(0);
  const [importContent, setImportContent] = useState('');
  const [importPassword, setImportPassword] = useState('');
  const [showImportPw, setShowImportPw] = useState(false);
  const [importServers, setImportServers] = useState(true);
  const [importCommands, setImportCommands] = useState(true);
  const [importCertificates, setImportCertificates] = useState(true);
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSummary, setImportSummary] = useState<UserExportImportSummary | null>(null);

  const isAdmin = user.role === 'admin';
  const canImportServers = isAdmin || user.permissions?.manageOwnServers !== false;
  const canImportAnyCommand =
    isAdmin ||
    user.permissions?.createSingleCommands !== false ||
    user.permissions?.createChainCommands !== false ||
    user.permissions?.createWorkflowCommands !== false;
  const canImportCerts = isAdmin || user.permissions?.uploadCertificates !== false;
  const effectiveImportServers = importServers && canImportServers;
  const effectiveImportCommands = importCommands && canImportAnyCommand;
  const effectiveImportCertificates = importCertificates && canImportCerts;

  async function handleExportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setExportError(null);
    setExportSuccess(null);

    if (!exportServers && !exportCommands && !exportCertificates) {
      setExportError(
        tr(
          'Bitte wählen Sie mindestens einen Bereich für den Export aus.',
          'Please select at least one category to export.'
        )
      );
      return;
    }

    const pwErr = getPasswordComplexityError(exportPassword, tr);
    if (pwErr) {
      setExportError(pwErr);
      return;
    }
    if (exportPassword !== exportPasswordConfirm) {
      setExportError(
        tr(
          'Die beiden Export-Passwörter stimmen nicht überein.',
          'The two export passwords do not match.'
        )
      );
      return;
    }

    setExporting(true);
    try {
      const result = await api.exportUserData({
        password: exportPassword,
        includeServers: exportServers,
        includeCommands: exportCommands,
        includeCertificates: exportCertificates,
      });
      setExportPassword('');
      setExportPasswordConfirm('');
      const countsInfo = result.counts
        ? tr(
            ` (${result.counts.servers} Server, ${result.counts.commands} Befehle, ${result.counts.certificates} Zertifikate)`,
            ` (${result.counts.servers} servers, ${result.counts.commands} commands, ${result.counts.certificates} certificates)`
          )
        : '';
      setExportSuccess(
        tr(
          `Verschlüsselter Export erfolgreich erstellt: ${result.fileName} (${formatBytes(result.sizeBytes)})${countsInfo}. Jeder Benutzer mit dem Passwort kann dieses Archiv importieren.`,
          `Encrypted export created successfully: ${result.fileName} (${formatBytes(result.sizeBytes)})${countsInfo}. Any user with the password can import this archive.`
        )
      );
    } catch (err) {
      setExportError(
        err instanceof Error
          ? err.message
          : tr('Benutzer-Export fehlgeschlagen.', 'User export failed.')
      );
    } finally {
      setExporting(false);
    }
  }

  function handleSelectImportFile(e: React.ChangeEvent<HTMLInputElement>) {
    setImportError(null);
    setImportSummary(null);
    const file = e.target.files?.[0];
    if (!file) {
      setImportFileName('');
      setImportFileSize(0);
      setImportContent('');
      return;
    }
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      setImportError(
        tr(
          'Die ausgewählte Datei überschreitet das Limit von 25 MB.',
          'The selected file exceeds the 25 MB limit.'
        )
      );
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setImportFileName(file.name);
      setImportFileSize(file.size);
      setImportContent(text);
    };
    reader.onerror = () => {
      setImportError(
        tr('Die ausgewählte Datei konnte nicht gelesen werden.', 'Could not read the selected file.')
      );
    };
    reader.readAsText(file, 'utf-8');
  }

  async function handleImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setImportError(null);
    setImportSummary(null);

    if (!importContent.trim()) {
      setImportError(
        tr(
          'Bitte wählen Sie eine verschlüsselte .sshuserbackup-Datei aus.',
          'Please select an encrypted .sshuserbackup file.'
        )
      );
      return;
    }
    if (!importPassword) {
      setImportError(
        tr(
          'Bitte geben Sie das Passwort zum Entschlüsseln ein.',
          'Please enter the decryption password.'
        )
      );
      return;
    }
    if (!effectiveImportServers && !effectiveImportCommands && !effectiveImportCertificates) {
      setImportError(
        tr(
          'Bitte wählen Sie mindestens einen zulässigen Bereich für den Import aus.',
          'Please select at least one permitted category to import.'
        )
      );
      return;
    }

    setImporting(true);
    try {
      const res = await api.importUserData({
        backupContent: importContent,
        password: importPassword,
        includeServers: effectiveImportServers,
        includeCommands: effectiveImportCommands,
        includeCertificates: effectiveImportCertificates,
        skipDuplicates,
      });
      setImportSummary(res.imported);
      setImportPassword('');
      if (onDataImported) {
        await onDataImported();
      }
    } catch (err) {
      setImportError(
        err instanceof Error
          ? err.message
          : tr('Import fehlgeschlagen.', 'Import failed.')
      );
    } finally {
      setImporting(false);
    }
  }

  return (
    <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
      {/* Header */}
      <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <FileArchive className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {tr(
                'Persönlicher Export & Import (verschlüsselt)',
                'Personal Export & Import (Encrypted)'
              )}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {tr(
                'Exportieren Sie ausschließlich Ihre eigenen Server (IPs), SSH-Befehle und Zertifikate passwortgeschützt – benutzerunabhängig importierbar von jedem Konto mit dem Passwort.',
                'Export strictly your own servers (IPs), SSH commands, and certificates with password encryption—user-agnostic and importable by any account with the password.'
              )}
            </p>
          </div>
        </div>

        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 border border-blue-200 dark:border-blue-800/70">
          <Lock className="w-3.5 h-3.5" />
          AES-256-GCM · PBKDF2
        </span>
      </div>

      {/* Mode Switcher Tabs */}
      <div className="px-6 pt-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
        <button
          type="button"
          onClick={() => {
            setMode('export');
            setImportError(null);
          }}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'export'
              ? 'border-blue-700 dark:border-blue-400 text-blue-700 dark:text-blue-300'
              : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          <Download className="w-3.5 h-3.5" />
          {tr('Eigene Daten exportieren', 'Export Own Data')}
        </button>

        <button
          type="button"
          onClick={() => {
            setMode('import');
            setExportError(null);
          }}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold border-b-2 -mb-px transition-colors cursor-pointer ${
            mode === 'import'
              ? 'border-blue-700 dark:border-blue-400 text-blue-700 dark:text-blue-300'
              : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          <Upload className="w-3.5 h-3.5" />
          {tr('Export-Archiv importieren', 'Import Export Archive')}
        </button>
      </div>

      {mode === 'export' ? (
        <form onSubmit={(e) => void handleExportSubmit(e)} className="p-6 space-y-5">
          {exportError && (
            <div
              role="alert"
              className="px-4 py-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-sm text-red-800 dark:text-red-300 flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
              <span>{exportError}</span>
            </div>
          )}

          {exportSuccess && (
            <div className="px-4 py-3 rounded-md bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 text-sm text-emerald-900 dark:text-emerald-200 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700 dark:text-emerald-400" />
              <span>{exportSuccess}</span>
            </div>
          )}

          {/* Resource Checkboxes with strictly own counts */}
          <div className="space-y-2.5">
            <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              {tr(
                'Zu exportierende eigene Einträge (ohne mit Ihnen geteilte Ressourcen):',
                'Own items to include (excluding resources shared with you):'
              )}
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <label className="flex items-start gap-2.5 p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/40 cursor-pointer hover:border-blue-300 dark:hover:border-blue-700/70 transition-colors">
                <input
                  type="checkbox"
                  checked={exportServers}
                  onChange={(e) => setExportServers(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    <Server className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                    <span>{tr('Eigene Server (IPs)', 'Own Servers (IPs)')}</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                    {ownCounts.servers}{' '}
                    {tr(
                      ownCounts.servers === 1 ? 'eigener Server' : 'eigene Server',
                      ownCounts.servers === 1 ? 'own server' : 'own servers'
                    )}
                  </p>
                </div>
              </label>

              <label className="flex items-start gap-2.5 p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/40 cursor-pointer hover:border-blue-300 dark:hover:border-blue-700/70 transition-colors">
                <input
                  type="checkbox"
                  checked={exportCommands}
                  onChange={(e) => setExportCommands(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    <Terminal className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                    <span>{tr('Eigene Befehle', 'Own Commands')}</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                    {ownCounts.commands}{' '}
                    {tr(
                      ownCounts.commands === 1 ? 'eigener Befehl' : 'eigene Befehle',
                      ownCounts.commands === 1 ? 'own command' : 'own commands'
                    )}
                  </p>
                </div>
              </label>

              <label className="flex items-start gap-2.5 p-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/40 cursor-pointer hover:border-blue-300 dark:hover:border-blue-700/70 transition-colors">
                <input
                  type="checkbox"
                  checked={exportCertificates}
                  onChange={(e) => setExportCertificates(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                    <KeyRound className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 shrink-0" />
                    <span>{tr('Eigene Zertifikate', 'Own Certificates')}</span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                    {ownCounts.certificates}{' '}
                    {tr(
                      ownCounts.certificates === 1 ? 'eigenes Zertifikat' : 'eigene Zertifikate',
                      ownCounts.certificates === 1 ? 'own certificate' : 'own certificates'
                    )}
                  </p>
                </div>
              </label>
            </div>
          </div>

          {/* Password Inputs */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                {tr('Verschlüsselungspasswort', 'Encryption Password')}
              </span>
              <button
                type="button"
                onClick={() => setShowExportPw((v) => !v)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                {showExportPw ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                {showExportPw ? tr('Verbergen', 'Hide') : tr('Anzeigen', 'Show')}
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label
                  htmlFor="user-export-password"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {tr('Export-Passwort festlegen', 'Set Export Password')}
                </label>
                <input
                  id="user-export-password"
                  type={showExportPw ? 'text' : 'password'}
                  value={exportPassword}
                  onChange={(e) => setExportPassword(e.target.value)}
                  autoComplete="new-password"
                  placeholder={tr('Starkes Passwort zum Verschlüsseln', 'Strong password for encryption')}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  required
                  minLength={8}
                />
                <PasswordStrengthHint password={exportPassword} />
              </div>

              <div>
                <label
                  htmlFor="user-export-password-confirm"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {tr('Export-Passwort bestätigen', 'Confirm Export Password')}
                </label>
                <input
                  id="user-export-password-confirm"
                  type={showExportPw ? 'text' : 'password'}
                  value={exportPasswordConfirm}
                  onChange={(e) => setExportPasswordConfirm(e.target.value)}
                  autoComplete="new-password"
                  placeholder={tr('Passwort wiederholen', 'Repeat password')}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  required
                  minLength={8}
                />
              </div>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-2xl">
              {tr(
                'Mit Ihnen geteilte Server, Befehle und Zertifikate anderer Benutzer werden strikt ausgeschlossen. Das erzeugte .sshuserbackup-Archiv enthält keine Benutzerbindung und kann von jedem Benutzer mit Kenntnis des Passworts importiert werden.',
                'Servers, commands, and certificates shared with you by other users are strictly excluded. The generated .sshuserbackup archive is not tied to your account and can be imported by any user who knows the password.'
              )}
            </p>
            <button
              type="submit"
              disabled={
                exporting ||
                !exportPassword ||
                !exportPasswordConfirm ||
                (!exportServers && !exportCommands && !exportCertificates)
              }
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Download className="w-4 h-4" />
              {exporting
                ? tr('Verschlüsselt & exportiert...', 'Encrypting & exporting...')
                : tr('Verschlüsselt exportieren (.sshuserbackup)', 'Export Encrypted (.sshuserbackup)')}
            </button>
          </div>
        </form>
      ) : (
        <form onSubmit={(e) => void handleImportSubmit(e)} className="p-6 space-y-5">
          {importError && (
            <div
              role="alert"
              className="px-4 py-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-sm text-red-800 dark:text-red-300 flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
              <span>{importError}</span>
            </div>
          )}

          {importSummary && (
            <div className="p-4 rounded-md bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 text-sm text-emerald-950 dark:text-emerald-200 space-y-2.5">
              <div className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-700 dark:text-emerald-400" />
                <p className="font-semibold">
                  {tr(
                    'Import erfolgreich in Ihr Benutzerkonto übernommen',
                    'Import successfully added to your account'
                  )}
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs font-mono">
                <div className="px-3 py-2 rounded bg-white/70 dark:bg-slate-900/60 border border-emerald-200/70 dark:border-emerald-800/60">
                  {tr('Server', 'Servers')}: <strong>+{importSummary.serversImported}</strong>
                  {importSummary.serversSkipped > 0 && (
                    <span className="text-slate-500 dark:text-slate-400">
                      {' '}
                      ({importSummary.serversSkipped} {tr('überspr.', 'skipped')})
                    </span>
                  )}
                </div>
                <div className="px-3 py-2 rounded bg-white/70 dark:bg-slate-900/60 border border-emerald-200/70 dark:border-emerald-800/60">
                  {tr('Befehle', 'Commands')}: <strong>+{importSummary.commandsImported}</strong>
                  {importSummary.commandsSkipped > 0 && (
                    <span className="text-slate-500 dark:text-slate-400">
                      {' '}
                      ({importSummary.commandsSkipped} {tr('überspr.', 'skipped')})
                    </span>
                  )}
                </div>
                <div className="px-3 py-2 rounded bg-white/70 dark:bg-slate-900/60 border border-emerald-200/70 dark:border-emerald-800/60">
                  {tr('Zertifikate', 'Certificates')}: <strong>+{importSummary.certificatesImported}</strong>
                  {importSummary.certificatesSkipped > 0 && (
                    <span className="text-slate-500 dark:text-slate-400">
                      {' '}
                      ({importSummary.certificatesSkipped} {tr('überspr.', 'skipped')})
                    </span>
                  )}
                </div>
              </div>
              {importSummary.warnings.length > 0 && (
                <div className="pt-1 border-t border-emerald-200/70 dark:border-emerald-800/60 space-y-1">
                  <p className="text-xs font-semibold text-amber-800 dark:text-amber-300">
                    {tr('Hinweise beim Import:', 'Import notices:')}
                  </p>
                  <ul className="list-disc pl-5 text-xs text-amber-900 dark:text-amber-200 space-y-0.5">
                    {importSummary.warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {/* File Picker + Decryption Password */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="user-import-file"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
              >
                {tr('Export-Datei auswählen (.sshuserbackup)', 'Select Export File (.sshuserbackup)')}
              </label>
              <input
                ref={fileInputRef}
                id="user-import-file"
                type="file"
                accept=".sshuserbackup,.json,.sshbackup"
                onChange={handleSelectImportFile}
                className="block w-full text-xs text-slate-700 dark:text-slate-300 file:mr-3 file:py-2 file:px-3 file:rounded-md file:border file:border-slate-300 dark:file:border-slate-700 file:text-xs file:font-medium file:bg-slate-50 dark:file:bg-slate-800 file:text-slate-800 dark:file:text-slate-200 hover:file:bg-slate-100 dark:hover:file:bg-slate-700 cursor-pointer"
              />
              {importFileName && (
                <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mt-1.5 truncate">
                  {importFileName} · {formatBytes(importFileSize)}
                </p>
              )}
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label
                  htmlFor="user-import-password"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  {tr('Passwort der Export-Datei', 'Export File Password')}
                </label>
                <button
                  type="button"
                  onClick={() => setShowImportPw((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                >
                  {showImportPw ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                  {showImportPw ? tr('Verbergen', 'Hide') : tr('Anzeigen', 'Show')}
                </button>
              </div>
              <input
                id="user-import-password"
                type={showImportPw ? 'text' : 'password'}
                value={importPassword}
                onChange={(e) => setImportPassword(e.target.value)}
                autoComplete="off"
                placeholder={tr('Passwort zum Entschlüsseln eingeben', 'Enter decryption password')}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                required
              />
            </div>
          </div>

          {/* Selective import options */}
          <div className="space-y-2.5">
            <p className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              {tr('Welche Bereiche sollen importiert werden?', 'Which categories should be imported?')}
            </p>
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-700 dark:text-slate-300">
              <label
                className={`inline-flex items-center gap-2 ${
                  canImportServers ? 'cursor-pointer' : 'opacity-50 cursor-not-allowed'
                }`}
              >
                <input
                  type="checkbox"
                  checked={importServers && canImportServers}
                  disabled={!canImportServers}
                  onChange={(e) => setImportServers(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <span>{tr('Server (IPs) & Kategorien', 'Servers (IPs) & Categories')}</span>
              </label>

              <label
                className={`inline-flex items-center gap-2 ${
                  canImportAnyCommand ? 'cursor-pointer' : 'opacity-50 cursor-not-allowed'
                }`}
              >
                <input
                  type="checkbox"
                  checked={importCommands && canImportAnyCommand}
                  disabled={!canImportAnyCommand}
                  onChange={(e) => setImportCommands(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <span>{tr('SSH-Befehle & Workflows', 'SSH Commands & Workflows')}</span>
              </label>

              <label
                className={`inline-flex items-center gap-2 ${
                  canImportCerts ? 'cursor-pointer' : 'opacity-50 cursor-not-allowed'
                }`}
              >
                <input
                  type="checkbox"
                  checked={importCertificates && canImportCerts}
                  disabled={!canImportCerts}
                  onChange={(e) => setImportCertificates(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
                />
                <span>{tr('SSH-Schlüssel & Zertifikate', 'SSH Keys & Certificates')}</span>
              </label>
            </div>

            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={skipDuplicates}
                onChange={(e) => setSkipDuplicates(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700 text-blue-700 focus:ring-blue-600"
              />
              <span>
                {tr(
                  'Bereits vorhandene eigene Einträge mit gleicher IP/Port bzw. gleichem Namen überspringen (empfohlen)',
                  'Skip existing own items with the same IP/port or name (recommended)'
                )}
              </span>
            </label>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-2xl">
              {tr(
                'Alle importierten Einträge werden als Ihre eigenen, privaten Einträge mit neuen IDs angelegt und unter dem lokalen Master-Key dieser Instanz neu verschlüsselt. Es gelten die Berechtigungen Ihrer Benutzergruppe.',
                'All imported entries are created as your own private records with fresh IDs and re-encrypted under this instance’s master key. Your user group’s permissions are enforced.'
              )}
            </p>
            <button
              type="submit"
              disabled={
                importing ||
                !importContent.trim() ||
                !importPassword ||
                (!effectiveImportServers &&
                  !effectiveImportCommands &&
                  !effectiveImportCertificates)
              }
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Upload className="w-4 h-4" />
              {importing
                ? tr('Entschlüsselt & importiert...', 'Decrypting & importing...')
                : tr('Verschlüsseltes Archiv importieren', 'Import Encrypted Archive')}
            </button>
          </div>
        </form>
      )}
    </section>
  );
}
