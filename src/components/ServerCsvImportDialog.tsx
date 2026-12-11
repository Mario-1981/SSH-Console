import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Upload,
  X,
} from 'lucide-react';
import { api } from '../api';
import { useI18n } from '../i18n';
import { parseServerImportText } from '../serverCsvImport';
import type { ServerCsvImportResponse } from '../types';

interface ServerCsvImportDialogProps {
  defaultSshUser: string;
  canShare: boolean;
  selectableCategories: string[];
  onClose: () => void;
  onImported: (result: ServerCsvImportResponse) => Promise<void> | void;
}

const EXAMPLE_CSV = [
  'IP,BMC-IP,Bezeichnung,Port,User,Notiz',
  '192.168.10.21,192.168.10.121,web-prod-01,22,root,Webserver Rack A',
  '192.168.10.22,,app-prod-02,2222,admin,Applikationsserver ohne BMC',
  '192.168.10.23,192.168.10.123,db-prod-01,22,root,',
].join('\n');

export function ServerCsvImportDialog({
  defaultSshUser,
  canShare,
  selectableCategories,
  onClose,
  onImported,
}: ServerCsvImportDialogProps) {
  const { tr } = useI18n();
  const [fileName, setFileName] = useState('');
  const [content, setContent] = useState('');
  const [skipDuplicates, setSkipDuplicates] = useState(true);
  const [pingEnabled, setPingEnabled] = useState(true);
  const [shareAll, setShareAll] = useState(false);
  const [selectedCategories, setSelectedCategories] = useState<string[]>([]);
  const [importing, setImporting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const preview = useMemo(() => {
    if (!content.trim()) return null;
    return parseServerImportText(content, { defaultSshUser });
  }, [content, defaultSshUser]);

  async function handleFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    setError(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError(
        tr(
          'Die Datei ist zu groß (maximal 2 MB erlaubt).',
          'File is too large (maximum 2 MB allowed).'
        )
      );
      return;
    }
    try {
      const text = await file.text();
      setFileName(file.name);
      setContent(text);
    } catch {
      setError(tr('Datei konnte nicht gelesen werden.', 'Could not read file.'));
    }
  }

  function handleDownloadExample() {
    const blob = new Blob([`${EXAMPLE_CSV}\n`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server-import-vorlage.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function toggleCategory(cat: string) {
    const lower = cat.toLowerCase();
    setSelectedCategories((prev) =>
      prev.some((c) => c.toLowerCase() === lower)
        ? prev.filter((c) => c.toLowerCase() !== lower)
        : [...prev, cat]
    );
  }

  async function handleImport(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!content.trim()) {
      setError(
        tr(
          'Bitte wählen Sie eine CSV- oder TXT-Datei aus oder fügen Sie Einträge ein.',
          'Please select a CSV or TXT file or paste entries.'
        )
      );
      return;
    }
    if (preview && preview.rows.length === 0) {
      setError(
        tr(
          'Es wurden keine gültigen Server-Zeilen zum Importieren gefunden.',
          'No valid server rows found to import.'
        )
      );
      return;
    }

    setImporting(true);
    try {
      const result = await api.importServersCsv({
        content,
        skipDuplicates,
        pingEnabled,
        categories: selectedCategories,
        ...(canShare ? { sharedWithAll: shareAll } : {}),
      });
      await onImported(result);
      onClose();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : tr('Import fehlgeschlagen.', 'Import failed.')
      );
    } finally {
      setImporting(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 dark:bg-black/75 px-4 py-6"
      role="dialog"
      aria-modal="true"
      aria-labelledby="server-csv-import-title"
    >
      <div className="w-full max-w-3xl max-h-[90vh] flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden shadow-lg">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <FileSpreadsheet className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0" />
            <div className="min-w-0">
              <h2
                id="server-csv-import-title"
                className="font-display text-base font-semibold text-slate-900 dark:text-slate-100"
              >
                {tr('Server-IPs aus Datei importieren (.csv / .txt)', 'Import Server IPs from File (.csv / .txt)')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tr(
                  'Jede Zeile entspricht einem Server im Format: IP,BMC-IP,Bezeichnung,Port,User,Notiz(optional)',
                  'Each line represents one server in format: IP,BMC-IP,Label,Port,User,Note(optional)'
                )}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={tr('Schließen', 'Close')}
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={(e) => void handleImport(e)} className="flex-1 overflow-y-auto p-6 space-y-5">
          {error && (
            <div
              role="alert"
              className="px-3.5 py-2.5 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/70 text-xs text-red-800 dark:text-red-300"
            >
              {error}
            </div>
          )}

          {/* Format Hint + Template Download */}
          <div className="p-3.5 rounded-md bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                {tr('Erwartetes Zeilenformat', 'Expected Line Format')}
              </span>
              <button
                type="button"
                onClick={handleDownloadExample}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-blue-700 dark:text-blue-400 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-blue-50 dark:hover:bg-blue-950/40 rounded-md transition-colors cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                {tr('Beispiel-.csv herunterladen', 'Download sample .csv')}
              </button>
            </div>
            <pre className="text-[11px] font-mono text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded p-2.5 overflow-x-auto leading-relaxed">
{`IP,BMC-IP,Bezeichnung,Port,User,Notiz
192.168.10.21,192.168.10.121,web-prod-01,22,root,Webserver Rack A
192.168.10.22,,app-prod-02,2222,admin`}
            </pre>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              {tr(
                'Kopfzeile, Leerzeilen und Kommentare (#) werden automatisch übersprungen. BMC-IP, Port (Standard 22), User und Notiz dürfen leer bleiben.',
                'Header row, blank lines, and comments (#) are skipped automatically. BMC IP, Port (default 22), User, and Note may be left empty.'
              )}
            </p>
          </div>

          {/* File Picker + Paste Area */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                {tr('Datei auswählen (.csv oder .txt) oder Zeilen einfügen', 'Select file (.csv or .txt) or paste lines')}
              </label>
              <div className="flex items-center gap-2">
                {fileName && (
                  <span className="text-xs font-mono text-blue-700 dark:text-blue-400 truncate max-w-[200px]">
                    {fileName}
                  </span>
                )}
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".csv,.txt,text/csv,text/plain"
                  onChange={(e) => void handleFileSelect(e)}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors cursor-pointer"
                >
                  <Upload className="w-3.5 h-3.5" />
                  {tr('CSV / TXT wählen', 'Choose CSV / TXT')}
                </button>
              </div>
            </div>

            <textarea
              value={content}
              onChange={(e) => setContent(e.target.value)}
              rows={6}
              placeholder={`192.168.10.21,192.168.10.121,web-01,22,root,${tr('Optionale Notiz', 'Optional note')}`}
              className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          {/* Live Preview */}
          {preview && (
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  {tr(`${preview.rows.length} gültige Einträge`, `${preview.rows.length} valid entries`)}
                </span>
                {preview.skippedHeader && (
                  <span className="text-slate-500 dark:text-slate-400">
                    ({tr('Kopfzeile erkannt & übersprungen', 'Header row detected & skipped')})
                  </span>
                )}
                {preview.errors.length > 0 && (
                  <span className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    {tr(
                      `${preview.errors.length} fehlerhafte Zeile${preview.errors.length > 1 ? 'n' : ''} (werden übersprungen)`,
                      `${preview.errors.length} invalid row${preview.errors.length > 1 ? 's' : ''} (will be skipped)`
                    )}
                  </span>
                )}
              </div>

              {preview.rows.length > 0 && (
                <div className="border border-slate-200 dark:border-slate-800 rounded-md overflow-hidden">
                  <div className="max-h-44 overflow-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead className="bg-slate-50 dark:bg-slate-800/80 text-slate-600 dark:text-slate-300 sticky top-0">
                        <tr>
                          <th className="py-1.5 px-2.5 font-medium">IP</th>
                          <th className="py-1.5 px-2.5 font-medium">BMC-IP</th>
                          <th className="py-1.5 px-2.5 font-medium">{tr('Bezeichnung', 'Label')}</th>
                          <th className="py-1.5 px-2.5 font-medium">Port</th>
                          <th className="py-1.5 px-2.5 font-medium">User</th>
                          <th className="py-1.5 px-2.5 font-medium">{tr('Notiz', 'Note')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {preview.rows.slice(0, 50).map((row) => (
                          <tr key={`${row.lineNumber}-${row.ipAddress}-${row.port}`}>
                            <td className="py-1.5 px-2.5 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {row.ipAddress}
                            </td>
                            <td className="py-1.5 px-2.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {row.bmcIpAddress || '—'}
                            </td>
                            <td className="py-1.5 px-2.5 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                              {row.label}
                            </td>
                            <td className="py-1.5 px-2.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {row.port}
                            </td>
                            <td className="py-1.5 px-2.5 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {row.sshUser}
                            </td>
                            <td className="py-1.5 px-2.5 text-slate-500 dark:text-slate-400 max-w-[180px] truncate">
                              {row.notes || '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {preview.rows.length > 50 && (
                    <div className="px-2.5 py-1.5 text-[11px] text-slate-500 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/50 border-t border-slate-200 dark:border-slate-800">
                      {tr(
                        `Vorschau zeigt die ersten 50 von ${preview.rows.length} Einträgen.`,
                        `Preview shows the first 50 of ${preview.rows.length} entries.`
                      )}
                    </div>
                  )}
                </div>
              )}

              {preview.errors.length > 0 && (
                <div className="p-3 rounded-md bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/60 space-y-1 max-h-32 overflow-y-auto">
                  {preview.errors.slice(0, 15).map((err) => (
                    <p key={err.lineNumber} className="text-[11px] text-amber-900 dark:text-amber-300 font-mono">
                      {tr(`Zeile ${err.lineNumber}:`, `Line ${err.lineNumber}:`)} {err.reason}
                    </p>
                  ))}
                  {preview.errors.length > 15 && (
                    <p className="text-[11px] text-amber-800 dark:text-amber-400">
                      {tr(
                        `… und ${preview.errors.length - 15} weitere Fehler.`,
                        `… and ${preview.errors.length - 15} more errors.`
                      )}
                    </p>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Optional Categories */}
          {selectableCategories.length > 0 && (
            <div className="space-y-2">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {tr('Kategorien für alle importierten Server (optional)', 'Categories for all imported servers (optional)')}
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                {selectableCategories.map((cat) => {
                  const active = selectedCategories.some((c) => c.toLowerCase() === cat.toLowerCase());
                  return (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => toggleCategory(cat)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
                        active
                          ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-800 dark:text-blue-300 border-blue-300 dark:border-blue-700/80'
                          : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-600'
                      }`}
                    >
                      {active && <Check className="w-3 h-3 text-blue-700 dark:text-blue-400 shrink-0" />}
                      <span>{cat}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Options */}
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={skipDuplicates}
                onChange={(e) => setSkipDuplicates(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700 text-blue-700 dark:text-blue-400 focus:ring-blue-600"
              />
              <span>
                {tr('Duplikate (gleiche IP + Port) überspringen', 'Skip duplicates (same IP + port)')}
              </span>
            </label>

            <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={pingEnabled}
                onChange={(e) => setPingEnabled(e.target.checked)}
                className="rounded border-slate-300 dark:border-slate-700 text-blue-700 dark:text-blue-400 focus:ring-blue-600"
              />
              <span>
                {tr('Auto-Ping für importierte IPs aktivieren', 'Enable auto-ping for imported IPs')}
              </span>
            </label>

            {canShare && (
              <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={shareAll}
                  onChange={(e) => setShareAll(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-700 text-blue-700 dark:text-blue-400 focus:ring-blue-600"
                />
                <span>
                  {tr('Direkt mit allen Benutzern teilen', 'Share immediately with all users')}
                </span>
              </label>
            )}
          </div>

          {/* Footer */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={onClose}
              disabled={importing}
              className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-md transition-colors cursor-pointer"
            >
              {tr('Abbrechen', 'Cancel')}
            </button>
            <button
              type="submit"
              disabled={importing || !preview || preview.rows.length === 0}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              {importing
                ? tr('Importiert...', 'Importing...')
                : tr(
                    `${preview?.rows.length ?? 0} Server importieren`,
                    `Import ${preview?.rows.length ?? 0} Servers`
                  )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
