import React, { forwardRef, useEffect, useImperativeHandle, useMemo, useState } from 'react';
import {
  ArrowRight,
  ArrowUp,
  ArrowDown,
  Plus,
  Trash2,
  Route,
  Server,
  PenLine,
  Ban,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type { JumpHost, UserServer } from '../types';
import { SearchableSelect } from './SearchableSelect';

export const MAX_JUMP_HOSTS = 10;

export function hasJumpHosts(srv?: Pick<UserServer, 'jumpHosts'> | null): boolean {
  return Boolean(srv && Array.isArray(srv.jumpHosts) && srv.jumpHosts.length > 0);
}

export function formatJumpHostEndpoint(hop: JumpHost): string {
  const ip = hop.ipAddress.includes(':') ? `[${hop.ipAddress}]` : hop.ipAddress;
  const userPrefix = hop.sshUser?.trim() ? `${hop.sshUser.trim()}@` : '';
  const portSuffix = hop.port && hop.port !== 22 ? `:${hop.port}` : '';
  return `${userPrefix}${ip}${portSuffix}`;
}

export function formatJumpChainCompact(jumpHosts?: JumpHost[] | null): string {
  if (!Array.isArray(jumpHosts) || jumpHosts.length === 0) return '';
  return jumpHosts
    .map((hop) => hop.label?.trim() || formatJumpHostEndpoint(hop))
    .join(' → ');
}

export function formatJumpChainFull(jumpHosts?: JumpHost[] | null): string {
  if (!Array.isArray(jumpHosts) || jumpHosts.length === 0) return '';
  return jumpHosts
    .map((hop, idx) => {
      const endpoint = formatJumpHostEndpoint(hop);
      return hop.label?.trim()
        ? `#${idx + 1} ${hop.label.trim()} (${endpoint})`
        : `#${idx + 1} ${endpoint}`;
    })
    .join(' → ');
}

export interface JumpHostCommitResult {
  ok: boolean;
  jumpHosts: JumpHost[];
  error?: string;
}

export interface JumpHostChainEditorHandle {
  commitPendingHop: () => JumpHostCommitResult;
  resetDraft: () => void;
}

interface JumpHostChainEditorProps {
  value: JumpHost[];
  onChange: (next: JumpHost[]) => void;
  savedServers: UserServer[];
  excludeServerId?: string | null;
  defaultSshUser?: string;
  disabled?: boolean;
  compact?: boolean;
  showPingNotice?: boolean;
}

export const JumpHostChainEditor = forwardRef<JumpHostChainEditorHandle, JumpHostChainEditorProps>(
  function JumpHostChainEditor(
    {
      value,
      onChange,
      savedServers,
      excludeServerId = null,
      defaultSshUser = 'root',
      disabled = false,
      compact = false,
      showPingNotice = true,
    },
    ref
  ) {
    const { tr } = useI18n();
    const selectableServers = useMemo(
      () => savedServers.filter((s) => s.id !== excludeServerId),
      [savedServers, excludeServerId]
    );

    const [addMode, setAddMode] = useState<'saved' | 'manual'>(
      selectableServers.length > 0 ? 'saved' : 'manual'
    );
    const [selectedServerId, setSelectedServerId] = useState<string>('');
    const [manualIp, setManualIp] = useState('');
    const [manualPort, setManualPort] = useState('22');
    const [manualUser, setManualUser] = useState(defaultSshUser || 'root');
    const [manualLabel, setManualLabel] = useState('');
    const [inlineError, setInlineError] = useState<string | null>(null);

    const atLimit = value.length >= MAX_JUMP_HOSTS;

    // If no other saved servers are selectable (e.g., editing the only saved server), switch to manual mode.
    useEffect(() => {
      if (selectableServers.length === 0 && addMode === 'saved') {
        setAddMode('manual');
        setSelectedServerId('');
      }
    }, [selectableServers.length, addMode]);

    // Reset draft inputs when switching the target server being edited.
    useEffect(() => {
      setSelectedServerId('');
      setManualIp('');
      setManualPort('22');
      setManualUser(defaultSshUser || 'root');
      setManualLabel('');
      setInlineError(null);
    }, [excludeServerId]);

    function buildManualHop(): { ok: true; hop: JumpHost } | { ok: false; error: string } {
      const ip = manualIp.trim();
      const user = (manualUser.trim() || defaultSshUser || 'root').trim();
      const portNum = Number(manualPort);
      const label = manualLabel.trim();

      if (!ip) {
        return {
          ok: false,
          error: tr('Bitte eine IP-Adresse für den Jumphost eingeben.', 'Please enter an IP address for the jump host.'),
        };
      }
      if (/\s|[,@;/\\]/.test(ip) || ip.startsWith('-')) {
        return {
          ok: false,
          error: tr('Ungültige Jumphost-IP-Adresse.', 'Invalid jump host IP address.'),
        };
      }
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
        return {
          ok: false,
          error: tr('Port muss zwischen 1 und 65535 liegen.', 'Port must be between 1 and 65535.'),
        };
      }
      if (!/^[a-zA-Z0-9._-]+$/.test(user)) {
        return {
          ok: false,
          error: tr(
            'SSH-Benutzer darf nur Buchstaben, Ziffern, Punkt, Unterstrich und Bindestrich enthalten.',
            'SSH user may only contain letters, digits, dot, underscore, and hyphen.'
          ),
        };
      }

      return {
        ok: true,
        hop: {
          ipAddress: ip,
          port: portNum,
          sshUser: user,
          ...(label ? { label } : {}),
        },
      };
    }

    function clearDraftInputs() {
      setSelectedServerId('');
      setManualIp('');
      setManualPort('22');
      setManualUser(defaultSshUser || 'root');
      setManualLabel('');
      setInlineError(null);
    }

    useImperativeHandle(
      ref,
      () => ({
        resetDraft() {
          clearDraftInputs();
        },
        commitPendingHop(): JumpHostCommitResult {
          if (disabled || atLimit) {
            return { ok: true, jumpHosts: value };
          }
          if (addMode === 'saved' && selectedServerId) {
            const srv = selectableServers.find((s) => s.id === selectedServerId);
            if (srv) {
              const nextHop: JumpHost = {
                ipAddress: srv.ipAddress,
                port: Number(srv.port) || 22,
                sshUser: srv.sshUser || defaultSshUser || 'root',
                label: srv.label || undefined,
                serverId: srv.id,
              };
              const nextList = [...value, nextHop];
              onChange(nextList);
              setSelectedServerId('');
              setInlineError(null);
              return { ok: true, jumpHosts: nextList };
            }
          }
          if (addMode === 'manual' && manualIp.trim()) {
            const res = buildManualHop();
            if (!res.ok) {
              setInlineError(res.error);
              return { ok: false, jumpHosts: value, error: res.error };
            }
            const nextList = [...value, res.hop];
            onChange(nextList);
            setManualIp('');
            setManualPort('22');
            setManualLabel('');
            setInlineError(null);
            return { ok: true, jumpHosts: nextList };
          }
          return { ok: true, jumpHosts: value };
        },
      }),
      [
        disabled,
        atLimit,
        value,
        addMode,
        selectedServerId,
        selectableServers,
        defaultSshUser,
        manualIp,
        manualPort,
        manualUser,
        manualLabel,
        onChange,
      ]
    );

    function handleAddSaved() {
      setInlineError(null);
      if (disabled || atLimit) return;
      const srv = selectableServers.find((s) => s.id === selectedServerId);
      if (!srv) {
        setInlineError(
          tr('Bitte wählen Sie zuerst einen Jumphost aus der Liste aus.', 'Please select a jump host from the list first.')
        );
        return;
      }
      const nextHop: JumpHost = {
        ipAddress: srv.ipAddress,
        port: Number(srv.port) || 22,
        sshUser: srv.sshUser || defaultSshUser || 'root',
        label: srv.label || undefined,
        serverId: srv.id,
      };
      onChange([...value, nextHop]);
      setSelectedServerId('');
    }

    function handleAddManual() {
      setInlineError(null);
      if (disabled || atLimit) return;
      const res = buildManualHop();
      if (!res.ok) {
        setInlineError(res.error);
        return;
      }
      onChange([...value, res.hop]);
      setManualIp('');
      setManualPort('22');
      setManualLabel('');
    }

    function handleMove(index: number, delta: -1 | 1) {
      if (disabled) return;
      const target = index + delta;
      if (target < 0 || target >= value.length) return;
      const copy = [...value];
      const [moved] = copy.splice(index, 1);
      copy.splice(target, 0, moved);
      onChange(copy);
    }

    function handleRemove(index: number) {
      if (disabled) return;
      onChange(value.filter((_, i) => i !== index));
    }

    function handleClearAll() {
      if (disabled) return;
      onChange([]);
      setInlineError(null);
    }

  return (
    <div
      className={`border border-slate-200 dark:border-slate-800 rounded-md bg-slate-50/70 dark:bg-slate-950/40 ${
        compact ? 'p-3 space-y-2.5' : 'p-4 space-y-3'
      }`}
    >
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <div className="flex items-center gap-1.5">
          <Route className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
          <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            {tr('Jumphost-Kette (SSH ProxyJump)', 'Jump Host Chain (SSH ProxyJump)')}
          </span>
          <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
            ({value.length}/{MAX_JUMP_HOSTS})
          </span>
        </div>
        {value.length > 0 && !disabled && (
          <button
            type="button"
            onClick={handleClearAll}
            className="text-[11px] font-medium text-slate-500 dark:text-slate-400 hover:text-red-700 dark:hover:text-red-400 cursor-pointer"
          >
            {tr('Alle entfernen', 'Clear all')}
          </button>
        )}
      </div>

      <p className="text-[11px] text-slate-500 dark:text-slate-400">
        {tr(
          'Optional: Ein oder mehrere Jumphosts hintereinander konfigurieren. Die Verbindung läuft der Reihe nach über Hop 1 → Hop 2 → … → Zielserver (derselbe SSH-Key / dasselbe Zertifikat wird für alle Hops verwendet).',
          'Optional: Configure one or more chained jump hosts. Connections traverse Hop 1 → Hop 2 → … → Target in order (using the same SSH key/certificate across all hops).'
        )}
      </p>

      {/* Active Hop Chain */}
      {value.length > 0 && (
        <div className="space-y-1.5">
          {/* Visual route summary */}
          <div className="flex flex-wrap items-center gap-1.5 px-2.5 py-1.5 rounded bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-300">
            <span className="font-medium text-slate-500 dark:text-slate-400">
              {tr('Route:', 'Route:')}
            </span>
            {value.map((hop, idx) => (
              <React.Fragment key={`${hop.ipAddress}-${hop.port}-${idx}`}>
                <span className="font-mono text-blue-800 dark:text-blue-300 font-medium">
                  {hop.label?.trim() ? `${hop.label.trim()} (${hop.ipAddress})` : formatJumpHostEndpoint(hop)}
                </span>
                <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
              </React.Fragment>
            ))}
            <span className="font-medium text-slate-900 dark:text-slate-100">
              {tr('Zielserver', 'Target')}
            </span>
          </div>

          {/* Ordered editable rows */}
          <div className="divide-y divide-slate-200 dark:divide-slate-800 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-hidden">
            {value.map((hop, idx) => (
              <div
                key={`${hop.ipAddress}-${hop.port}-${hop.sshUser}-${idx}`}
                className="flex items-center justify-between gap-2 px-2.5 py-2 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="inline-flex items-center justify-center w-5 h-5 rounded bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-800/70 text-[10px] font-mono font-semibold text-blue-800 dark:text-blue-300 shrink-0">
                    {idx + 1}
                  </span>
                  <div className="min-w-0">
                    {hop.label && (
                      <span className="font-medium text-slate-900 dark:text-slate-100 mr-1.5">
                        {hop.label}
                      </span>
                    )}
                    <span className="font-mono text-slate-600 dark:text-slate-300">
                      {hop.sshUser}@{hop.ipAddress}:{hop.port}
                    </span>
                  </div>
                </div>
                {!disabled && (
                  <div className="flex items-center gap-0.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleMove(idx, -1)}
                      disabled={idx === 0}
                      title={tr('Nach oben', 'Move up')}
                      aria-label={tr('Hop nach oben verschieben', 'Move hop up')}
                      className="p-1 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30 disabled:cursor-not-allowed rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleMove(idx, 1)}
                      disabled={idx === value.length - 1}
                      title={tr('Nach unten', 'Move down')}
                      aria-label={tr('Hop nach unten verschieben', 'Move hop down')}
                      className="p-1 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 disabled:opacity-30 disabled:cursor-not-allowed rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleRemove(idx)}
                      title={tr('Hop entfernen', 'Remove hop')}
                      aria-label={tr('Hop entfernen', 'Remove hop')}
                      className="p-1 text-slate-500 dark:text-slate-400 hover:text-red-700 dark:hover:text-red-400 rounded hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>

          {showPingNotice && (
            <div className="flex items-start gap-2 px-2.5 py-2 rounded bg-amber-50/80 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/60 text-[11px] text-amber-900 dark:text-amber-300">
              <Ban className="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-700 dark:text-amber-400" />
              <span>
                {tr(
                  'Clients, die über Jumphost erreicht werden, werden niemals angepingt. Die Ping-Überwachung ist für diesen Server dauerhaft deaktiviert und nicht aktivierbar.',
                  'Clients reached through a jump host are never pinged. Ping monitoring is permanently disabled and cannot be enabled for this server.'
                )}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Add Hop Controls */}
      {!disabled && !atLimit && (
        <div className="space-y-2.5 pt-1">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                setAddMode('saved');
                setInlineError(null);
              }}
              disabled={selectableServers.length === 0}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed ${
                addMode === 'saved'
                  ? 'bg-white dark:bg-slate-900 text-blue-800 dark:text-blue-300 border-blue-300 dark:border-blue-700'
                  : 'bg-transparent text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Server className="w-3.5 h-3.5" />
              {tr('Aus gespeicherten Servern', 'From saved servers')}
            </button>
            <button
              type="button"
              onClick={() => {
                setAddMode('manual');
                setInlineError(null);
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
                addMode === 'manual'
                  ? 'bg-white dark:bg-slate-900 text-blue-800 dark:text-blue-300 border-blue-300 dark:border-blue-700'
                  : 'bg-transparent text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <PenLine className="w-3.5 h-3.5" />
              {tr('Manuell eingeben', 'Enter manually')}
            </button>
          </div>

          {addMode === 'saved' ? (
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
              <div className="flex-1 min-w-0">
                <SearchableSelect
                  size="xs"
                  value={selectedServerId}
                  onChange={setSelectedServerId}
                  placeholder={tr('Gespeicherten Jumphost auswählen...', 'Select saved jump host...')}
                  searchPlaceholder={tr('Server oder IP suchen...', 'Search server or IP...')}
                  ariaLabel={tr('Gespeicherten Jumphost auswählen', 'Select saved jump host')}
                  options={selectableServers.map((s) => ({
                    value: s.id,
                    label: `${s.label} (${s.sshUser || 'root'}@${s.ipAddress}:${s.port})`,
                    searchText: `${s.label} ${s.ipAddress} ${s.sshUser} ${s.port} ${(s.categories ?? []).join(' ')}`,
                  }))}
                />
              </div>
              <button
                type="button"
                onClick={handleAddSaved}
                disabled={!selectedServerId}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                <Plus className="w-3.5 h-3.5" />
                {tr(`Hop #${value.length + 1} hinzufügen`, `Add Hop #${value.length + 1}`)}
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-2">
              <div className="sm:col-span-4">
                <input
                  type="text"
                  value={manualIp}
                  onChange={(e) => setManualIp(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleAddManual();
                    }
                  }}
                  placeholder={tr('Jumphost-IP (z. B. 10.0.0.1)', 'Jump host IP (e.g. 10.0.0.1)')}
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div className="sm:col-span-2">
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={manualPort}
                  onChange={(e) => setManualPort(e.target.value)}
                  placeholder="22"
                  aria-label={tr('Jumphost-Port', 'Jump host port')}
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div className="sm:col-span-3">
                <input
                  type="text"
                  value={manualUser}
                  onChange={(e) => setManualUser(e.target.value)}
                  placeholder={tr('SSH-Benutzer', 'SSH user')}
                  aria-label={tr('Jumphost SSH-Benutzer', 'Jump host SSH user')}
                  className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div className="sm:col-span-3">
                <input
                  type="text"
                  value={manualLabel}
                  onChange={(e) => setManualLabel(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') {
                      e.preventDefault();
                      handleAddManual();
                    }
                  }}
                  placeholder={tr('Name (optional)', 'Label (optional)')}
                  aria-label={tr('Jumphost-Bezeichnung', 'Jump host label')}
                  className="w-full px-2.5 py-1.5 text-xs bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div className="sm:col-span-12 flex justify-end">
                <button
                  type="button"
                  onClick={handleAddManual}
                  disabled={!manualIp.trim()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  {tr(`Hop #${value.length + 1} hinzufügen`, `Add Hop #${value.length + 1}`)}
                </button>
              </div>
            </div>
          )}

          {inlineError && (
            <p className="text-[11px] text-red-700 dark:text-red-400">{inlineError}</p>
          )}
        </div>
      )}

      {atLimit && (
        <p className="text-[11px] text-amber-700 dark:text-amber-400">
          {tr(
            `Maximale Anzahl von ${MAX_JUMP_HOSTS} Jumphosts in einer Kette erreicht.`,
            `Maximum of ${MAX_JUMP_HOSTS} jump hosts in a chain reached.`
          )}
        </p>
      )}
    </div>
  );
});

