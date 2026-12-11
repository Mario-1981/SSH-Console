import React from 'react';
import {
  LayoutDashboard,
  Terminal,
  Server,
  KeyRound,
  History,
  SlidersHorizontal,
  Users,
  ShieldCheck,
  LogOut,
  Lock,
  X,
  Activity,
  FileKey2,
  Database,
} from 'lucide-react';
import { useI18n } from '../i18n';
import { PWAInstallButton } from './PWAInstallButton';
import type { ActiveTab, User } from '../types';

interface SidebarProps {
  instanceName: string;
  user: User;
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  onLogout: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  activeJobsCount?: number;
}

interface NavItem {
  id: ActiveTab;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export function Sidebar({
  instanceName,
  user,
  activeTab,
  onSelectTab,
  onLogout,
  mobileOpen,
  onCloseMobile,
  activeJobsCount = 0,
}: SidebarProps) {
  const { tr } = useI18n();

  const isAdmin = user.role === 'admin';
  const canUseShell = isAdmin || user.permissions?.useSshShell !== false;
  const canViewLogs = isAdmin || user.permissions?.viewOwnLogs !== false;
  const canExecuteCommands = isAdmin || user.permissions?.executeCommands !== false;

  const workspaceItems: NavItem[] = [
    { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
    ...(canUseShell ? [{ id: 'shell' as ActiveTab, label: 'SSH-Shell', icon: Terminal }] : []),
    ...(canExecuteCommands || activeJobsCount > 0
      ? [{ id: 'jobs' as ActiveTab, label: tr('Hintergrundprozesse', 'Background Jobs'), icon: Activity }]
      : []),
    { id: 'admin-commands', label: tr('SSH-Befehle', 'SSH Commands'), icon: SlidersHorizontal },
    { id: 'servers', label: tr('Meine Server (IPs)', 'My Servers (IPs)'), icon: Server },
    { id: 'certificates', label: tr('SSH-Zertifikate', 'SSH Certificates'), icon: KeyRound },
    ...(canViewLogs
      ? [{ id: 'logs' as ActiveTab, label: tr('Ausführungsprotokoll', 'Execution Log'), icon: History }]
      : []),
  ];

  const adminItems: NavItem[] = [
    { id: 'admin-users', label: tr('Benutzer & Gruppen', 'Users & Groups'), icon: Users },
    { id: 'admin-ca', label: tr('CA-Zertifikate', 'CA Certificates'), icon: FileKey2 },
    { id: 'admin-auth', label: tr('Authentifizierung & SSO', 'Auth & SSO'), icon: ShieldCheck },
    { id: 'admin-database', label: tr('Datenbank & Backup', 'Database & Backup'), icon: Database },
  ];

  const setupLocked = Boolean(user.mustSetupTwoFactor || user.mustSetupPasskey);

  function handleNav(tab: ActiveTab) {
    if (setupLocked && tab !== 'account' && tab !== 'admin-auth') {
      onSelectTab('account');
      onCloseMobile();
      return;
    }
    onSelectTab(tab);
    onCloseMobile();
  }

  const content = (
    <div className="flex flex-col h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 w-[272px] sm:w-[256px] pt-safe">
      <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800 shrink-0">
        <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100 truncate">
          {instanceName}
        </span>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden min-w-[40px] min-h-[40px] -mr-2 flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-md cursor-pointer"
          aria-label={tr('Navigation schließen', 'Close navigation')}
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 min-h-0 overflow-y-auto px-3 py-4 space-y-6">
        <div>
          <p className="px-2.5 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
            {tr('Arbeitsbereich', 'Workspace')}
          </p>
          <ul className="space-y-0.5">
            {workspaceItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    disabled={setupLocked}
                    onClick={() => handleNav(item.id)}
                    className={`w-full flex items-center gap-2.5 px-2.5 py-2.5 lg:py-2 min-h-[44px] lg:min-h-0 text-sm rounded-md transition-colors whitespace-nowrap ${
                      setupLocked
                        ? 'text-slate-400 dark:text-slate-600 cursor-not-allowed'
                        : isActive
                          ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-800 dark:text-blue-300 font-medium cursor-pointer'
                          : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer'
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 shrink-0 ${
                        setupLocked
                          ? 'text-slate-300 dark:text-slate-700'
                          : isActive
                            ? 'text-blue-700 dark:text-blue-400'
                            : 'text-slate-500 dark:text-slate-400'
                      }`}
                    />
                    <span className="truncate flex-1 text-left">{item.label}</span>
                    {item.id === 'jobs' && activeJobsCount > 0 && !setupLocked && (
                      <span className="px-1.5 py-0.5 text-[10px] font-mono font-semibold tabular-nums rounded bg-blue-600 text-white shrink-0">
                        {activeJobsCount}
                      </span>
                    )}
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {user.role === 'admin' && (
          <div>
            <p className="px-2.5 mb-2 text-xs font-medium text-slate-500 dark:text-slate-400">Administration</p>
            <ul className="space-y-0.5">
              {adminItems.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => handleNav(item.id)}
                      className={`w-full flex items-center gap-2.5 px-2.5 py-2.5 lg:py-2 min-h-[44px] lg:min-h-0 text-sm rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                        isActive
                          ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-800 dark:text-blue-300 font-medium'
                          : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      <Icon
                        className={`w-4 h-4 shrink-0 ${
                          isActive
                            ? 'text-blue-700 dark:text-blue-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      />
                      <span className="truncate">{item.label}</span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      </nav>

      <div className="px-4 pt-4 pb-[calc(1.25rem+env(safe-area-inset-bottom,0px))] border-t border-slate-200 dark:border-slate-800 shrink-0 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">{user.displayName}</p>
            <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
              <span className="font-mono">{user.username}</span> ·{' '}
              {user.groupName || (user.role === 'admin' ? 'Administratoren' : tr('Benutzer', 'User'))}
            </p>
          </div>
          <button
            type="button"
            onClick={onLogout}
            title={tr('Abmelden', 'Sign out')}
            aria-label={tr('Abmelden', 'Sign out')}
            className="min-w-[40px] min-h-[40px] flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors cursor-pointer shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
        <button
          type="button"
          onClick={() => handleNav('account')}
          className={`w-full flex items-center justify-center gap-2 px-3 py-2 min-h-[40px] text-xs font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
            setupLocked
              ? 'bg-amber-50 dark:bg-amber-950/50 border-amber-300 dark:border-amber-800 text-amber-900 dark:text-amber-200'
              : activeTab === 'account'
                ? 'bg-blue-50 dark:bg-blue-950/60 border-blue-200 dark:border-blue-800 text-blue-800 dark:text-blue-300'
                : 'bg-white dark:bg-slate-800 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 hover:text-slate-900 dark:hover:text-slate-100'
          }`}
        >
          <Lock className="w-3.5 h-3.5 shrink-0" />
          {setupLocked
            ? tr('Sicherheit einrichten!', 'Complete Security Setup!')
            : tr('Konto & Sicherheit', 'Account & Security')}
        </button>
        <PWAInstallButton variant="sidebar" />
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0 sticky top-0 h-dvh self-start">{content}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/40 dark:bg-black/70"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-50 h-full">{content}</aside>
        </div>
      )}
    </>
  );
}
