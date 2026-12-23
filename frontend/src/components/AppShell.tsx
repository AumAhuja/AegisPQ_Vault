import React, { useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  FileLock2,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Unlock,
  X,
} from 'lucide-react';
import { useVault } from '../context/VaultContext';
import { AegisLogo } from './AegisLogo';
import { LiveQuantumBackdrop } from './LiveQuantumBackdrop';
import { VaultUnlockBanner } from './VaultUnlockBanner';

const NAV_ITEMS = [
  { to: '/app/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/app/vault', label: 'My Vault', icon: FileLock2 },
  { to: '/app/security', label: 'Security Center', icon: ShieldCheck },
  { to: '/app/zkp', label: 'ZK Verification', icon: Sparkles },
  { to: '/app/keys', label: 'Key Management', icon: KeyRound },
  { to: '/app/audit', label: 'Activity Logs', icon: Activity },
  { to: '/app/settings', label: 'Settings', icon: Settings },
];

export function AppShell() {
  const { user, isVaultUnlocked, unlockedBundle, lockVault, logout } = useVault();
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate('/auth');
  };

  return (
    <div className="relative min-h-screen flex text-slate-100">
      <LiveQuantumBackdrop />
      {/* Desktop Sidebar */}
      <aside className="relative z-10 hidden lg:flex lg:w-56 lg:flex-col border-r border-white/[0.08] bg-[#0a0616]/80 backdrop-blur-xl">
        <div className="h-16 px-5 flex items-center gap-3 border-b border-white/[0.08]">
          <Link to="/" className="flex items-center gap-2.5 group">
            <AegisLogo className="w-8 h-8" />
            <div>
              <div className="text-sm font-semibold tracking-tight text-white">AegisPQ</div>
            </div>
          </Link>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-colors ${
                    isActive
                      ? 'aegis-nav-active border'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-white/[0.04] border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-white/[0.08] space-y-3">
          <div className="rounded-xl bg-midnight-950/85 border border-white/10 p-3">
            <div className="flex items-center justify-between text-xs mb-1">
              <span className="inline-flex items-center gap-1.5 text-slate-200"><ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />Security Status</span>
              {isVaultUnlocked ? (
                <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                  <Unlock className="w-3 h-3" /> Unlocked
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-amber-400 font-medium">
                  <Lock className="w-3 h-3" /> Locked
                </span>
              )}
            </div>
            {unlockedBundle ? (
              <div className="text-[11px] font-mono text-slate-400 truncate">
                v{unlockedBundle.keyVersion} • {unlockedBundle.keyFingerprint.slice(0, 22)}…
              </div>
            ) : (
              <div className="text-[11px] text-slate-500">Keys encrypted at rest (IDB)</div>
            )}
          </div>

          <div className="flex items-center justify-between gap-2">
            {isVaultUnlocked && (
              <button
                onClick={lockVault}
                className="flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-white/[0.06] hover:bg-white/[0.1] text-slate-200 border border-white/10 transition"
              >
                <Lock className="w-3.5 h-3.5" /> Lock Keys
              </button>
            )}
            <button
              onClick={handleLogout}
              className="flex-1 flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 border border-rose-500/25 transition"
            >
              <LogOut className="w-3.5 h-3.5" /> Sign Out
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/75" onClick={() => setMobileOpen(false)} />
          <div className="relative w-72 max-w-[85vw] bg-midnight-900 border-r border-white/10 flex flex-col z-10">
            <div className="h-16 px-4 flex items-center justify-between border-b border-white/10">
              <div className="flex items-center gap-2">
                <AegisLogo className="w-7 h-7" />
                <span className="font-semibold text-white">AegisPQ</span>
              </div>
              <button onClick={() => setMobileOpen(false)} className="p-1 text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium ${
                        isActive
                          ? 'aegis-nav-active border'
                          : 'text-slate-400 hover:text-white'
                      }`
                    }
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </nav>
            <div className="p-4 border-t border-white/10">
              <button
                onClick={handleLogout}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-xl text-xs font-medium bg-rose-500/10 text-rose-300 border border-rose-500/25"
              >
                <LogOut className="w-4 h-4" /> Sign Out
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="relative z-10 flex-1 flex flex-col min-w-0">
        <header className="h-16 px-4 lg:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-white/10 text-slate-300 hover:text-white"
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            
          </div>

          <div className="flex items-center gap-3">
            {!isVaultUnlocked && (
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs bg-amber-500/10 border border-amber-500/30 text-amber-300">
                <ShieldAlert className="w-3.5 h-3.5" /> Vault Locked
              </span>
            )}
            <div className="hidden sm:block text-right">
              <div className="text-xs font-medium text-white">{user?.displayName}</div>
              <div className="text-[11px] text-slate-400">{user?.email}</div>
            </div>
            <div className="w-9 h-9 rounded-full bg-gradient-to-br from-violetaccent-300 to-violetaccent-600 flex items-center justify-center text-sm font-semibold text-white">
              {user?.displayName?.charAt(0).toUpperCase()}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-7xl w-full mx-auto space-y-6">
          <VaultUnlockBanner />
          <Outlet />
        </main>
      </div>
    </div>
  );
}
