import React, { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Lock,
} from 'lucide-react';
import type { RecoveryCapsule } from '@pqc/crypto-engine';
import { AegisLogo } from '../components/AegisLogo';
import { LiveQuantumBackdrop } from '../components/LiveQuantumBackdrop';
import { useVault } from '../context/VaultContext';

export function AuthPage() {
  const [searchParams] = useSearchParams();
  const initialMode = searchParams.get('mode') === 'register' ? 'register' : 'login';
  const [mode, setMode] = useState<'login' | 'register'>(initialMode);

  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [deviceName, setDeviceName] = useState('Primary Browser Workstation');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [recoverySetup, setRecoverySetup] = useState<{
    recoveryKey: string;
    recoveryCapsule: RecoveryCapsule;
  } | null>(null);
  const [copied, setCopied] = useState(false);

  const { registerAccount, loginAccount } = useVault();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === 'register') {
        const res = await registerAccount({
          email,
          displayName,
          password,
          vaultPassphrase: vaultPassphrase || password,
          deviceName,
        });
        setRecoverySetup(res);
      } else {
        await loginAccount({
          email,
          password,
          vaultPassphrase: vaultPassphrase || undefined,
        });
        navigate('/app/dashboard');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setBusy(false);
    }
  };

  const downloadRecoveryKit = () => {
    if (!recoverySetup) return;
    const blob = new Blob(
      [
        JSON.stringify(
          {
            product: 'AegisPQ Vault Recovery Kit',
            email,
            recoveryKey: recoverySetup.recoveryKey,
            recoveryCapsule: recoverySetup.recoveryCapsule,
            warning:
              'Keep recoveryKey strictly offline. Anyone holding both this key and the capsule can restore your ML-KEM-768 private keys.',
          },
          null,
          2
        ),
      ],
      { type: 'application/json' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegispq-recovery-kit-${email.replace(/[^a-z0-9]/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (recoverySetup) {
    return (
      <div className="relative min-h-screen flex items-center justify-center p-4">
        <LiveQuantumBackdrop />
        <div className="relative z-10 max-w-xl w-full glass-panel rounded-2xl p-6 sm:p-8 border border-violet-400/30 space-y-6">
          <div className="flex items-center gap-3">
            <div className="p-3 rounded-xl bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
              <CheckCircle2 className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">Post-Quantum Identity Enrolled</h1>
              <p className="text-xs text-slate-400">
                ML-KEM-768 private key encrypted with Argon2id in IndexedDB
              </p>
            </div>
          </div>

          <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-4 flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" />
            <div className="text-xs text-amber-100 leading-relaxed">
              <strong>Zero-Knowledge Recovery Warning:</strong> The server has zero backdoor access
              to your private keys. Save your 256-bit Recovery Key below—it will not be shown again.
            </div>
          </div>

          <div className="space-y-2">
            <label className="text-xs font-mono text-slate-400 uppercase">
              256-Bit Master Recovery Key
            </label>
            <div className="p-3.5 rounded-xl bg-midnight-950 border border-white/10 font-mono text-xs text-peachaccent-300 break-all select-all">
              {recoverySetup.recoveryKey}
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(recoverySetup.recoveryKey);
                  setCopied(true);
                  setTimeout(() => setCopied(false), 2000);
                }}
                className="px-3.5 py-2 rounded-full text-xs font-medium bg-white/10 hover:bg-white/15 text-slate-100 flex items-center gap-1.5"
              >
                <Copy className="w-3.5 h-3.5" />
                {copied ? 'Copied!' : 'Copy Recovery Key'}
              </button>
              <button
                type="button"
                onClick={downloadRecoveryKit}
                className="px-3.5 py-2 rounded-full text-xs font-medium bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/30 text-violet-200 flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" /> Download Recovery Kit (.json)
              </button>
            </div>
          </div>

          <button
            type="button"
            onClick={() => navigate('/app/dashboard')}
            className="w-full py-3 rounded-full aegis-gradient-btn text-white font-semibold text-sm flex items-center justify-center gap-2 transition"
          >
            Continue to Encrypted Vault <ArrowRight className="w-4 h-4" />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="relative min-h-screen flex items-center justify-center p-4">
      <LiveQuantumBackdrop />
      <div className="relative z-10 max-w-md w-full space-y-6">
        <Link to="/" className="flex items-center justify-center gap-3">
          <AegisLogo className="w-9 h-9" />
          <div>
            <div className="text-lg font-bold text-white">AegisPQ Vault</div>
            <div className="text-[11px] font-mono text-peachaccent-300">
              Zero-Knowledge Client Auth
            </div>
          </div>
        </Link>

        <div className="glass-panel rounded-2xl p-6 sm:p-8 shadow-2xl">
          <div className="grid grid-cols-2 gap-1 p-1 rounded-full bg-midnight-950 border border-white/10 mb-6">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`py-2 rounded-full text-xs font-semibold transition ${
                mode === 'login'
                  ? 'aegis-gradient-btn text-white'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`py-2 rounded-full text-xs font-semibold transition ${
                mode === 'register'
                  ? 'aegis-gradient-btn text-white'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Create PQ Identity
            </button>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Display Name
                </label>
                <input
                  type="text"
                  required
                  minLength={2}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Alice Quantum"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-midnight-950 border border-white/10 text-sm text-white focus:outline-none focus:border-violet-400"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Email Address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="alice@example.com"
                className="w-full px-3.5 py-2.5 rounded-xl bg-midnight-950 border border-white/10 text-sm text-white focus:outline-none focus:border-violet-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                Account Password (Argon2id Auth)
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 8 characters"
                className="w-full px-3.5 py-2.5 rounded-xl bg-midnight-950 border border-white/10 text-sm text-white focus:outline-none focus:border-violet-400"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                {mode === 'register'
                  ? 'Vault Passphrase (Protects Local ML-KEM Keystore)'
                  : 'Vault Passphrase (Optional — unlock local ML-KEM key)'}
              </label>
              <input
                type="password"
                required={mode === 'register'}
                minLength={8}
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                placeholder={
                  mode === 'register'
                    ? 'Encrypts private keys in IndexedDB'
                    : 'Leave blank to unlock later inside app'
                }
                className="w-full px-3.5 py-2.5 rounded-xl bg-midnight-950 border border-white/10 text-sm text-white focus:outline-none focus:border-violet-400"
              />
            </div>

            {mode === 'register' && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Enrolled Device Name
                </label>
                <input
                  type="text"
                  required
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-midnight-950 border border-white/10 text-sm text-white focus:outline-none focus:border-violet-400"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full py-3 rounded-full aegis-gradient-btn text-white font-semibold text-sm flex items-center justify-center gap-2 disabled:opacity-60 transition"
            >
              {mode === 'register' ? (
                <>
                  <KeyRound className="w-4 h-4" />
                  {busy ? 'Generating ML-KEM-768 Keys...' : 'Register & Generate Keys'}
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4" />
                  {busy ? 'Verifying Argon2id...' : 'Sign In'}
                </>
              )}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
