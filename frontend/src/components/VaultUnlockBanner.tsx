import React, { useState } from 'react';
import { KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { useVault } from '../context/VaultContext';

export function VaultUnlockBanner() {
  const { isVaultUnlocked, hasLocalEncryptedKey, unlockVault, recoverWithKey, user } = useVault();
  const [passphrase, setPassphrase] = useState('');
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState('');
  const [newPassphrase, setNewPassphrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (isVaultUnlocked) return null;

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await unlockVault(passphrase);
      setPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unlock keystore');
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await recoverWithKey(recoveryKey, newPassphrase);
      setRecoveryKey('');
      setNewPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-xl border border-amber-500/35 bg-amber-500/5 p-4 lg:p-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="p-2.5 rounded-lg bg-amber-500/15 text-amber-300 shrink-0">
            <Lock className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-white">
              Client ML-KEM-768 Keystore is Locked
            </h3>
            <p className="text-xs text-slate-300 mt-0.5">
              {hasLocalEncryptedKey
                ? 'Private keys are stored encrypted in browser IndexedDB using Argon2id + XChaCha20-Poly1305. Unlock in memory to encrypt, decrypt, or generate ZK proofs.'
                : `No local keystore detected on this browser for ${user?.email}. Restore your ML-KEM-768 identity using your 256-bit Recovery Key.`}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            setRecoveryMode(!recoveryMode);
            setError(null);
          }}
          className="text-xs font-medium text-cyan-300 hover:text-cyan-200 underline shrink-0 self-start md:self-center"
        >
          {recoveryMode ? 'Back to Passphrase Unlock' : 'Restore via Recovery Key'}
        </button>
      </div>

      {error && (
        <div className="mt-3 text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
          {error}
        </div>
      )}

      {!recoveryMode && hasLocalEncryptedKey ? (
        <form onSubmit={handleUnlock} className="mt-4 flex flex-col sm:flex-row gap-2.5">
          <input
            type="password"
            required
            placeholder="Enter Vault Passphrase to unlock ML-KEM-768 private key..."
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            className="flex-1 px-3.5 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-midnight-950 font-semibold text-sm flex items-center justify-center gap-2 disabled:opacity-60 transition"
          >
            <KeyRound className="w-4 h-4" />
            {busy ? 'Deriving Argon2id KEK...' : 'Unlock Keystore'}
          </button>
        </form>
      ) : (
        <form onSubmit={handleRecover} className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-2.5">
          <input
            type="text"
            required
            placeholder="PQZK-REC-..."
            value={recoveryKey}
            onChange={(e) => setRecoveryKey(e.target.value)}
            className="px-3.5 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <input
            type="password"
            required
            minLength={8}
            placeholder="New local Vault Passphrase (min 8 chars)"
            value={newPassphrase}
            onChange={(e) => setNewPassphrase(e.target.value)}
            className="px-3.5 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 rounded-lg bg-violet-500 hover:bg-violet-400 text-white font-semibold text-sm flex items-center justify-center gap-2 disabled:opacity-60 transition"
          >
            <ShieldCheck className="w-4 h-4" />
            {busy ? 'Opening Capsule...' : 'Recover & Unlock'}
          </button>
        </form>
      )}
    </div>
  );
}
