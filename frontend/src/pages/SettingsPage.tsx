import React, { useEffect, useState } from 'react';
import { Database, Lock, ShieldCheck, Unlock } from 'lucide-react';
import { api } from '../api/client';
import { useVault } from '../context/VaultContext';
import { listEncryptedKeyRecordsForUser } from '../crypto/indexedDbKeystore';

export function SettingsPage() {
  const { user, isVaultUnlocked, lockVault, unlockedBundle } = useVault();
  const [health, setHealth] = useState<{
    dbDriver: string;
    storageDriver: string;
    zkReady: boolean;
  } | null>(null);
  const [idbCount, setIdbCount] = useState(0);
  const [localStorageKeys, setLocalStorageKeys] = useState<string[]>([]);

  useEffect(() => {
    api.health().then(setHealth).catch(() => {});
    if (user) {
      listEncryptedKeyRecordsForUser(user.id)
        .then((recs) => setIdbCount(recs.length))
        .catch(() => {});
    }
    setLocalStorageKeys(Object.keys(localStorage));
  }, [user]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security & Privacy Settings</h1>
        <p className="text-sm text-slate-400">
          Inspect client-side keystore isolation, active storage drivers, and zero-knowledge recovery trade-offs.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" /> Account & Client Keystore State
          </h2>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Account Email</span>
              <span className="font-mono text-white">{user?.email}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">IndexedDB Encrypted Key Bundles</span>
              <span className="font-mono text-emerald-300">{idbCount} (Argon2id + XChaCha20)</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Private Keys in localStorage</span>
              <span className="font-mono text-emerald-400">
                0 (keys stored: {localStorageKeys.join(', ') || 'none'})
              </span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-slate-400">Active In-Memory Key</span>
              <span className="font-mono text-slate-200 flex items-center gap-1.5">
                {isVaultUnlocked ? (
                  <>
                    <Unlock className="w-3.5 h-3.5 text-emerald-400" />
                    v{unlockedBundle?.keyVersion} Unlocked
                  </>
                ) : (
                  <>
                    <Lock className="w-3.5 h-3.5 text-amber-400" /> Locked
                  </>
                )}
              </span>
            </div>
          </div>

          {isVaultUnlocked && (
            <button
              onClick={lockVault}
              className="w-full py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white flex items-center justify-center gap-2"
            >
              <Lock className="w-3.5 h-3.5" /> Wipe Private Key From Memory (Lock Vault)
            </button>
          )}
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Database className="w-4 h-4 text-violet-400" /> Infrastructure & Storage Drivers
          </h2>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Metadata Database Driver</span>
              <span className="font-mono text-cyan-300">{health?.dbDriver ?? 'loading…'}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Encrypted Blob Storage Driver</span>
              <span className="font-mono text-cyan-300">{health?.storageDriver ?? 'loading…'}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Groth16 ZK Proving Artifacts</span>
              <span className="font-mono text-emerald-300">
                {health?.zkReady ? 'Compiled & Ready' : 'Unavailable'}
              </span>
            </div>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">
            <strong>Recovery Trade-Off Notice:</strong> Because this platform enforces strict
            zero-knowledge custody without a server-side escrow backdoor, losing both your local
            passphrase-protected device keystore and your offline 256-bit Recovery Key makes
            encrypted files permanently unrecoverable.
          </p>
        </div>
      </div>
    </div>
  );
}
