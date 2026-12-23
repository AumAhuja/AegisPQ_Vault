import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  FileLock2,
  HardDrive,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api, type AuditLogItem, type SecurityOverviewResponse } from '../api/client';
import { useVault } from '../context/VaultContext';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function DashboardPage() {
  const { isVaultUnlocked, unlockedBundle, devices } = useVault();
  const [overview, setOverview] = useState<SecurityOverviewResponse | null>(null);
  const [recentLogs, setRecentLogs] = useState<AuditLogItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.getSecurityOverview(), api.listAuditLogs()])
      .then(([ov, logsRes]) => {
        if (!active) return;
        setOverview(ov);
        setRecentLogs(logsRes.logs.slice(0, 6));
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load dashboard');
      });
    return () => {
      active = false;
    };
  }, []);

  const m = overview?.metrics;
  const quotaBytes = 512 * 1024 * 1024;
  const usedBytes = m?.totalEncryptedBytes ?? 0;
  const usedPct = Math.min(100, Math.round((usedBytes / quotaBytes) * 100));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security & Storage Dashboard</h1>
          <p className="text-sm text-slate-400">
            Live cryptographic telemetry across encrypted objects, ML-KEM envelopes, and Groth16 proofs.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Link
            to="/app/vault"
            className="aegis-gradient-btn px-4 py-2 rounded-full text-white font-semibold text-xs flex items-center gap-1.5 transition"
          >
            <FileLock2 className="w-4 h-4" /> Open Vault <ArrowRight className="w-3.5 h-3.5" />
          </Link>
          <Link
            to="/app/zkp"
            className="px-4 py-2 rounded-lg bg-midnight-850 hover:bg-midnight-800 border border-slate-700 text-slate-200 font-medium text-xs flex items-center gap-1.5 transition"
          >
            <Sparkles className="w-4 h-4 text-violet-400" /> Verify ZK Proof
          </Link>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Top Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Encrypted Files</span>
            <FileLock2 className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white">{m?.totalFiles ?? '—'}</div>
          <div className="text-xs text-slate-400 mt-1">
            +{m?.sharedWithMeFiles ?? 0} shared with you
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Encrypted Storage</span>
            <HardDrive className="w-4 h-4 text-violet-400" />
          </div>
          <div className="text-2xl font-bold text-white">{formatBytes(usedBytes)}</div>
          <div className="w-full h-1.5 bg-slate-800 rounded-full mt-2 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-violet-400"
              style={{ width: `${Math.max(usedPct, usedBytes > 0 ? 4 : 0)}%` }}
            />
          </div>
          <div className="text-[11px] text-slate-500 mt-1">{usedPct}% of 512 MB sandbox quota</div>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>ZK Proof Verified</span>
            <Sparkles className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-white">
            {m?.zkVerifiedFiles ?? 0} / {m?.totalFiles ?? 0}
          </div>
          <div className="text-xs text-emerald-400 mt-1">Groth16 BN128 Poseidon</div>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400 mb-2">
            <span>Key Management</span>
            <KeyRound className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-white">
            {m?.activeDevices ?? devices.length} Device{(m?.activeDevices ?? 1) === 1 ? '' : 's'}
          </div>
          <div className="text-xs text-slate-400 mt-1">
            ML-KEM v{unlockedBundle?.keyVersion ?? m?.currentMaxKeyVersion ?? 1} •{' '}
            {m?.totalKeyRotations ?? 0} rotations
          </div>
        </div>
      </div>

      {/* Security Status & Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" /> Active Cryptographic Posture
            </h2>
            <span
              className={`text-[11px] font-mono px-2 py-0.5 rounded-full border ${
                overview?.auditChain.valid
                  ? 'border-emerald-500/30 text-emerald-300 bg-emerald-500/10'
                  : 'border-rose-500/30 text-rose-300 bg-rose-500/10'
              }`}
            >
              {overview?.auditChain.valid ? 'CHAIN VALID' : 'CHECK CHAIN'}
            </span>
          </div>

          <div className="space-y-2.5 text-xs">
            {[
              ['Symmetric AEAD', overview?.algorithms.symmetric ?? 'XChaCha20-Poly1305'],
              ['Post-Quantum KEM', overview?.algorithms.kem ?? 'ML-KEM-768 (FIPS 203)'],
              ['Key Derivation', overview?.algorithms.kdf ?? 'HKDF-SHA-256 + Argon2id'],
              ['Integrity Digest', overview?.algorithms.hash ?? 'BLAKE3'],
              ['ZK Proving System', overview?.algorithms.zkp ?? 'Groth16 (BN128 / Poseidon)'],
              ['Client Keystore', isVaultUnlocked ? 'Unlocked in volatile RAM' : 'Locked in IndexedDB'],
            ].map(([label, val]) => (
              <div
                key={label}
                className="flex items-center justify-between py-1.5 border-b border-slate-800/70 last:border-none"
              >
                <span className="text-slate-400">{label}</span>
                <span className="font-mono text-slate-200">{val}</span>
              </div>
            ))}
          </div>

          <div className="pt-1 grid grid-cols-2 gap-2 text-xs">
            <div className="p-2.5 rounded-lg bg-midnight-950 border border-slate-800">
              <div className="text-slate-400">Failed Logins</div>
              <div className="text-base font-bold text-white mt-0.5">
                {m?.failedAuthAttempts ?? 0}
              </div>
            </div>
            <div className="p-2.5 rounded-lg bg-midnight-950 border border-slate-800">
              <div className="text-slate-400">Tamper Alerts</div>
              <div className="text-base font-bold text-white mt-0.5">
                {m?.tamperDetectionEvents ?? 0}
              </div>
            </div>
          </div>
        </div>

        <div className="lg:col-span-2 glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Activity className="w-4 h-4 text-violet-400" /> Recent Security & Vault Activity
            </h2>
            <Link to="/app/audit" className="text-xs text-cyan-400 hover:text-cyan-300">
              View Full Audit Log →
            </Link>
          </div>

          {recentLogs.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No security events recorded yet. Upload an encrypted file to begin.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70">
              {recentLogs.map((log) => (
                <div key={log.id} className="py-2.5 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    {log.severity === 'critical' || log.severity === 'warning' ? (
                      <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    )}
                    <div className="min-w-0">
                      <div className="text-xs font-mono text-white flex items-center gap-2">
                        <span className="truncate">{log.eventType}</span>
                        {log.isSimulated && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px]">
                            SIMULATED
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate">
                        #{log.sequenceNum} • {log.category} •{' '}
                        {new Date(log.createdAt).toLocaleString()}
                      </div>
                    </div>
                  </div>
                  <span className="text-[10px] font-mono text-slate-500 shrink-0">
                    {log.entryHash.slice(0, 10)}…
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
