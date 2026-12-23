import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  KeyRound,
  Laptop,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  createRecoveryCapsule,
  encryptSecretKeyBundle,
  generateMlKem768KeyPair,
  generateRecoveryKey,
  toBase64,
} from '@pqc/crypto-engine';
import { api } from '../api/client';
import { useVault } from '../context/VaultContext';
import { saveEncryptedKeyRecord } from '../crypto/indexedDbKeystore';
import { rotateCurrentDeviceMlKemKeys } from '../crypto/vaultCryptoService';

export function KeyManagementPage() {
  const {
    user,
    devices,
    unlockedBundle,
    isVaultUnlocked,
    refreshProfile,
    updateUnlockedBundle,
    setActiveDeviceId,
  } = useVault();

  const [rotationHistory, setRotationHistory] = useState<
    Array<{
      id: string;
      deviceId: string;
      oldKeyVersion: number;
      newKeyVersion: number;
      oldFingerprint: string;
      newFingerprint: string;
      rotationScope: string;
      rotatedFileCount: number;
      createdAt: string;
    }>
  >([]);

  const [newDeviceName, setNewDeviceName] = useState('');
  const [newDevicePass, setNewDevicePass] = useState('');
  const [rotatePassphrase, setRotatePassphrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);
  const [newRecoveryKey, setNewRecoveryKey] = useState<string | null>(null);

  const loadHistory = useCallback(async () => {
    const res = await api.getRotationHistory();
    setRotationHistory(res.history);
  }, []);

  useEffect(() => {
    loadHistory().catch(() => {});
  }, [loadHistory]);

  const handleEnrollDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !newDeviceName.trim() || newDevicePass.length < 8) return;
    setBusy(true);
    setBanner(null);
    try {
      const kp = await generateMlKem768KeyPair(1);
      const { device } = await api.enrollDevice({
        deviceName: newDeviceName.trim(),
        kemPublicKeyB64: toBase64(kp.publicKey),
        keyFingerprint: kp.fingerprint,
      });

      const bundle = {
        proto: 'pqzk-keystore-v1' as const,
        userId: user.id,
        deviceId: device.id,
        keyVersion: 1,
        kemPublicKeyB64: toBase64(kp.publicKey),
        kemSecretKeyB64: toBase64(kp.secretKey),
        keyFingerprint: kp.fingerprint,
        previousKeys: [],
        createdAt: new Date().toISOString(),
      };
      const encRecord = await encryptSecretKeyBundle(bundle, newDevicePass);
      await saveEncryptedKeyRecord(encRecord);

      setNewDeviceName('');
      setNewDevicePass('');
      await refreshProfile();
      setBanner({
        type: 'ok',
        msg: `Enrolled "${device.deviceName}" with FIPS 203 ML-KEM-768 (${device.keyFingerprint}).`,
      });
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Device enrollment failed',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRotateActiveKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockedBundle || rotatePassphrase.length < 8) return;
    setBusy(true);
    setBanner(null);
    try {
      const filesRes = await api.listFiles();
      const updated = await rotateCurrentDeviceMlKemKeys({
        bundle: unlockedBundle,
        passphrase: rotatePassphrase,
        files: filesRes.files,
      });
      updateUnlockedBundle(updated);
      setRotatePassphrase('');
      await Promise.all([refreshProfile(), loadHistory()]);
      setBanner({
        type: 'ok',
        msg: `Rotated ML-KEM-768 keypair to v${updated.keyVersion} (${updated.keyFingerprint}).`,
      });
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Key rotation failed',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRegenerateRecoveryCapsule = async () => {
    if (!unlockedBundle) return;
    setBusy(true);
    try {
      const rk = await generateRecoveryKey();
      const capsule = await createRecoveryCapsule(unlockedBundle, rk);
      await api.saveRecoveryCapsule({
        recoveryCapsuleB64: capsule.ciphertextB64,
        recoverySaltB64: capsule.saltB64,
        recoveryNonceB64: capsule.nonceB64,
      });
      setNewRecoveryKey(rk);
      setBanner({
        type: 'ok',
        msg: 'Generated new 256-bit Recovery Key and updated client-encrypted recovery capsule.',
      });
    } catch (err) {
      setBanner({
        type: 'err',
        msg: err instanceof Error ? err.message : 'Recovery capsule update failed',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Key & Device Management</h1>
        <p className="text-sm text-slate-400">
          Manage FIPS 203 ML-KEM-768 device identities, public-key fingerprints, key rotation, and
          zero-knowledge recovery capsules.
        </p>
      </div>

      {banner && (
        <div
          className={`p-3.5 rounded-xl border text-xs ${
            banner.type === 'ok'
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
          }`}
        >
          {banner.msg}
        </div>
      )}

      {/* Enrolled Devices */}
      <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
        <h2 className="text-sm font-semibold text-white flex items-center gap-2">
          <Laptop className="w-4 h-4 text-cyan-400" /> Enrolled ML-KEM-768 Devices
        </h2>

        <div className="space-y-3">
          {devices.map((d) => {
            const isActive = unlockedBundle?.deviceId === d.id;
            return (
              <div
                key={d.id}
                className={`p-4 rounded-xl border flex flex-col md:flex-row md:items-center justify-between gap-3 ${
                  isActive
                    ? 'bg-cyan-500/5 border-cyan-500/35'
                    : 'bg-midnight-950 border-slate-800'
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white">{d.deviceName}</span>
                    <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-cyan-300">
                      v{d.keyVersion}
                    </span>
                    {isActive && (
                      <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300">
                        ACTIVE IN RAM
                      </span>
                    )}
                    {d.isRevoked && (
                      <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-rose-500/15 text-rose-300">
                        REVOKED
                      </span>
                    )}
                  </div>
                  <div className="text-xs font-mono text-slate-400 break-all">
                    Fingerprint: {d.keyFingerprint}
                  </div>
                </div>

                {!d.isRevoked && (
                  <div className="flex items-center gap-2 shrink-0">
                    {!isActive && (
                      <button
                        onClick={() => setActiveDeviceId(d.id)}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                      >
                        Select Device
                      </button>
                    )}
                    <button
                      onClick={async () => {
                        await api.revokeDevice(d.id);
                        await refreshProfile();
                      }}
                      className="px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-300 text-xs flex items-center gap-1"
                    >
                      <Trash2 className="w-3.5 h-3.5" /> Revoke
                    </button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Key Rotation & Enroll New Device */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <RefreshCw className="w-4 h-4 text-violet-400" /> Rotate Active Device ML-KEM-768 Key
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            Generates a fresh ML-KEM-768 keypair (v+1), unwraps your active File Encryption Keys
            locally, re-encapsulates them under the new public key, and updates your encrypted
            IndexedDB keystore.
          </p>
          <form onSubmit={handleRotateActiveKey} className="space-y-3">
            <input
              type="password"
              required
              minLength={8}
              disabled={!isVaultUnlocked || busy}
              placeholder="Confirm Vault Passphrase to re-encrypt keystore..."
              value={rotatePassphrase}
              onChange={(e) => setRotatePassphrase(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
            />
            <button
              type="submit"
              disabled={!isVaultUnlocked || busy}
              className="w-full py-2.5 rounded-xl bg-violet-500 hover:bg-violet-400 text-white font-semibold text-xs flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <RefreshCw className="w-4 h-4" />
              {busy ? 'Rotating & Re-Wrapping Envelopes...' : 'Rotate ML-KEM-768 Keypair'}
            </button>
          </form>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <Plus className="w-4 h-4 text-cyan-400" /> Enroll Additional Device
          </h2>
          <form onSubmit={handleEnrollDevice} className="space-y-3">
            <input
              type="text"
              required
              placeholder="Device label (e.g., Security Auditor Tablet)"
              value={newDeviceName}
              onChange={(e) => setNewDeviceName(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
            />
            <input
              type="password"
              required
              minLength={8}
              placeholder="Local Vault Passphrase for this device (min 8 chars)"
              value={newDevicePass}
              onChange={(e) => setNewDevicePass(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-midnight-950 border border-slate-700 text-xs text-white"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-midnight-950 font-semibold text-xs flex items-center justify-center gap-2 disabled:opacity-50"
            >
              <KeyRound className="w-4 h-4" /> Enroll Device & Generate ML-KEM-768 Keys
            </button>
          </form>
        </div>
      </div>

      {/* Recovery Capsule */}
      <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" /> Zero-Knowledge Recovery Capsule
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Rotate your offline 256-bit Recovery Key and re-encrypt the backup capsule stored on
              the server (server cannot decrypt it).
            </p>
          </div>
          <button
            type="button"
            disabled={!isVaultUnlocked || busy}
            onClick={handleRegenerateRecoveryCapsule}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white disabled:opacity-50"
          >
            Rotate Recovery Key & Capsule
          </button>
        </div>
        {newRecoveryKey && (
          <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 space-y-1">
            <div className="text-xs text-amber-200 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4" /> Save this new Recovery Key offline:
            </div>
            <div className="font-mono text-xs text-cyan-300 break-all select-all">
              {newRecoveryKey}
            </div>
          </div>
        )}
      </div>

      {/* Rotation History */}
      <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-3">
        <h2 className="text-sm font-semibold text-white">Key Rotation History</h2>
        {rotationHistory.length === 0 ? (
          <div className="text-xs text-slate-500">No key rotations performed yet.</div>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {rotationHistory.map((h) => (
              <div key={h.id} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <div>
                    <div className="font-mono text-white">
                      v{h.oldKeyVersion} → v{h.newKeyVersion} ({h.rotatedFileCount} envelopes re-wrapped)
                    </div>
                    <div className="text-[11px] font-mono text-slate-400">
                      New Fingerprint: {h.newFingerprint}
                    </div>
                  </div>
                </div>
                <div className="text-[11px] text-slate-500">
                  {new Date(h.createdAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
