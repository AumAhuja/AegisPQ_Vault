import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  decryptFileFromChunks,
  encryptFileForUpload,
  generateMlKem768KeyPair,
  utf8Encode,
} from '@pqc/crypto-engine';
import { api, type SecurityOverviewResponse } from '../api/client';
import { CryptoPipelineAnimation } from '../components/CryptoPipelineAnimation';

export function SecurityCenterPage() {
  const [overview, setOverview] = useState<SecurityOverviewResponse | null>(null);
  const [simResults, setSimResults] = useState<
    Array<{ id: string; title: string; outcome: string; blocked: boolean }>
  >([]);
  const [runningSim, setRunningSim] = useState(false);

  const load = async () => {
    const ov = await api.getSecurityOverview();
    setOverview(ov);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const runTamperSimulation = async (scenario: 'bitflip' | 'reorder' | 'wrongkey') => {
    setRunningSim(true);
    try {
      const kp = await generateMlKem768KeyPair(1);
      const wrongKp = await generateMlKem768KeyPair(1);
      const sample = utf8Encode('Simulated Cryptographic Integrity Test Payload\n'.repeat(300));
      const enc = await encryptFileForUpload({
        fileId: 'sim-test-file',
        fileName: 'sim.txt',
        mimeType: 'text/plain',
        data: sample,
        chunkSize: 4096,
        recipientPublicKey: kp.publicKey,
        recipientDeviceId: 'sim-dev',
        keyVersion: 1,
      });

      let title = '';
      let blocked = false;
      let outcome = '';

      if (scenario === 'bitflip') {
        title = 'Ciphertext Bit-Flip Attack (Simulated)';
        const mutatedChunks = enc.chunks.map((c, idx) => {
          const copy = new Uint8Array(c.ciphertext);
          if (idx === 0) copy[4] ^= 0x01;
          return { index: c.index, nonceB64: c.nonceB64, ciphertext: copy };
        });
        try {
          await decryptFileFromChunks({
            fileId: 'sim-test-file',
            envelope: enc.keyEnvelope,
            recipientSecretKey: kp.secretKey,
            encryptedManifestB64: enc.encryptedManifestB64,
            encryptedManifestNonceB64: enc.encryptedManifestNonceB64,
            chunks: mutatedChunks,
          });
        } catch (err) {
          blocked = true;
          outcome = err instanceof Error ? err.message : 'Rejected';
        }
      } else if (scenario === 'reorder') {
        title = 'Chunk Reordering Attack (Simulated)';
        const reordered = [enc.chunks[1], enc.chunks[0], ...enc.chunks.slice(2)].map((c) => ({
          index: c.index,
          nonceB64: c.nonceB64,
          ciphertext: c.ciphertext,
        }));
        try {
          await decryptFileFromChunks({
            fileId: 'sim-test-file',
            envelope: enc.keyEnvelope,
            recipientSecretKey: kp.secretKey,
            encryptedManifestB64: enc.encryptedManifestB64,
            encryptedManifestNonceB64: enc.encryptedManifestNonceB64,
            chunks: reordered,
          });
        } catch (err) {
          blocked = true;
          outcome = err instanceof Error ? err.message : 'Rejected';
        }
      } else {
        title = 'Wrong ML-KEM-768 Secret Key Attack (Simulated)';
        try {
          await decryptFileFromChunks({
            fileId: 'sim-test-file',
            envelope: enc.keyEnvelope,
            recipientSecretKey: wrongKp.secretKey,
            encryptedManifestB64: enc.encryptedManifestB64,
            encryptedManifestNonceB64: enc.encryptedManifestNonceB64,
            chunks: enc.chunks.map((c) => ({
              index: c.index,
              nonceB64: c.nonceB64,
              ciphertext: c.ciphertext,
            })),
          });
        } catch (err) {
          blocked = true;
          outcome = err instanceof Error ? err.message : 'Rejected';
        }
      }

      await api.reportClientSecurityEvent({
        eventType: `SIMULATED_${scenario.toUpperCase()}_REJECTED`,
        severity: 'warning',
        category: 'tamper',
        isSimulated: true,
        details: { title, blocked, outcome },
      });

      setSimResults((prev) => [{ id: crypto.randomUUID(), title, outcome, blocked }, ...prev]);
      await load();
    } finally {
      setRunningSim(false);
    }
  };

  const m = overview?.metrics;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Security Center</h1>
        <p className="text-sm text-slate-400">
          Cryptographic primitive posture, real security telemetry, and interactive tamper validation lab.
        </p>
      </div>

      <CryptoPipelineAnimation />

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-2">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
            <Lock className="w-4 h-4" /> AEAD & Integrity Telemetry
          </div>
          <div className="text-sm text-slate-300">
            Decryption / BLAKE3 failures (real):{' '}
            <strong className="text-white">{m?.decryptionFailureEvents ?? 0}</strong>
          </div>
          <div className="text-sm text-slate-300">
            Unauthorized / Tamper events (real):{' '}
            <strong className="text-white">{m?.tamperDetectionEvents ?? 0}</strong>
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-2">
          <div className="flex items-center gap-2 text-xs font-mono text-violet-300">
            <KeyRound className="w-4 h-4" /> ML-KEM-768 Key Posture
          </div>
          <div className="text-sm text-slate-300">
            Highest key version: <strong className="text-white">v{m?.currentMaxKeyVersion ?? 1}</strong>
          </div>
          <div className="text-sm text-slate-300">
            Total key rotations: <strong className="text-white">{m?.totalKeyRotations ?? 0}</strong>
          </div>
        </div>

        <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-2">
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-300">
            <ShieldCheck className="w-4 h-4" /> Audit Hash-Chain
          </div>
          <div className="text-sm text-slate-300">
            Chain status:{' '}
            <strong className={overview?.auditChain.valid ? 'text-emerald-400' : 'text-rose-400'}>
              {overview?.auditChain.valid ? 'INTACT' : 'BROKEN'}
            </strong>
          </div>
          <div className="text-sm text-slate-300">
            Logged events: <strong className="text-white">{overview?.auditChain.totalEntries ?? 0}</strong>{' '}
            ({m?.simulatedDemoEvents ?? 0} simulated)
          </div>
        </div>
      </div>

      {/* Interactive Tamper Lab */}
      <div className="glass-panel rounded-2xl p-6 border border-amber-500/25 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <FlaskConical className="w-5 h-5 text-amber-400" />
            <h2 className="text-base font-semibold text-white">
              Cryptographic Attack Rejection Lab
            </h2>
          </div>
          <span className="px-2.5 py-0.5 rounded-full text-[11px] font-mono bg-amber-500/15 border border-amber-500/30 text-amber-300">
            SIMULATED DEMONSTRATION EVENTS
          </span>
        </div>
        <p className="text-xs text-slate-300">
          Execute real client-side cryptographic attack vectors against freshly encrypted XChaCha20-Poly1305
          + ML-KEM-768 test payloads. Every test runs genuine libsodium/ML-KEM verification and logs an
          explicitly labeled <code className="text-amber-300">isSimulated=true</code> audit event.
        </p>

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            disabled={runningSim}
            onClick={() => runTamperSimulation('bitflip')}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white disabled:opacity-50"
          >
            Run Ciphertext Bit-Flip Test
          </button>
          <button
            type="button"
            disabled={runningSim}
            onClick={() => runTamperSimulation('reorder')}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white disabled:opacity-50"
          >
            Run Chunk Reorder Test
          </button>
          <button
            type="button"
            disabled={runningSim}
            onClick={() => runTamperSimulation('wrongkey')}
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-white disabled:opacity-50"
          >
            Run Wrong ML-KEM Key Test
          </button>
        </div>

        {simResults.length > 0 && (
          <div className="space-y-2 pt-2">
            {simResults.map((res) => (
              <div
                key={res.id}
                className="p-3 rounded-xl bg-midnight-950 border border-slate-800 flex items-start gap-3 text-xs"
              >
                {res.blocked ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                )}
                <div>
                  <div className="font-semibold text-white">
                    {res.title} —{' '}
                    <span className={res.blocked ? 'text-emerald-400' : 'text-rose-400'}>
                      {res.blocked ? 'ATTACK BLOCKED' : 'FAILED'}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-400 mt-0.5">{res.outcome}</div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
