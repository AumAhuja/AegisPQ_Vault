import React, { useEffect, useState } from 'react';
import { CheckCircle2, Info, ShieldAlert, Sparkles, XCircle } from 'lucide-react';
import { api, type ApiFileSummary } from '../api/client';
import { useVault } from '../context/VaultContext';
import {
  decryptSummaryMetadata,
  generateAndVerifyFileZkProof,
} from '../crypto/vaultCryptoService';

export function ZkVerificationPage() {
  const { unlockedBundle, isVaultUnlocked } = useVault();
  const [files, setFiles] = useState<Array<{ summary: ApiFileSummary; name: string }>>([]);
  const [selectedFileId, setSelectedFileId] = useState<string>('');
  const [zkMeta, setZkMeta] = useState<{
    provingAssetsAvailable: boolean;
    circuitName: string;
    provingSystem: string;
    hashFunction: string;
    semantics: { proves: string; doesNotProve: string };
  } | null>(null);

  const [proofHistory, setProofHistory] = useState<
    Array<{
      id: string;
      commitment: string;
      challengeNonce: string;
      sessionTag: string;
      publicSignals: string[];
      verified: boolean;
      verifierNote: string | null;
      createdAt: string;
    }>
  >([]);

  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latestResult, setLatestResult] = useState<{
    valid: boolean;
    reason: string;
    publicSignals: string[];
    challengeNonceHex: string;
  } | null>(null);

  useEffect(() => {
    api.getZkVerificationKey().then(setZkMeta).catch(() => {});
  }, []);

  useEffect(() => {
    let active = true;
    api.listFiles().then(async (res) => {
      if (!active) return;
      const mapped = await Promise.all(
        res.files.map(async (f) => {
          const meta = unlockedBundle ? await decryptSummaryMetadata(f, unlockedBundle) : null;
          return {
            summary: f,
            name: meta?.originalName ?? `Encrypted File (${f.id.slice(0, 8)})`,
          };
        })
      );
      setFiles(mapped);
      if (mapped.length > 0 && !selectedFileId) {
        setSelectedFileId(mapped[0].summary.id);
      }
    });
    return () => {
      active = false;
    };
  }, [unlockedBundle, selectedFileId]);

  useEffect(() => {
    if (!selectedFileId) return;
    api
      .listFileZkProofs(selectedFileId)
      .then((res) => setProofHistory(res.proofs))
      .catch(() => setProofHistory([]));
  }, [selectedFileId]);

  const handleGenerateAndVerify = async () => {
    if (!unlockedBundle || !selectedFileId) return;
    setBusy(true);
    setError(null);
    setLatestResult(null);
    try {
      const res = await generateAndVerifyFileZkProof({
        fileId: selectedFileId,
        bundle: unlockedBundle,
        onProgress: setStatusMsg,
      });
      setLatestResult({
        valid: res.verification.valid,
        reason: res.verification.reason,
        publicSignals: res.verification.publicSignals,
        challengeNonceHex: res.challengeNonceHex,
      });
      const history = await api.listFileZkProofs(selectedFileId);
      setProofHistory(history.proofs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ZK proof workflow failed');
    } finally {
      setBusy(false);
      setStatusMsg(null);
    }
  };

  const selectedSummary = files.find((f) => f.summary.id === selectedFileId)?.summary;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Zero-Knowledge Proof Verification</h1>
        <p className="text-sm text-slate-400">
          Generate genuine Groth16 BN128 proofs in your browser using Circom + snarkjs without
          exposing BLAKE3 file digests, secret keys, or salts.
        </p>
      </div>

      {zkMeta && (
        <div className="glass-panel rounded-xl p-5 border border-cyan-500/25 space-y-3">
          <div className="flex items-center justify-between flex-wrap gap-2">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-300">
              <Info className="w-4 h-4" />
              <span>
                Circuit: {zkMeta.circuitName} • {zkMeta.provingSystem} • {zkMeta.hashFunction}
              </span>
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full text-[11px] font-mono border ${
                zkMeta.provingAssetsAvailable
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
              }`}
            >
              {zkMeta.provingAssetsAvailable ? 'WASM + ZKEY READY' : 'ARTIFACTS MISSING'}
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-3 rounded-lg bg-midnight-950 border border-slate-800">
              <div className="font-semibold text-emerald-300 mb-1">What This Circuit Proves</div>
              <p className="text-slate-300 leading-relaxed">{zkMeta.semantics.proves}</p>
            </div>
            <div className="p-3 rounded-lg bg-midnight-950 border border-slate-800">
              <div className="font-semibold text-amber-300 mb-1">Explicit Security Boundary</div>
              <p className="text-slate-300 leading-relaxed">{zkMeta.semantics.doesNotProve}</p>
            </div>
          </div>
        </div>
      )}

      {/* Prover Workbench */}
      <div className="glass-panel rounded-xl p-6 border border-slate-800 space-y-5">
        <div className="flex flex-col sm:flex-row gap-3">
          <select
            value={selectedFileId}
            onChange={(e) => setSelectedFileId(e.target.value)}
            className="flex-1 px-3.5 py-2.5 rounded-lg bg-midnight-950 border border-slate-700 text-sm text-white"
          >
            {files.length === 0 && <option value="">No uploaded files available</option>}
            {files.map((f) => (
              <option key={f.summary.id} value={f.summary.id}>
                {f.name} ({f.summary.zkStatus.toUpperCase()})
              </option>
            ))}
          </select>

          <button
            type="button"
            disabled={!isVaultUnlocked || !selectedFileId || busy}
            onClick={handleGenerateAndVerify}
            className="px-6 py-2.5 rounded-full aegis-gradient-btn text-white font-semibold text-sm flex items-center justify-center gap-2 hover:opacity-95 disabled:opacity-50 transition"
          >
            <Sparkles className="w-4 h-4" />
            {busy ? 'Computing Groth16 Proof...' : 'Generate & Verify ZK Proof'}
          </button>
        </div>

        {statusMsg && (
          <div className="text-xs font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/25 rounded-lg px-3.5 py-2.5">
            {statusMsg}
          </div>
        )}

        {error && (
          <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3.5 py-2.5 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {selectedSummary && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-xl bg-midnight-950 border border-slate-800 space-y-2">
              <div className="font-mono text-slate-400 uppercase text-[11px]">
                Public Inputs & Stored Commitment
              </div>
              <div>
                <span className="text-slate-400">Stored Poseidon Commitment:</span>
                <div className="font-mono text-cyan-300 break-all mt-0.5">
                  {selectedSummary.zkCommitment ?? 'N/A'}
                </div>
              </div>
              <div>
                <span className="text-slate-400">File ID Field Element:</span>
                <div className="font-mono text-slate-200 break-all mt-0.5">
                  {selectedSummary.zkFileIdField ?? 'N/A'}
                </div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-midnight-950 border border-slate-800 space-y-2">
              <div className="font-mono text-slate-400 uppercase text-[11px]">
                Private Witness (Zero-Knowledge — Never Disclosed)
              </div>
              <div className="space-y-1 font-mono text-[11px] text-slate-400">
                <div>digestHi, digestLo (256-bit BLAKE3): [HIDDEN IN WITNESS]</div>
                <div>secretHi, secretLo (HKDF ZK Secret): [HIDDEN IN WITNESS]</div>
                <div>nonceSalt (128-bit blinding salt): [HIDDEN IN WITNESS]</div>
              </div>
            </div>
          </div>
        )}

        {latestResult && (
          <div
            className={`p-4 rounded-xl border space-y-2 ${
              latestResult.valid
                ? 'bg-emerald-500/10 border-emerald-500/35'
                : 'bg-rose-500/10 border-rose-500/35'
            }`}
          >
            <div className="flex items-center gap-2 font-semibold text-sm text-white">
              {latestResult.valid ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              ) : (
                <XCircle className="w-5 h-5 text-rose-400" />
              )}
              <span>
                {latestResult.valid
                  ? 'Groth16 Proof Verified Cryptographically'
                  : 'Proof Verification Failed'}
              </span>
            </div>
            <div className="text-xs text-slate-300">{latestResult.reason}</div>
            <div className="text-[11px] font-mono text-slate-400 break-all">
              Challenge Nonce: {latestResult.challengeNonceHex}
            </div>
            <div className="text-[11px] font-mono text-slate-400 break-all">
              Session Tag: {latestResult.publicSignals[1]}
            </div>
          </div>
        )}
      </div>

      {/* Proof History */}
      <div className="glass-panel rounded-xl p-5 border border-slate-800 space-y-3">
        <h2 className="text-sm font-semibold text-white">Verification History for Selected File</h2>
        {proofHistory.length === 0 ? (
          <div className="text-xs text-slate-500">No proofs generated for this file yet.</div>
        ) : (
          <div className="space-y-2">
            {proofHistory.map((p) => (
              <div
                key={p.id}
                className="p-3 rounded-lg bg-midnight-950 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <div>
                  <div className="font-mono text-white flex items-center gap-2">
                    <span className={p.verified ? 'text-emerald-400' : 'text-rose-400'}>
                      {p.verified ? 'VERIFIED' : 'REJECTED'}
                    </span>
                    <span className="text-slate-500">•</span>
                    <span className="text-slate-300">Tag: {p.sessionTag.slice(0, 18)}…</span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{p.verifierNote}</div>
                </div>
                <div className="text-[11px] text-slate-500">
                  {new Date(p.createdAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
