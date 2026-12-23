import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { ArrowRight, Cloud, Cpu, Fingerprint, KeyRound, Lock, ShieldCheck, Sparkles } from 'lucide-react';

const STAGES = [
  {
    id: 'blake3',
    title: '1. BLAKE3 Digest',
    subtitle: '256-bit Streaming Hash',
    detail: 'Client hashes plaintext bytes before encryption. Expected digest is sealed inside the encrypted manifest.',
    icon: Fingerprint,
    zone: 'client',
    accent: 'cyan',
  },
  {
    id: 'aead',
    title: '2. XChaCha20-Poly1305',
    subtitle: '192-bit Nonce + Chunk AAD',
    detail: 'Random 256-bit FEK encrypts every chunk independently with unique nonces and index-bound AAD.',
    icon: Lock,
    zone: 'client',
    accent: 'cyan',
  },
  {
    id: 'mlkem',
    title: '3. ML-KEM-768 Wrap',
    subtitle: 'FIPS 203 + HKDF-SHA-256',
    detail: 'Post-quantum lattice encapsulation creates a shared secret; HKDF derives a wrapping key for the FEK.',
    icon: KeyRound,
    zone: 'client',
    accent: 'violet',
  },
  {
    id: 'zkp',
    title: '4. Groth16 Poseidon ZKP',
    subtitle: 'Zero-Knowledge Commitment',
    detail: 'Proves knowledge of (BLAKE3 digest, file secret, salt) bound to fileId without revealing any witness.',
    icon: Sparkles,
    zone: 'client',
    accent: 'violet',
  },
  {
    id: 'cloud',
    title: '5. Untrusted Cloud Store',
    subtitle: 'MinIO Blobs + Postgres Meta',
    detail: 'Server receives only ciphertexts, ML-KEM envelopes, and public commitments. Zero plaintext ever leaves device.',
    icon: Cloud,
    zone: 'server',
    accent: 'slate',
  },
];

export function CryptoPipelineAnimation() {
  const [activeId, setActiveId] = useState<string>('mlkem');
  const active = STAGES.find((s) => s.id === activeId) ?? STAGES[0];

  return (
    <div className="glass-panel rounded-2xl p-6 border border-slate-800/90 shadow-2xl">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-6">
        <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
          <Cpu className="w-4 h-4" />
          <span>Interactive Client-to-Cloud Trust Boundary Flow</span>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <span className="inline-flex items-center gap-1.5 text-emerald-400">
            <span className="h-2 w-2 rounded-full bg-emerald-400" /> Client-Side Trusted Zone
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            <span className="h-2 w-2 rounded-full bg-slate-500" /> Untrusted Storage Zone
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-5 gap-3 items-stretch">
        {STAGES.map((stage, idx) => {
          const Icon = stage.icon;
          const isSelected = stage.id === activeId;
          const isServer = stage.zone === 'server';
          return (
            <React.Fragment key={stage.id}>
              <motion.button
                type="button"
                onClick={() => setActiveId(stage.id)}
                whileHover={{ y: -2 }}
                whileTap={{ scale: 0.99 }}
                className={`relative text-left p-4 rounded-xl border transition-all ${
                  isSelected
                    ? isServer
                      ? 'bg-white/[0.08] border-white/30 shadow-lg'
                      : stage.accent === 'violet'
                        ? 'bg-violet-500/15 border-violet-400/50 shadow-lg shadow-violet-950/30'
                        : 'bg-peachaccent-400/15 border-peachaccent-300/50 shadow-lg shadow-purple-950/30'
                    : 'bg-midnight-950/75 border-white/10 hover:border-white/20'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <div
                    className={`p-2 rounded-lg ${
                      isServer
                        ? 'bg-slate-800 text-slate-300'
                        : stage.accent === 'violet'
                          ? 'bg-violet-500/15 text-violet-300'
                          : 'bg-cyan-500/15 text-cyan-300'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                  </div>
                  <span
                    className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${
                      isServer
                        ? 'border-slate-700 text-slate-400'
                        : 'border-emerald-500/30 text-emerald-300 bg-emerald-500/5'
                    }`}
                  >
                    {isServer ? 'UNTRUSTED' : 'CLIENT'}
                  </span>
                </div>
                <div className="text-sm font-semibold text-white">{stage.title}</div>
                <div className="text-xs font-mono text-slate-400 mt-0.5">{stage.subtitle}</div>
                {idx < STAGES.length - 1 && (
                  <ArrowRight className="hidden md:block w-3.5 h-3.5 text-slate-600 absolute -right-2.5 top-1/2 -translate-y-1/2 z-10" />
                )}
              </motion.button>
            </React.Fragment>
          );
        })}
      </div>

      <motion.div
        key={active.id}
        initial={{ opacity: 0, y: 6 }}
        animate={{ opacity: 1, y: 0 }}
        className="mt-5 p-4 rounded-xl bg-midnight-950/90 border border-slate-800 flex items-start gap-3"
      >
        <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
        <div>
          <div className="text-sm font-medium text-white">
            {active.title} — <span className="font-mono text-cyan-300">{active.subtitle}</span>
          </div>
          <p className="text-xs text-slate-300 mt-1 leading-relaxed">{active.detail}</p>
        </div>
      </motion.div>
    </div>
  );
}
