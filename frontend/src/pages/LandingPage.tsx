import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import {
  ArrowRight,
  Atom,
  CheckCircle2,
  ChevronDown,
  Gem,
  Lock,
  Play,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { AegisLogo } from '../components/AegisLogo';
import { CryptoPipelineAnimation } from '../components/CryptoPipelineAnimation';
import { LiveQuantumBackdrop } from '../components/LiveQuantumBackdrop';
import { useVault } from '../context/VaultContext';

const FEATURE_CARDS = [
  {
    name: 'XChaCha20-Poly1305',
    tag: 'Authenticated Encryption',
    desc: 'Every file chunk is encrypted client-side with a fresh 256-bit key, unique 192-bit nonce, and AAD binding fileId, version, and index.',
    icon: Lock,
    glow: 'from-violet-500/30 to-purple-500/10 border-violet-400/35 text-violet-300',
  },
  {
    name: 'ML-KEM-768 (FIPS 203)',
    tag: 'Post-Quantum KEM',
    desc: 'Lattice-based key encapsulation protects File Encryption Keys against quantum harvest-now-decrypt-later adversaries.',
    icon: Atom,
    glow: 'from-pink-500/25 to-violet-500/10 border-pink-400/35 text-pink-300',
  },
  {
    name: 'BLAKE3 Integrity',
    tag: '256-Bit Streaming Hash',
    desc: 'Incremental cryptographic hashing verifies every chunk and reconstructed plaintext against encrypted client-only manifests.',
    icon: Zap,
    glow: 'from-peachaccent-400/30 to-violet-500/10 border-peachaccent-300/35 text-peachaccent-300',
  },
  {
    name: 'Zero-Knowledge Proofs',
    tag: 'Groth16 BN128 + Poseidon',
    desc: 'Generate in-browser SNARKs proving knowledge of file commitments and secrets for fresh challenges without exposing witnesses.',
    icon: Gem,
    glow: 'from-purple-500/30 to-peachaccent-400/10 border-purple-400/35 text-purple-300',
  },
];

const COMPARISON_ROWS = [
  ['Key Custody', 'Cloud provider holds KMS keys', 'Client-only ML-KEM-768 + Argon2id IDB'],
  ['Quantum Resistance', 'RSA / ECDH vulnerable to Shor', 'NIST FIPS 203 ML-KEM-768 Level 3'],
  ['Server Plaintext Visibility', 'Filenames, hashes, or content readable', 'Opaque blobs, encrypted manifests & metadata'],
  ['Tamper Detection', 'Transport TLS only', 'Per-chunk Poly1305 AAD + BLAKE3 manifests'],
  ['Verification Privacy', 'Must disclose file hash or key', 'Challenge-bound Groth16 Poseidon ZK proofs'],
];

const FAQS = [
  {
    q: 'Does the server ever see my plaintext files, filenames, or private keys?',
    a: 'No. All filenames, manifests, and file chunks are encrypted locally in your browser before upload. Your ML-KEM-768 private key is encrypted with an Argon2id-derived KEK and stored only in IndexedDB—never in localStorage or on the backend.',
  },
  {
    q: 'What does the Groth16 Zero-Knowledge Proof prove?',
    a: 'The Circom circuit proves knowledge of a 256-bit BLAKE3 digest, a 256-bit HKDF-derived file secret, and a 128-bit blinding salt that open the published Poseidon commitment bound to your fileId and a fresh challenge nonce—without revealing any witness. Ciphertext-to-plaintext integrity is enforced separately by XChaCha20-Poly1305 AEAD + client BLAKE3 verification.',
  },
  {
    q: 'How does recovery work without a server backdoor?',
    a: 'During registration, your browser generates a 256-bit Recovery Key and encrypts an offline Recovery Capsule. Even if backed up to the server, the server cannot decrypt it without your offline Recovery Key.',
  },
];

export function LandingPage() {
  const { isAuthenticated } = useVault();
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const [tilt, setTilt] = useState({ x: 0, y: 0 });

  const primaryHref = isAuthenticated ? '/app/dashboard' : '/auth?mode=register';

  const handleStageMouseMove = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    setTilt({ x: nx * 14, y: ny * 10 });
  };

  return (
    <div className="relative min-h-screen text-slate-100 overflow-x-hidden">
      <LiveQuantumBackdrop />

      {/* Top Navbar */}
      <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#0B0718]/60 backdrop-blur-xl">
        <div className="max-w-7xl mx-auto px-5 sm:px-8 h-20 flex items-center justify-between gap-6">
          <Link to="/" className="flex items-center gap-3 shrink-0 group">
            <AegisLogo className="w-8 h-8 transition-transform group-hover:scale-105" />
            <span className="text-lg font-semibold tracking-tight text-white">
              AegisPQ Vault
            </span>
          </Link>

          <nav className="hidden md:flex items-center gap-9 text-sm font-medium text-slate-300">
            <a href="#features" className="hover:text-white transition">
              Features
            </a>
            <a href="#security" className="hover:text-white transition">
              Security
            </a>
            <a href="#architecture" className="hover:text-white transition">
              Architecture
            </a>
            <a href="#faq" className="hover:text-white transition">
              FAQ
            </a>
          </nav>

          <div className="flex items-center gap-4 shrink-0">
            <Link
              to={isAuthenticated ? '/app/dashboard' : '/auth'}
              className="hidden sm:inline-block text-sm font-medium text-slate-300 hover:text-white transition"
            >
              {isAuthenticated ? 'Console' : 'Sign In'}
            </Link>
            <Link
              to={primaryHref}
              className="aegis-gradient-btn px-5 py-2.5 rounded-full text-sm font-semibold text-white inline-flex items-center gap-2 transition-all"
            >
              <span>{isAuthenticated ? 'Open Vault' : 'Get Started'}</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </header>

      <main className="relative z-10 max-w-7xl mx-auto px-5 sm:px-8">
        {/* Hero Split Section */}
        <section
          onMouseMove={handleStageMouseMove}
          onMouseLeave={() => setTilt({ x: 0, y: 0 })}
          className="relative pt-8 pb-8 lg:pt-12 lg:pb-12 grid grid-cols-1 lg:grid-cols-12 gap-8 items-center min-h-[calc(100vh-9.5rem)]"
        >
          {/* Animated subtle floor energy waves behind hero bottom */}
          <svg
            viewBox="0 0 1200 220"
            className="hidden lg:block absolute -bottom-8 left-0 right-0 w-full h-44 pointer-events-none opacity-45"
            fill="none"
          >
            <defs>
              <linearGradient id="waveGrad1" x1="0" y1="0" x2="1200" y2="0">
                <stop offset="0%" stopColor="#8B46F2" stopOpacity="0" />
                <stop offset="55%" stopColor="#C874EC" stopOpacity="0.45" />
                <stop offset="78%" stopColor="#F3B591" stopOpacity="0.7" />
                <stop offset="100%" stopColor="#8B46F2" stopOpacity="0" />
              </linearGradient>
            </defs>
            <motion.path
              d="M0 160 Q 320 90, 620 150 T 1200 130"
              stroke="url(#waveGrad1)"
              strokeWidth="1.5"
              animate={{
                d: [
                  'M0 160 Q 320 90, 620 150 T 1200 130',
                  'M0 145 Q 350 115, 650 135 T 1200 150',
                  'M0 160 Q 320 90, 620 150 T 1200 130',
                ],
              }}
              transition={{ duration: 8, repeat: Infinity, ease: 'easeInOut' }}
            />
            <motion.path
              d="M0 185 Q 360 135, 720 175 T 1200 160"
              stroke="url(#waveGrad1)"
              strokeWidth="1"
              strokeOpacity="0.6"
              animate={{
                d: [
                  'M0 185 Q 360 135, 720 175 T 1200 160',
                  'M0 172 Q 390 155, 740 162 T 1200 178',
                  'M0 185 Q 360 135, 720 175 T 1200 160',
                ],
              }}
              transition={{ duration: 10, repeat: Infinity, ease: 'easeInOut' }}
            />
          </svg>

          {/* Left Copy */}
          <div className="lg:col-span-6 space-y-5 z-10">
            <motion.h1
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45 }}
              className="text-4xl sm:text-5xl lg:text-[56px] font-bold tracking-tight text-white leading-[1.08]"
            >
              Post-Quantum
              <br />
              Zero-Knowledge
              <br />
              Secure <span className="aegis-text-gradient">Cloud Storage</span>
            </motion.h1>

            <motion.p
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, delay: 0.06 }}
              className="text-lg sm:text-xl font-medium text-slate-100"
            >
              Your data. Your privacy. Forever secure.
            </motion.p>

            <motion.p
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, delay: 0.12 }}
              className="text-sm sm:text-base text-slate-300/90 max-w-md leading-relaxed"
            >
              Powered by <span className="text-white font-medium">XChaCha20-Poly1305</span>,{' '}
              <span className="text-white font-medium">ML-KEM-768</span> and{' '}
              <span className="text-white font-medium">BLAKE3</span> with Zero-Knowledge Proofs.
            </motion.p>

            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.45, delay: 0.18 }}
              className="flex flex-wrap items-center gap-4 pt-3"
            >
              <Link
                to={primaryHref}
                className="aegis-gradient-btn px-7 py-3.5 rounded-full text-sm font-semibold text-white inline-flex items-center gap-2.5 transition-all"
              >
                <span>Start Your Vault</span>
                <ArrowRight className="w-4 h-4" />
              </Link>

              <a
                href="#architecture"
                className="px-6 py-3 rounded-full text-sm font-medium text-slate-100 bg-white/[0.04] hover:bg-white/[0.09] border border-white/15 backdrop-blur-md inline-flex items-center gap-3 transition"
              >
                <span>Learn More</span>
                <span className="w-6 h-6 rounded-full border border-violet-400/50 bg-violet-500/20 flex items-center justify-center text-violet-200">
                  <Play className="w-3 h-3 fill-current ml-0.5" />
                </span>
              </a>
            </motion.div>
          </div>

          {/* Right Live Interactive Crystal Shield Stage */}
          <div className="lg:col-span-6 relative flex items-center justify-center">
            {/* Multi-layered reactive aura */}
            <motion.div
              animate={{
                scale: [1, 1.07, 1],
                opacity: [0.6, 0.85, 0.6],
                x: tilt.x * 0.8,
                y: tilt.y * 0.8,
              }}
              transition={{ scale: { duration: 5, repeat: Infinity, ease: 'easeInOut' }, opacity: { duration: 5, repeat: Infinity, ease: 'easeInOut' } }}
              className="absolute inset-0 rounded-full blur-3xl pointer-events-none"
              style={{
                background:
                  'radial-gradient(circle at 50% 48%, rgba(168,100,247,0.42), rgba(243,181,145,0.24) 46%, transparent 72%)',
              }}
            />

            {/* Live rotating SVG orbital rings & pulsing core around the crystal shield */}
            <motion.div
              animate={{
                y: [0, -10, 0],
                rotateY: tilt.x * 0.5,
                rotateX: -tilt.y * 0.5,
              }}
              transition={{
                y: { duration: 5.5, repeat: Infinity, ease: 'easeInOut' },
                rotateY: { type: 'spring', stiffness: 120, damping: 18 },
                rotateX: { type: 'spring', stiffness: 120, damping: 18 },
              }}
              className="relative w-full max-w-[520px] aspect-square flex items-center justify-center"
            >
              {/* Live Orbiting Ring 1 (Tilted Ellipse) */}
              <div className="absolute inset-4 flex items-center justify-center pointer-events-none">
                <div
                  className="w-[88%] h-[36%] rounded-[100%] border border-violet-300/35 shadow-[0_0_24px_rgba(168,100,247,0.35)]"
                  style={{ transform: 'rotate(-16deg)' }}
                >
                  <div className="w-full h-full animate-orbit-slow relative">
                    <span className="absolute -top-1 left-1/2 w-2.5 h-2.5 rounded-full bg-peachaccent-300 shadow-[0_0_14px_#F5B895]" />
                  </div>
                </div>
              </div>

              {/* Live Orbiting Ring 2 (Counter-tilted Ellipse) */}
              <div className="absolute inset-4 flex items-center justify-center pointer-events-none">
                <div
                  className="w-[84%] h-[34%] rounded-[100%] border border-peachaccent-300/30 shadow-[0_0_20px_rgba(243,181,145,0.25)]"
                  style={{ transform: 'rotate(20deg)' }}
                >
                  <div className="w-full h-full animate-orbit-reverse relative">
                    <span className="absolute -bottom-1 left-1/2 w-2 h-2 rounded-full bg-violetaccent-300 shadow-[0_0_14px_#C49BFF]" />
                  </div>
                </div>
              </div>

              {/* Rising golden-peach pedestal energy beam */}
              <motion.div
                animate={{ opacity: [0.35, 0.72, 0.35], scaleY: [0.95, 1.08, 0.95] }}
                transition={{ duration: 3.6, repeat: Infinity, ease: 'easeInOut' }}
                className="absolute bottom-[16%] w-40 h-44 rounded-full blur-2xl pointer-events-none"
                style={{
                  background:
                    'radial-gradient(ellipse at 50% 80%, rgba(245,184,149,0.55), rgba(168,100,247,0.22) 55%, transparent 78%)',
                }}
              />

              <img
                src="/hero-shield.jpg"
                alt="Post-Quantum Crystal Shield & Pedestal"
                className="relative z-10 w-full h-full object-contain mix-blend-screen brightness-110 contrast-[1.18] select-none pointer-events-none"
                style={{
                  maskImage: 'radial-gradient(circle at 50% 48%, black 36%, transparent 72%)',
                  WebkitMaskImage:
                    'radial-gradient(circle at 50% 48%, black 36%, transparent 72%)',
                }}
              />
            </motion.div>
          </div>
        </section>

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 pb-10 text-center text-sm font-medium text-white">
          {([[Lock, 'Quantum', 'Resistant'], [Atom, 'Zero-Knowledge', 'Privacy'], [Zap, 'End-to-End', 'Encryption'], [Gem, 'BLAKE3', 'Integrity']] as const).map(([Icon, top, bottom]) => (
            <div key={top} className="flex flex-col items-center gap-1">
              <Icon className="w-7 h-7 mb-1 text-violetaccent-300" />
              <span>{top}</span>
              <span>{bottom}</span>
            </div>
          ))}
        </div>

        {/* Features Strip (peeks into initial viewport fold just like the reference) */}
        <section id="features" className="pt-4 pb-14 border-t border-white/[0.08] space-y-10">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {FEATURE_CARDS.map((card, i) => {
              const Icon = card.icon;
              return (
                <motion.div
                  key={card.name}
                  initial={{ opacity: 0, y: 16 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  viewport={{ once: true, amount: 0.2 }}
                  transition={{ delay: i * 0.06 }}
                  whileHover={{ y: -4 }}
                  className="glass-panel rounded-2xl p-6 hover:border-violet-400/35 transition group"
                >
                  <div
                    className={`w-11 h-11 rounded-xl bg-gradient-to-br border flex items-center justify-center mb-4 transition-transform group-hover:scale-105 ${card.glow}`}
                  >
                    <Icon className="w-5 h-5" />
                  </div>
                  <h3 className="text-base font-semibold text-white">{card.name}</h3>
                  <div className="text-xs font-mono text-peachaccent-300/90 mt-0.5">{card.tag}</div>
                  <p className="text-xs text-slate-300/90 mt-3 leading-relaxed">{card.desc}</p>
                </motion.div>
              );
            })}
          </div>
        </section>

        {/* Interactive Architecture Section */}
        <section id="architecture" className="py-14 space-y-6">
          <div className="max-w-2xl">
            <div className="text-xs font-mono uppercase tracking-wider text-peachaccent-300">
              End-to-End Trust Boundaries
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold text-white mt-1">
              Cryptographic Architecture & Data Flow
            </h2>
            <p className="text-sm text-slate-300 mt-2">
              Explore how plaintext stays isolated inside your browser while encrypted chunks,
              ML-KEM-768 envelopes, and Poseidon commitments flow to untrusted storage.
            </p>
          </div>

          <CryptoPipelineAnimation />
        </section>

        {/* Security Posture Comparison */}
        <section id="security" className="py-14 grid grid-cols-1 lg:grid-cols-2 gap-8 items-start">
          <div className="glass-panel rounded-2xl p-6 sm:p-7 space-y-5">
            <div className="flex items-center gap-2 text-xs font-mono text-violetaccent-300 uppercase tracking-wider">
              <ShieldCheck className="w-4 h-4" />
              <span>Zero-Knowledge Cryptographic Guarantees</span>
            </div>
            <div className="space-y-4">
              {[
                [
                  '1. Local ML-KEM-768 Identity',
                  'Your browser generates a NIST FIPS 203 ML-KEM-768 keypair (1184B public / 2400B secret) and seals private keys with Argon2id inside IndexedDB.',
                ],
                [
                  '2. Chunked AEAD + Index-Bound AAD',
                  'Files split into independent encrypted chunks with unique 192-bit nonces and canonical AAD preventing reordering, substitution, or truncation.',
                ],
                [
                  '3. Post-Quantum Sharing & Rotation',
                  'Sharing encapsulates the FEK under the recipient’s ML-KEM-768 public key; device key rotation re-wraps envelopes without exposing keys to the server.',
                ],
                [
                  '4. Private Groth16 Verification',
                  'Generate BN128 SNARK proofs for a fresh verifier challenge nonce without disclosing BLAKE3 file hashes or secret salts.',
                ],
              ].map(([title, desc]) => (
                <div key={title} className="flex items-start gap-3">
                  <CheckCircle2 className="w-4 h-4 text-peachaccent-300 shrink-0 mt-1" />
                  <div>
                    <div className="text-sm font-medium text-white">{title}</div>
                    <div className="text-xs text-slate-300/90 mt-0.5 leading-relaxed">{desc}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="glass-panel rounded-2xl p-6 sm:p-7 overflow-hidden">
            <div className="text-xs font-mono text-peachaccent-300 uppercase tracking-wider mb-4">
              Security Posture Comparison
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-slate-400">
                    <th className="py-2.5 pr-3 font-medium">Dimension</th>
                    <th className="py-2.5 pr-3 font-medium">Legacy Cloud</th>
                    <th className="py-2.5 font-medium text-violetaccent-300">AegisPQ Vault</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {COMPARISON_ROWS.map(([dim, legacy, pq]) => (
                    <tr key={dim}>
                      <td className="py-3 pr-3 font-medium text-white">{dim}</td>
                      <td className="py-3 pr-3 text-slate-400">{legacy}</td>
                      <td className="py-3 text-peachaccent-300">{pq}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* FAQ */}
        <section id="faq" className="py-14 pb-24 max-w-3xl mx-auto space-y-6">
          <div className="text-center">
            <div className="text-xs font-mono uppercase tracking-wider text-violetaccent-300">
              Frequently Asked Questions
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold text-white mt-1">
              Cryptographic Guarantees & Limits
            </h2>
          </div>

          <div className="space-y-3">
            {FAQS.map((item, idx) => {
              const isOpen = openFaq === idx;
              return (
                <div key={item.q} className="glass-panel rounded-xl overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setOpenFaq(isOpen ? null : idx)}
                    className="w-full px-5 py-4 flex items-center justify-between gap-4 text-left"
                  >
                    <span className="text-sm font-semibold text-white">{item.q}</span>
                    <ChevronDown
                      className={`w-4 h-4 text-slate-400 transition-transform ${
                        isOpen ? 'rotate-180 text-peachaccent-300' : ''
                      }`}
                    />
                  </button>
                  {isOpen && (
                    <div className="px-5 pb-4 text-xs text-slate-300 leading-relaxed border-t border-white/[0.06] pt-3">
                      {item.a}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      </main>
    </div>
  );
}
