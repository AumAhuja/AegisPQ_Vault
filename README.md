# Post-Quantum Zero-Knowledge Secure Cloud Storage (AegisPQ Vault)

A functional, full-stack prototype of a **post-quantum-ready, zero-knowledge cloud storage platform** built around real client-side cryptography, NIST FIPS 203 post-quantum key encapsulation, streaming BLAKE3 integrity verification, and browser-executable Groth16 Zero-Knowledge Proofs.

---

## 1. Core Cryptographic Stack

| Layer | Algorithm / Protocol | Implementation | Security Role |
|---|---|---|---|
| **Authenticated Symmetric Encryption** | XChaCha20-Poly1305-IETF | `libsodium-wrappers` | 256-bit random per-file FEKs, unique 192-bit nonces per chunk, canonical AAD binding (`fileId`, `version`, `chunkIndex`, `totalChunks`) |
| **Post-Quantum Key Encapsulation** | ML-KEM-768 (FIPS 203) | `@noble/post-quantum/ml-kem` | Level-3 lattice KEM protecting FEKs against Harvest-Now-Decrypt-Later quantum adversaries |
| **Key Derivation** | HKDF-SHA-256 & Argon2id | `@noble/hashes` | Domain-separated wrapping key derivation + memory-hard client keystore KEK & server auth hashing |
| **Cryptographic Integrity** | BLAKE3 (256-bit) | `hash-wasm` | Streaming plaintext & ciphertext hashing, per-chunk & full-file reconstruction checks |
| **Zero-Knowledge Proofs** | Groth16 (BN128) + Poseidon | `circom2` + `circomlib` + `snarkjs` | Client-side SNARK proving knowledge of committed BLAKE3 digest & file secret bound to `fileId` and a fresh `challengeNonce` |

---

## 2. Project Structure

```
├── crypto-engine/            # @pqc/crypto-engine (XChaCha20-Poly1305, ML-KEM-768, BLAKE3, Keystore, Chunked Manifests)
├── zk-system/                # @pqc/zk-system (Circom circuit, Powers of Tau + Groth16 setup, prover & verifier)
├── backend/                  # @pqc/backend (Fastify + TypeScript + Swagger/OpenAPI + Postgres/SQLite + MinIO/Local)
├── frontend/                 # @pqc/frontend (React + Vite + Tailwind + Framer Motion + IndexedDB Encrypted Keystore)
├── database/migrations/      # Portable PostgreSQL 16 + SQLite schema (001_init.sql)
├── infrastructure/           # Dockerfiles, Nginx reverse proxy, MinIO bucket bootstrap
├── tests/                    # Vitest (unit KATs, integration, security/leakage) + Playwright E2E
├── docs/                     # Architecture, Cryptography, Threat Model, ZK Circuit, Schema, API docs
├── docker-compose.yml        # PostgreSQL 16 + MinIO + Backend + Frontend containerized stack
└── .env.example              # Environment configuration template
```

Detailed documentation is located in [`docs/`](docs/):
- [System Architecture & Data Flows](docs/ARCHITECTURE.md)
- [Cryptographic Architecture & Key Lifecycle](docs/CRYPTOGRAPHY.md)
- [Threat Model & Security Limitations](docs/THREAT_MODEL.md)
- [Zero-Knowledge Circuit Specification](docs/ZK_CIRCUIT.md)
- [Database Schema](docs/DATABASE_SCHEMA.md)
- [API Documentation](docs/API.md)

---

## 3. Prerequisites & Installation

- **Node.js** `>= 22.0.0` (tested on Node v24.14.0; uses built-in `node:sqlite` for zero-Docker local mode)
- **npm** `>= 10`
- *(Optional for production/container mode)* **Docker & Docker Compose** (runs PostgreSQL 16 + MinIO S3)

### Install & Build Locally
```bash
# 1. Install all workspace dependencies
npm install

# 2. Build the cryptographic engine, compile Circom + Groth16 setup, and build all workspaces
npm --workspace=@pqc/crypto-engine run build
npm run zk:setup
npm run build
```

---

## 4. Running the Application

### Option A: Local Development Mode (SQLite + Local Encrypted Blob Store)
No external database or Docker required:
```bash
cp .env.example .env
# Terminal 1: Start Backend API (http://127.0.0.1:4000, Swagger at /docs)
npm run dev:backend

# Terminal 2: Start Frontend UI (http://localhost:5173)
npm run dev:frontend
```

### Option B: Docker Compose Stack (PostgreSQL 16 + MinIO S3 + Nginx)
```bash
docker compose up --build
```
- Frontend UI: `http://localhost:5173`
- Backend API & OpenAPI Docs: `http://localhost:4000/docs`
- MinIO Console: `http://localhost:9001`

---

## 5. Running the Automated Test Suite

```bash
# Generate & verify Groth16 ZK test vectors
npm --workspace=@pqc/zk-system run vectors

# Run all Unit (KATs), Integration, and Security/Leakage tests
npm test

# Run individual test suites
npm run test:unit
npm run test:integration
npm run test:security

# Run Playwright End-to-End Browser Tests
npm run test:e2e
```

---

## 6. Local Demonstration Walkthrough

1. Open `http://localhost:5173` and click **Generate Post-Quantum Identity**.
2. Register a new account (e.g. `alice@pqzk.local`, password `StrongPassword#2026`, Vault Passphrase `VaultSecret#2026`).
   - Your browser generates a FIPS 203 ML-KEM-768 keypair (`1184B` public / `2400B` secret), encrypts the private key using Argon2id + XChaCha20-Poly1305 into **IndexedDB** (never `localStorage`), and gives you a one-time **256-bit Recovery Key** + client-encrypted Recovery Capsule.
3. Go to **My Vault**, drag & drop a file to encrypt it locally into XChaCha20-Poly1305 chunks with BLAKE3 digests and an ML-KEM-768 wrapped FEK.
4. Click **Eye (Preview)** or **Download** to verify Poly1305 + BLAKE3 integrity locally before viewing plaintext.
5. Go to **ZK Verification**, select your file, and click **Generate & Verify ZK Proof** to execute `snarkjs.groth16.fullProve` in the browser and verify against `verification_key.json`.
6. Register a second user (`bob@pqzk.local`) in another browser/incognito window, return to Alice's Vault, click **Share**, enter Bob's email, and watch Alice wrap the FEK using Bob's ML-KEM-768 public key (and test **Revoke**).
7. Visit **Security Center** to run simulated bit-flip, chunk-reordering, and wrong-key attacks (explicitly tagged `SIMULATED` in the hash-chained **Audit Logs**), and **Key Management** to rotate your ML-KEM-768 keypair.

---

## 7. Security Limitations (Explicit Scope)
- Passing automated tests and known-answer vectors verifies functional correctness of the implemented prototype, **not** a formal third-party cryptographic audit.
- Groth16 proving keys generated by `npm run zk:setup` use local entropy for single-party development setup; production deployments require a multi-party computation (MPC) Phase 2 ceremony.
- The ZK circuit proves knowledge of `(BLAKE3 digest, file secret, salt)` matching the published Poseidon commitment bound to `fileId` and `challengeNonce`; ciphertext-to-plaintext equivalence is enforced via XChaCha20-Poly1305 AEAD + client BLAKE3 verification rather than inside R1CS constraints.
- Always deploy behind TLS 1.3 in production.
