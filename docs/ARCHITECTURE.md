# System Architecture — Post-Quantum Zero-Knowledge Secure Cloud Storage

## 1. Overview
This platform implements a zero-knowledge, post-quantum-ready cloud storage system in which **all plaintext files, plaintext filenames/metadata, file encryption keys (FEKs), private ML-KEM-768 keys, and zero-knowledge private witnesses remain exclusively on the client**.

The server functions purely as an authenticated, untrusted-for-confidentiality custodian of:
- Encrypted file chunks (XChaCha20-Poly1305 ciphertexts)
- Encrypted file manifests and encrypted metadata envelopes
- Post-quantum key envelopes (ML-KEM-768 ciphertexts + wrapped FEKs)
- Public ML-KEM-768 device keys and fingerprints
- Public Zero-Knowledge commitments and Groth16 proofs
- Tamper-evident hash-chained security audit logs

---

## 2. Layered Architecture

```
+-----------------------------------------------------------------------------+
| 1. Presentation Layer (React + TypeScript + Tailwind + Framer Motion)       |
|    Landing, Auth/Enrollment, Dashboard, Vault, Security Center, ZK Verifier |
|    Key Management, Audit Logs, Settings                                     |
+-----------------------------------------------------------------------------+
       |                              |                              |
       v                              v                              v
+-------------------------+  +----------------------+  +----------------------+
| 2. Client Crypto Engine |  | 3. Key Management    |  | 4. ZK Proof Layer    |
|  - XChaCha20-Poly1305   |  |  - Argon2id KEK      |  |  - Circom Groth16    |
|  - ML-KEM-768 (FIPS203) |  |  - Encrypted IDB     |  |  - Poseidon(6) & (2) |
|  - HKDF-SHA-256         |  |  - Recovery Capsule  |  |  - snarkjs Prover    |
|  - BLAKE3 Streaming     |  |  - Rotation/Sharing  |  |  - Local Witness Gen |
+-------------------------+  +----------------------+  +----------------------+
       |                                                             |
       +---------------------------- HTTPS / REST -------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 5. Authentication & Authorization Layer                                     |
|    Argon2id Password Verification | Signed Bearer Sessions | Device Binding |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
| 6. Backend API Layer (Fastify + TypeScript + Zod + OpenAPI)                 |
|    Upload Init/Chunk/Finalize | Envelope Delivery | Sharing | ZKP Verifier  |
+-----------------------------------------------------------------------------+
       |                              |                              |
       v                              v                              v
+-------------------------+  +----------------------+  +----------------------+
| 7. Metadata Database    |  | 8. Encrypted Object  |  | 9. Security Audit    |
|  PostgreSQL 16 (prod)   |  |    Storage           |  |    Layer             |
|  SQLite (local dev)     |  |  MinIO S3 (prod)     |  |  Append-only Hash    |
|  No plaintext or keys   |  |  Local Blob (dev)    |  |  Chained Event Log   |
+-------------------------+  +----------------------+  +----------------------+
```

---

## 3. Trust Boundaries & Data Flows

### Trust Boundary A: Client Device vs. Cloud Server
- **Trusted (Client):** Browser memory (while unlocked), IndexedDB encrypted keystore (ciphertext only at rest), WebAssembly crypto primitives (`libsodium-wrappers`, `@noble/post-quantum`, `hash-wasm`, `snarkjs`).
- **Untrusted for Confidentiality (Cloud Server / Storage Provider):** Backend API, PostgreSQL, MinIO. Assumed honest-but-curious or potentially compromised for data exfiltration and passive quantum harvest-now-decrypt-later (HNDL) capture.
- **Trusted for Availability & Access Enforcement (Backend):** Enforces session auth, device ownership checks, envelope ACLs, and hash-chained audit logging. Even if bypassed, attackers obtain only AEAD ciphertexts and ML-KEM-768 ciphertexts.

### Upload Data Flow
```
User selects file
 -> Client computes streaming BLAKE3 digest over plaintext bytes
 -> Client generates random 256-bit FEK (CSPRNG via libsodium)
 -> Client splits file into fixed chunks (e.g., 1 MiB)
 -> For each chunk i:
      - Generate unique 192-bit nonce
      - Build canonical AAD: { fileId, version, kind: "chunk", chunkIndex: i, totalChunks }
      - Encrypt chunk with XChaCha20-Poly1305(FEK, nonce, AAD)
      - Compute BLAKE3(ciphertext) for transport integrity
 -> Client builds plaintext manifest JSON (originalName, mimeType, size, blake3Digest, chunk nonces & hashes)
 -> Client encrypts manifest & lightweight metadata with FEK + unique 192-bit nonces + domain AAD
 -> Client encapsulates shared secret using recipient ML-KEM-768 public key(s)
 -> Client derives wrappingKey via HKDF-SHA-256(sharedSecret, salt, info)
 -> Client wraps FEK with XChaCha20-Poly1305(wrappingKey, wrapNonce, wrapAAD)
 -> Client computes Poseidon ZK commitment over (BLAKE3 digest, ZK file secret, blinding salt, fileIdField)
 -> Client uploads encrypted chunks, encrypted manifest, encrypted metadata, KEM ciphertext, wrapped FEK, and public ZK commitment
 -> Server stores opaque blobs in MinIO/ObjectStore and metadata in PostgreSQL/SQLite
```

### Download & Verification Data Flow
```
User requests file download
 -> Server verifies session + active non-revoked key envelope for user/device
 -> Server streams encrypted chunks, encrypted manifest, and key envelope to client
 -> Client decapsulates ML-KEM-768 ciphertext using local private key -> sharedSecret
 -> Client derives wrappingKey via HKDF-SHA-256
 -> Client unwraps FEK using XChaCha20-Poly1305(wrappingKey, wrapNonce, wrapAAD)
 -> Client decrypts encrypted manifest and validates totalChunks, version, and chunk metadata
 -> For each chunk i = 0 .. totalChunks - 1:
      - Verify no missing, duplicated, or out-of-order chunk index
      - Decrypt chunk with XChaCha20-Poly1305(FEK, chunk.nonce, expectedAAD) (Poly1305 rejects any tampering)
      - Compute BLAKE3(decryptedChunk) and verify against manifest.chunks[i].plaintextBlake3
 -> Client computes full-file BLAKE3 digest across reconstructed plaintext
 -> Client compares reconstructed BLAKE3 == manifest.blake3DigestHex
 -> Client displays verified integrity status and releases plaintext file to user
```
