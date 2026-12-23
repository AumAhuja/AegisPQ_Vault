# Threat Model & Security Limitations

## 1. Protected Threats & Mitigations

| Threat | Mitigation |
|---|---|
| **Server-side DB or Object Storage Breach** | Server stores only XChaCha20-Poly1305 ciphertexts, ML-KEM-768 ciphertexts, and Argon2id password hashes. Plaintext files, filenames, FEKs, and ML-KEM private keys never leave the client. |
| **Harvest-Now, Decrypt-Later (Quantum Adversary)** | Key encapsulation uses NIST FIPS 203 ML-KEM-768 (lattice-based, quantum-resistant at Security Level 3) paired with 256-bit symmetric XChaCha20-Poly1305 and 256-bit BLAKE3. |
| **Ciphertext or Chunk Tampering** | Every chunk and manifest carries a Poly1305 authentication tag over ciphertext + AAD (`fileId`, `version`, `chunkIndex`, `totalChunks`). Any bit flip fails decryption. |
| **Chunk Reordering, Deletion, or Substitution** | Chunk index and file ID are bound into AEAD AAD and verified against the encrypted manifest before file reconstruction. |
| **Replay of ZK Proofs** | Groth16 proofs bind a fresh verifier-supplied `challengeNonce` and `fileIdField` into `sessionTag = Poseidon(commitment, challengeNonce)`. |
| **Audit Log Tampering** | Security audit logs use an append-only SHA-256 hash chain (`prev_entry_hash -> entry_hash`) with strict server-side secret redaction. |

## 2. Explicit Security Limitations (Honest Scope)
1. **Browser JS Runtime Trust**: Like all web-based E2EE apps, a compromised web server serving malicious JS or XSS could tamper with client code. Production deployments should pin SRI hashes, strict CSP, or ship desktop/extension clients.
2. **Groth16 Trusted Setup**: Groth16 requires a circuit-specific trusted setup (`zkey`). This repository provides a reproducible local setup script; production deployments must run a multi-party ceremony (MPC) for Phase 2.
3. **ZK Circuit Scope**: The ZK circuit proves knowledge of `(BLAKE3 digest, file secret, salt)` matching a stored Poseidon commitment, NOT that an arbitrary ciphertext stored in S3 decrypts to that digest inside the SNARK.
4. **Revocation vs. Previously Downloaded Keys**: Revoking a user's envelope prevents future server downloads, but if a former recipient already downloaded and saved the plaintext or `FEK`, full cryptographic exclusion of future versions requires rotating the file's `FEK` (`Rotate File Key`).
5. **Authentication Transport**: Local demo uses HTTP on localhost; production deployments MUST terminate TLS 1.3 at the edge.
6. **Prototype Audit Status**: Passing automated tests and KAT vectors demonstrates correctness of implemented paths, not a formal third-party cryptographic audit.
