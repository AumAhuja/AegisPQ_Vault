# Zero-Knowledge Proof Circuit Specification

## 1. Circuit: `FileIntegrityCommitment` (`zk-system/circuits/file_commitment.circom`)
- **Proof System**: Groth16 over BN128 (`snarkjs`)
- **Hash Primitive**: Poseidon (BN128 scalar field-friendly algebraic hash from `circomlib`)

## 2. Signal Layout

### Private Inputs (Witness — Never Sent to Server or Verifier)
- `digestHi`: Upper 128 bits of the file's 256-bit BLAKE3 digest
- `digestLo`: Lower 128 bits of the file's 256-bit BLAKE3 digest
- `secretHi`: Upper 128 bits of the client's 256-bit ZK file secret (derived via HKDF from FEK + salt, distinct from raw FEK)
- `secretLo`: Lower 128 bits of the client's 256-bit ZK file secret
- `nonceSalt`: 128-bit random blinding salt

### Public Inputs & Outputs
- `fileIdField` (Public Input): Lower 128 bits of `BLAKE3(fileId)` binding the commitment to a unique file record
- `challengeNonce` (Public Input): 128-bit challenge nonce preventing proof replay across sessions
- `commitment` (Public Output): `Poseidon(6)([digestHi, digestLo, secretHi, secretLo, nonceSalt, fileIdField])`
- `sessionTag` (Public Output): `Poseidon(3)([commitment, challengeNonce, secretLo])` — binds the prover's secret and challenge to this proof without revealing `secretLo`

### Range Constraints
Each 128-bit limb (`digestHi`, `digestLo`, `secretHi`, `secretLo`, `nonceSalt`) is constrained via `Num2Bits(128)` so field arithmetic cannot wrap modulo the BN128 prime $r$.

## 3. What This Circuit Proves vs. What It Does NOT Prove

### What It Proves
- The prover possesses a valid 256-bit digest `(digestHi, digestLo)`, a 256-bit secret `(secretHi, secretLo)`, and a 128-bit blinding salt `nonceSalt` whose `Poseidon(6)` hash under `fileIdField` equals the published `commitment`.
- The proof is freshly bound to `challengeNonce` via `sessionTag`, proving active possession of the witness without disclosing the BLAKE3 digest, the file secret, or the salt.

### What It Does NOT Prove
- **It does NOT prove inside the SNARK that the XChaCha20-Poly1305 ciphertext stored in MinIO decrypts to that BLAKE3 digest.** Doing so would require evaluating XChaCha20-Poly1305 and full-file streaming BLAKE3 inside R1CS constraints (millions of constraints per megabyte).
- Instead, **ciphertext-to-plaintext integrity** is guaranteed by XChaCha20-Poly1305 AEAD tags + client-side BLAKE3 verification upon decryption, while the **ZK proof** enables privacy-preserving ownership/commitment verification without exposing the underlying BLAKE3 hash or file secret to third-party verifiers or the storage server.
