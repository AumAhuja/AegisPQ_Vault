# Cryptographic Architecture & Key Lifecycle

## 1. Primitive Selection & Standards Alignment

| Purpose | Algorithm | Library | Parameters |
|---|---|---|---|
| Authenticated Encryption | XChaCha20-Poly1305-IETF | `libsodium-wrappers` | 256-bit key, 192-bit nonce, 128-bit Poly1305 tag |
| Post-Quantum KEM | ML-KEM-768 | `@noble/post-quantum/ml-kem.js` (FIPS 203) | 1184B pk, 2400B sk, 1088B ct, 32B ss |
| Key Derivation | HKDF-SHA-256 | `@noble/hashes/hkdf.js` + `sha2.js` | Explicit domain separation `info` strings |
| File & Chunk Hashing | BLAKE3 | `hash-wasm` (WASM streaming BLAKE3) | 256-bit (32-byte) digest |
| Password & KEK Hashing | Argon2id (`ALG_ARGON2ID13`) | `libsodium-wrappers` | Memory-hard interactive/moderate params |
| Zero-Knowledge Proofs | Groth16 over BN128 + Poseidon | `circom2` + `circomlib` + `snarkjs` | ~1,200 R1CS constraints |

---

## 2. Authenticated Encryption (XChaCha20-Poly1305)
- Every file receives a fresh 32-byte File Encryption Key (`FEK`) generated via `sodium.crypto_aead_xchacha20poly1305_ietf_keygen()`.
- Every chunk, manifest, and metadata envelope receives a fresh 24-byte (192-bit) nonce via `sodium.randombytes_buf(24)`.
- **AAD Binding**: Every AEAD operation binds canonical JSON AAD (`pqzk-v1`):
  - Chunks: `{"proto":"pqzk-v1","kind":"chunk","fileId":"...","version":1,"chunkIndex":0,"totalChunks":4}`
  - Manifest: `{"proto":"pqzk-v1","kind":"manifest","fileId":"...","version":1}`
  - Metadata: `{"proto":"pqzk-v1","kind":"metadata","fileId":"...","version":1}`
  - Key Wrap: `{"proto":"pqzk-v1","kind":"fek-wrap","fileId":"...","fileVersion":1,"keyVersion":1,"recipientDeviceId":"..."}`
- Modifying a single bit of ciphertext, nonce, chunk index, version, or file ID causes Poly1305 authentication failure before any plaintext is returned.

---

## 3. Post-Quantum Key Encapsulation (ML-KEM-768) & Wrapping
ML-KEM-768 is strictly used for key encapsulation—never to encrypt file payloads directly.
1. Recipient device publishes `(kemPublicKey, keyVersion, keyFingerprint = SHA256/BLAKE3 prefix)`.
2. Sender validates public key byte length (`1184` bytes) and runs `ml_kem768.encapsulate(pk)` -> `{ cipherText (1088B), sharedSecret (32B) }`.
3. Sender derives a 256-bit wrapping key using HKDF-SHA-256:
   - `salt`: random 32-byte salt or deterministic envelope salt (`fileId || deviceId || keyVersion`) — we use a random 16-byte/32-byte or envelope-bound domain info + `PQZK-Storage-v1|ML-KEM-768|FEK-Wrap`.
4. Sender encrypts the 32-byte `FEK` with XChaCha20-Poly1305 under `wrappingKey`.
5. Only `{ cipherText, wrapNonce, wrappedFek }` is transmitted to the server.

---

## 4. Key Lifecycle, Storage, Rotation & Recovery

### Client-Side Storage (Zero `localStorage` Private Keys)
- Private ML-KEM-768 secret keys (`2400` bytes) are **never** stored in `localStorage`, cookies, server databases, or logs.
- On the browser, the secret key bundle is encrypted at rest using XChaCha20-Poly1305 with a `KEK` derived from the user's Vault Passphrase via **Argon2id** (`crypto_pwhash`) and a 16-byte random salt, then stored in **IndexedDB** (`pqzk-vault-keystore`).
- Decrypted keys exist only in volatile JavaScript memory while the vault is unlocked and are zeroed (`memzero`) on lock/logout.

### Recovery Without a Server Backdoor
- During account/vault setup, the client generates a 256-bit **Master Recovery Key** (formatted as a human-readable recovery phrase / hex-segmented key).
- Using `HKDF-SHA-256(recoveryKey, salt, "PQZK-Storage-v1|RecoveryCapsule")`, the client encrypts the device's ML-KEM-768 private key bundle into an **Encrypted Recovery Capsule**.
- The capsule ciphertext may be downloaded locally AND optionally backed up on the server (`users.recovery_capsule_b64`). Because the server never receives the 256-bit Recovery Key, **the server cannot decrypt the capsule**.
- **Trade-off**: True zero-knowledge requires accepting that if a user loses both all unlocked devices/passphrases AND their offline 256-bit Recovery Key, their files are permanently unrecoverable.

### Key Rotation & Revocation
1. **Device ML-KEM Rotation**: Client generates a new ML-KEM-768 keypair (`keyVersion + 1`), decapsulates active file envelopes using the prior key, and re-wraps each `FEK` under the new public key.
2. **Full File Key Rotation**: Client decrypts chunks, generates a brand new `FEK` + new nonces + `version + 1`, re-encrypts all chunks, and issues new envelopes (used when revoking a previously shared collaborator who may have cached an old `FEK`).
3. **Share Revocation**: Server deletes/marks `revoked = 1` on the recipient's `key_envelopes` row immediately. For strongest forward secrecy against a recipient who previously downloaded the old `FEK`, the UI offers one-click **Revoke + Rotate File Key**.
