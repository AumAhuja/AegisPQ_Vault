# Database Schema Documentation

Schema source: [`database/migrations/001_init.sql`](../database/migrations/001_init.sql)

## Tables
1. `users`: Stores account identity, Argon2id password hash (`password_hash`), and optional client-encrypted recovery capsule (`recovery_capsule_b64`, encrypted with client-only 256-bit recovery key).
2. `devices`: Stores enrolled devices per user, their ML-KEM-768 public key (`kem_public_key_b64`), public key fingerprint, `key_version`, and revocation status.
3. `key_rotation_history`: Append record of device ML-KEM key rotations (`old_key_version -> new_key_version`, fingerprints, scope, file count).
4. `folders`: Folder hierarchy owned by users.
5. `files`: Encrypted file metadata envelope (`encrypted_metadata_b64`, `encrypted_metadata_nonce_b64`), encrypted manifest (`encrypted_manifest_b64`, `encrypted_manifest_nonce_b64`), algorithm identifiers (`XChaCha20-Poly1305`, `ML-KEM-768`, `BLAKE3`), chunk counts, and public ZK commitment status. Plaintext filenames and plaintext BLAKE3 digests are **never** stored here.
6. `file_chunks`: Per-chunk object storage key (`object_key`), 192-bit nonce (`nonce_b64`), ciphertext size, and ciphertext BLAKE3 hash for transport verification.
7. `key_envelopes`: Per-(file, recipient device, file_version) ML-KEM-768 ciphertext + XChaCha20-Poly1305 wrapped FEK + permission (`read`/`write`) + `revoked` flag.
8. `zk_proofs`: Stored Groth16 proofs (`proof_json`), public signals, challenge nonces, and verification outcomes.
9. `security_audit_logs`: Append-only hash-chained security event ledger (`sequence_num`, `prev_entry_hash`, `entry_hash`, `is_simulated`).
