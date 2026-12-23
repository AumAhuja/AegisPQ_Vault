-- ==============================================================================
-- Post-Quantum Zero-Knowledge Secure Cloud Storage — Relational Metadata Schema
-- Compatible with PostgreSQL 16+ and SQLite (via node:sqlite local adapter).
--
-- SECURITY INVARIANT:
-- This database MUST NEVER store plaintext file contents, plaintext file
-- encryption keys (FEKs), private ML-KEM-768 keys, master passphrases,
-- plaintext file BLAKE3 hashes, or private ZK witnesses.
-- ==============================================================================

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  recovery_capsule_b64 TEXT,
  recovery_capsule_salt_b64 TEXT,
  recovery_capsule_nonce_b64 TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  kem_algorithm TEXT NOT NULL DEFAULT 'ML-KEM-768',
  kem_public_key_b64 TEXT NOT NULL,
  key_fingerprint TEXT NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  is_revoked INTEGER NOT NULL DEFAULT 0,
  last_seen_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);

CREATE TABLE IF NOT EXISTS key_rotation_history (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  old_key_version INTEGER NOT NULL,
  new_key_version INTEGER NOT NULL,
  old_fingerprint TEXT NOT NULL,
  new_fingerprint TEXT NOT NULL,
  rotation_scope TEXT NOT NULL,
  rotated_file_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS folders (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  parent_id TEXT REFERENCES folders(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_folders_owner ON folders(owner_id);

CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
  encrypted_metadata_b64 TEXT NOT NULL,
  encrypted_metadata_nonce_b64 TEXT NOT NULL,
  encrypted_manifest_b64 TEXT,
  encrypted_manifest_nonce_b64 TEXT,
  aead_algorithm TEXT NOT NULL DEFAULT 'XChaCha20-Poly1305',
  kem_algorithm TEXT NOT NULL DEFAULT 'ML-KEM-768',
  hash_algorithm TEXT NOT NULL DEFAULT 'BLAKE3',
  version INTEGER NOT NULL DEFAULT 1,
  key_version INTEGER NOT NULL DEFAULT 1,
  chunk_size INTEGER NOT NULL,
  total_chunks INTEGER NOT NULL,
  encrypted_total_bytes INTEGER NOT NULL DEFAULT 0,
  upload_status TEXT NOT NULL DEFAULT 'uploading',
  zk_commitment TEXT,
  zk_file_id_field TEXT,
  zk_status TEXT NOT NULL DEFAULT 'unverified',
  zk_verified_at TEXT,
  non_sensitive_label TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_owner ON files(owner_id);
CREATE INDEX IF NOT EXISTS idx_files_folder ON files(folder_id);

CREATE TABLE IF NOT EXISTS file_chunks (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  chunk_index INTEGER NOT NULL,
  object_key TEXT NOT NULL,
  nonce_b64 TEXT NOT NULL,
  ciphertext_bytes INTEGER NOT NULL,
  ciphertext_blake3 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(file_id, version, chunk_index)
);

CREATE INDEX IF NOT EXISTS idx_chunks_file ON file_chunks(file_id, version);

CREATE TABLE IF NOT EXISTS key_envelopes (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  granted_by_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission TEXT NOT NULL DEFAULT 'read',
  kem_algorithm TEXT NOT NULL DEFAULT 'ML-KEM-768',
  kem_ciphertext_b64 TEXT NOT NULL,
  wrap_nonce_b64 TEXT NOT NULL,
  wrapped_fek_b64 TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  file_version INTEGER NOT NULL DEFAULT 1,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(file_id, recipient_device_id, file_version)
);

CREATE INDEX IF NOT EXISTS idx_envelopes_recipient ON key_envelopes(recipient_user_id, revoked);
CREATE INDEX IF NOT EXISTS idx_envelopes_file ON key_envelopes(file_id, revoked);

CREATE TABLE IF NOT EXISTS zk_proofs (
  id TEXT PRIMARY KEY,
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  prover_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  commitment TEXT NOT NULL,
  file_id_field TEXT NOT NULL,
  challenge_nonce TEXT NOT NULL,
  session_tag TEXT NOT NULL,
  proof_json TEXT NOT NULL,
  public_signals_json TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  verifier_note TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_zk_file ON zk_proofs(file_id);

-- Append-only security audit log. Updates/deletes are forbidden by application policy.
CREATE TABLE IF NOT EXISTS security_audit_logs (
  id TEXT PRIMARY KEY,
  sequence_num INTEGER NOT NULL,
  actor_user_id TEXT,
  actor_device_id TEXT,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  is_simulated INTEGER NOT NULL DEFAULT 0,
  resource_type TEXT,
  resource_id TEXT,
  details_json TEXT NOT NULL,
  prev_entry_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  ip_address TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON security_audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON security_audit_logs(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_type ON security_audit_logs(event_type);
