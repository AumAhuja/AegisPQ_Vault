# REST API & OpenAPI Documentation

When the backend is running, interactive Swagger/OpenAPI documentation is served at:
- `GET /docs` (Swagger UI)
- `GET /docs/json` (OpenAPI 3.x specification)

## Endpoint Summary (`/api/v1`)
- `GET /health` — Health & active driver status (`dbDriver`, `storageDriver`, `zkReady`)
- `POST /auth/register` — Register user (Argon2id password hash) + enroll initial ML-KEM-768 device
- `POST /auth/login` — Authenticate user + issue Bearer JWT + return enrolled devices
- `GET /auth/me` — Current authenticated user profile & devices
- `PUT /auth/recovery-capsule` — Store client-encrypted recovery capsule (zero server decryption capability)
- `GET /auth/recovery-capsule` — Fetch encrypted recovery capsule for new-device recovery
- `GET /devices` — List user's enrolled devices
- `POST /devices` — Enroll a new device with ML-KEM-768 public key & fingerprint
- `POST /devices/:deviceId/rotate` — Rotate device ML-KEM-768 public key + re-wrap envelopes atomically
- `DELETE /devices/:deviceId` — Revoke a device
- `GET /keys/users/lookup?email=...` — Look up recipient's active ML-KEM-768 public keys & fingerprints for sharing
- `GET /keys/rotation-history` — View key rotation history
- `GET /folders` / `POST /folders` / `DELETE /folders/:folderId` — Manage vault folders
- `GET /files` — List accessible files (owned + shared) with wrapped key envelopes for caller's device
- `POST /files/init` — Initialize chunked encrypted file upload
- `PUT /files/:fileId/chunks/:chunkIndex` — Upload encrypted chunk binary + nonce + ciphertext BLAKE3
- `POST /files/:fileId/finalize` — Attach encrypted manifest, key envelope(s), and optional ZK commitment
- `GET /files/:fileId` — Retrieve file metadata, encrypted manifest, and caller's key envelope
- `GET /files/:fileId/chunks/:chunkIndex` — Stream encrypted chunk bytes
- `PATCH /files/:fileId` — Update encrypted metadata envelope (e.g., encrypted rename) or folder
- `POST /files/:fileId/rotate-key` — Rotate file encryption key (new version, new chunks, new envelopes)
- `DELETE /files/:fileId` — Delete encrypted file chunks, metadata, and envelopes
- `POST /files/:fileId/share` — Grant encrypted access by uploading recipient-wrapped ML-KEM key envelope
- `GET /files/:fileId/shares` — List active share envelopes for a file
- `DELETE /files/:fileId/shares/:recipientUserId` — Revoke recipient sharing envelopes
- `GET /zkp/verification-key` — Retrieve Groth16 verification key & circuit metadata
- `POST /zkp/challenge` — Issue fresh 128-bit challenge nonce for ZK verification
- `POST /zkp/verify` — Verify a Groth16 proof locally on the server against `verification_key.json` and persist result
- `GET /zkp/proofs/:fileId` — List ZK proofs and verification results for a file
- `GET /audit/logs` — Searchable/filterable security audit log + chain integrity verification
- `POST /audit/client-event` — Record client-detected cryptographic security events (e.g., decryption failure, BLAKE3 mismatch, tampering simulation)
- `GET /security/overview` — Live aggregated security posture metrics (real DB counts + event telemetry)
