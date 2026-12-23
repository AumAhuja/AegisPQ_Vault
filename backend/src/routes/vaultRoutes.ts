import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { blake3Hex } from '@pqc/crypto-engine';
import type { DatabaseAdapter } from '../db/index.js';
import type { ObjectStorageAdapter } from '../storage/index.js';
import type { SecurityAuditLogger } from '../audit/index.js';
import { buildRequireAuth } from '../auth/cryptoAuth.js';

const FolderCreateSchema = z.object({
  name: z.string().min(1).max(120),
  parentId: z.string().uuid().nullable().optional(),
});

const InitFileSchema = z.object({
  fileId: z.string().uuid().optional(),
  folderId: z.string().uuid().nullable().optional(),
  encryptedMetadataB64: z.string().min(8),
  encryptedMetadataNonceB64: z.string().min(8),
  chunkSize: z.number().int().min(1024).max(16 * 1024 * 1024),
  totalChunks: z.number().int().min(1).max(10000),
  nonSensitiveLabel: z.string().max(120).optional(),
});

const KeyEnvelopeSchema = z.object({
  kemAlgorithm: z.literal('ML-KEM-768').default('ML-KEM-768'),
  kemCiphertextB64: z.string().min(100),
  wrapNonceB64: z.string().min(8),
  wrappedFekB64: z.string().min(16),
  keyVersion: z.number().int().min(1),
  fileVersion: z.number().int().min(1),
  recipientDeviceId: z.string().min(1),
  recipientKeyFingerprint: z.string().min(8).optional(),
});

const FinalizeFileSchema = z.object({
  encryptedManifestB64: z.string().min(8),
  encryptedManifestNonceB64: z.string().min(8),
  keyEnvelope: KeyEnvelopeSchema,
  zkCommitment: z.string().optional(),
  zkFileIdField: z.string().optional(),
});

const UpdateFileSchema = z.object({
  folderId: z.string().uuid().nullable().optional(),
  encryptedMetadataB64: z.string().min(8).optional(),
  encryptedMetadataNonceB64: z.string().min(8).optional(),
  nonSensitiveLabel: z.string().max(120).nullable().optional(),
});

const ShareFileSchema = z.object({
  recipientUserId: z.string().min(1),
  permission: z.enum(['read', 'write']).default('read'),
  envelopes: z.array(KeyEnvelopeSchema).min(1),
});

interface FileRow {
  id: string;
  owner_id: string;
  folder_id: string | null;
  encrypted_metadata_b64: string;
  encrypted_metadata_nonce_b64: string;
  encrypted_manifest_b64: string | null;
  encrypted_manifest_nonce_b64: string | null;
  aead_algorithm: string;
  kem_algorithm: string;
  hash_algorithm: string;
  version: number;
  key_version: number;
  chunk_size: number;
  total_chunks: number;
  encrypted_total_bytes: number;
  upload_status: string;
  zk_commitment: string | null;
  zk_file_id_field: string | null;
  zk_status: string;
  zk_verified_at: string | null;
  non_sensitive_label: string | null;
  created_at: string;
  updated_at: string;
}

export function registerVaultRoutes(
  app: FastifyInstance,
  deps: {
    db: DatabaseAdapter;
    storage: ObjectStorageAdapter;
    audit: SecurityAuditLogger;
    jwtSecret: string;
  }
) {
  const requireAuth = buildRequireAuth(deps.jwtSecret);

  // ---------------------- FOLDERS ----------------------
  app.get('/api/v1/folders', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;
    const rows = await deps.db.queryAll<{
      id: string;
      owner_id: string;
      parent_id: string | null;
      name: string;
      created_at: string;
      updated_at: string;
    }>('SELECT * FROM folders WHERE owner_id = ? ORDER BY name ASC', [authUser.userId]);
    return {
      folders: rows.map((f) => ({
        id: f.id,
        parentId: f.parent_id,
        name: f.name,
        createdAt: f.created_at,
        updatedAt: f.updated_at,
      })),
    };
  });

  app.post('/api/v1/folders', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = FolderCreateSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid folder payload' });

    const authUser = request.authUser!;
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    await deps.db.execute(
      'INSERT INTO folders (id, owner_id, parent_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [id, authUser.userId, parsed.data.parentId ?? null, parsed.data.name.trim(), now, now]
    );
    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'FOLDER_CREATED',
      severity: 'info',
      category: 'vault',
      resourceType: 'folder',
      resourceId: id,
      details: { folderId: id },
      ipAddress: request.ip,
    });
    return reply.code(201).send({
      folder: {
        id,
        parentId: parsed.data.parentId ?? null,
        name: parsed.data.name.trim(),
        createdAt: now,
        updatedAt: now,
      },
    });
  });

  app.delete('/api/v1/folders/:folderId', { preHandler: requireAuth }, async (request, reply) => {
    const { folderId } = request.params as { folderId: string };
    const authUser = request.authUser!;
    const res = await deps.db.execute('DELETE FROM folders WHERE id = ? AND owner_id = ?', [
      folderId,
      authUser.userId,
    ]);
    if (res.changes === 0) return reply.code(404).send({ error: 'Folder not found' });
    return { deleted: true, folderId };
  });

  // ---------------------- FILES ----------------------
  app.get('/api/v1/files', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;
    const { folderId, q } = request.query as { folderId?: string; q?: string };

    const ownedFiles = await deps.db.queryAll<FileRow>(
      `SELECT * FROM files WHERE owner_id = ? AND upload_status = 'complete' ORDER BY updated_at DESC`,
      [authUser.userId]
    );

    const sharedFiles = await deps.db.queryAll<FileRow>(
      `SELECT DISTINCT f.* FROM files f
       INNER JOIN key_envelopes ke ON ke.file_id = f.id AND ke.file_version = f.version
       WHERE ke.recipient_user_id = ? AND ke.revoked = 0 AND f.owner_id != ? AND f.upload_status = 'complete'
       ORDER BY f.updated_at DESC`,
      [authUser.userId, authUser.userId]
    );

    const combined = [...ownedFiles, ...sharedFiles];
    const filtered = combined.filter((f) => {
      if (folderId && f.folder_id !== folderId) return false;
      if (q) {
        const needle = q.toLowerCase();
        const labelMatch = f.non_sensitive_label?.toLowerCase().includes(needle);
        const idMatch = f.id.toLowerCase().includes(needle);
        const algoMatch =
          f.aead_algorithm.toLowerCase().includes(needle) ||
          f.kem_algorithm.toLowerCase().includes(needle);
        if (!labelMatch && !idMatch && !algoMatch) return false;
      }
      return true;
    });

    const results = [];
    for (const file of filtered) {
      const envelopes = await deps.db.queryAll<{
        id: string;
        recipient_device_id: string;
        permission: string;
        kem_algorithm: string;
        kem_ciphertext_b64: string;
        wrap_nonce_b64: string;
        wrapped_fek_b64: string;
        key_version: number;
        file_version: number;
      }>(
        `SELECT id, recipient_device_id, permission, kem_algorithm, kem_ciphertext_b64, wrap_nonce_b64, wrapped_fek_b64, key_version, file_version
         FROM key_envelopes
         WHERE file_id = ? AND file_version = ? AND recipient_user_id = ? AND revoked = 0`,
        [file.id, file.version, authUser.userId]
      );

      results.push({
        id: file.id,
        ownerId: file.owner_id,
        isOwned: file.owner_id === authUser.userId,
        folderId: file.folder_id,
        encryptedMetadataB64: file.encrypted_metadata_b64,
        encryptedMetadataNonceB64: file.encrypted_metadata_nonce_b64,
        aeadAlgorithm: file.aead_algorithm,
        kemAlgorithm: file.kem_algorithm,
        hashAlgorithm: file.hash_algorithm,
        version: file.version,
        keyVersion: file.key_version,
        chunkSize: file.chunk_size,
        totalChunks: file.total_chunks,
        encryptedTotalBytes: file.encrypted_total_bytes,
        zkCommitment: file.zk_commitment,
        zkFileIdField: file.zk_file_id_field,
        zkStatus: file.zk_status,
        zkVerifiedAt: file.zk_verified_at,
        nonSensitiveLabel: file.non_sensitive_label,
        createdAt: file.created_at,
        updatedAt: file.updated_at,
        envelopes: envelopes.map((e) => ({
          id: e.id,
          recipientDeviceId: e.recipient_device_id,
          permission: e.permission,
          kemAlgorithm: e.kem_algorithm,
          kemCiphertextB64: e.kem_ciphertext_b64,
          wrapNonceB64: e.wrap_nonce_b64,
          wrappedFekB64: e.wrapped_fek_b64,
          keyVersion: e.key_version,
          fileVersion: e.file_version,
        })),
      });
    }

    return { files: results };
  });

  app.post('/api/v1/files/init', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = InitFileSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid upload init payload', details: parsed.error.flatten() });
    }
    const authUser = request.authUser!;
    const fileId = parsed.data.fileId ?? crypto.randomUUID();
    const now = new Date().toISOString();

    await deps.db.execute(
      `INSERT INTO files (
        id, owner_id, folder_id, encrypted_metadata_b64, encrypted_metadata_nonce_b64,
        aead_algorithm, kem_algorithm, hash_algorithm, version, key_version,
        chunk_size, total_chunks, encrypted_total_bytes, upload_status, zk_status, non_sensitive_label,
        created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'XChaCha20-Poly1305', 'ML-KEM-768', 'BLAKE3', 1, 1, ?, ?, 0, 'uploading', 'unverified', ?, ?, ?)`,
      [
        fileId,
        authUser.userId,
        parsed.data.folderId ?? null,
        parsed.data.encryptedMetadataB64,
        parsed.data.encryptedMetadataNonceB64,
        parsed.data.chunkSize,
        parsed.data.totalChunks,
        parsed.data.nonSensitiveLabel ?? null,
        now,
        now,
      ]
    );

    return reply.code(201).send({ fileId, version: 1, uploadStatus: 'uploading' });
  });

  app.put('/api/v1/files/:fileId/chunks/:chunkIndex', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId, chunkIndex } = request.params as { fileId: string; chunkIndex: string };
    const idx = Number(chunkIndex);
    if (!Number.isInteger(idx) || idx < 0) {
      return reply.code(400).send({ error: 'Invalid chunkIndex' });
    }

    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) {
      await deps.audit.log({
        actorUserId: authUser.userId,
        eventType: 'UNAUTHORIZED_UPLOAD_ATTEMPT',
        severity: 'critical',
        category: 'tamper',
        resourceType: 'file',
        resourceId: fileId,
        details: { chunkIndex: idx },
        ipAddress: request.ip,
      });
      return reply.code(403).send({ error: 'Forbidden or file not found' });
    }
    if (idx >= file.total_chunks) {
      return reply.code(400).send({ error: 'chunkIndex exceeds declared totalChunks' });
    }

    const nonceB64 = String(request.headers['x-chunk-nonce'] || '');
    const declaredHash = String(request.headers['x-ciphertext-blake3'] || '');
    const versionHeader = Number(request.headers['x-file-version'] || file.version);
    if (!nonceB64 || !declaredHash) {
      return reply.code(400).send({ error: 'Missing x-chunk-nonce or x-ciphertext-blake3 headers' });
    }

    const rawBody = request.body;
    const ciphertextBytes =
      rawBody instanceof Uint8Array
        ? rawBody
        : Buffer.isBuffer(rawBody)
          ? new Uint8Array(rawBody)
          : null;

    if (!ciphertextBytes || ciphertextBytes.length === 0) {
      return reply.code(400).send({ error: 'Encrypted chunk body must be non-empty binary' });
    }

    const actualCipherHash = await blake3Hex(ciphertextBytes);
    if (actualCipherHash !== declaredHash) {
      await deps.audit.log({
        actorUserId: authUser.userId,
        eventType: 'UPLOAD_CHUNK_INTEGRITY_FAILED',
        severity: 'warning',
        category: 'tamper',
        resourceType: 'file',
        resourceId: fileId,
        details: { chunkIndex: idx, expectedHash: declaredHash, actualHash: actualCipherHash },
        ipAddress: request.ip,
      });
      return reply.code(400).send({ error: 'Chunk ciphertext BLAKE3 transport check failed' });
    }

    const objectKey = `files/${fileId}/v${versionHeader}/chunk_${idx}.enc`;
    await deps.storage.putObject(objectKey, ciphertextBytes);

    const now = new Date().toISOString();
    const existingChunk = await deps.db.queryOne<{ id: string }>(
      'SELECT id FROM file_chunks WHERE file_id = ? AND version = ? AND chunk_index = ?',
      [fileId, versionHeader, idx]
    );

    if (existingChunk) {
      await deps.db.execute(
        `UPDATE file_chunks SET object_key = ?, nonce_b64 = ?, ciphertext_bytes = ?, ciphertext_blake3 = ?, created_at = ? WHERE id = ?`,
        [objectKey, nonceB64, ciphertextBytes.length, actualCipherHash, now, existingChunk.id]
      );
    } else {
      await deps.db.execute(
        `INSERT INTO file_chunks (id, file_id, version, chunk_index, object_key, nonce_b64, ciphertext_bytes, ciphertext_blake3, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          crypto.randomUUID(),
          fileId,
          versionHeader,
          idx,
          objectKey,
          nonceB64,
          ciphertextBytes.length,
          actualCipherHash,
          now,
        ]
      );
    }

    return {
      fileId,
      version: versionHeader,
      chunkIndex: idx,
      ciphertextBytes: ciphertextBytes.length,
      ciphertextBlake3: actualCipherHash,
    };
  });

  app.post('/api/v1/files/:fileId/finalize', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const parsed = FinalizeFileSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid finalize payload', details: parsed.error.flatten() });
    }

    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found' });

    const chunks = await deps.db.queryAll<{ chunk_index: number; ciphertext_bytes: number }>(
      'SELECT chunk_index, ciphertext_bytes FROM file_chunks WHERE file_id = ? AND version = ? ORDER BY chunk_index ASC',
      [fileId, file.version]
    );

    if (chunks.length !== file.total_chunks) {
      return reply.code(400).send({
        error: `Incomplete chunk upload: expected ${file.total_chunks} chunks, found ${chunks.length}`,
      });
    }
    for (let i = 0; i < chunks.length; i++) {
      if (chunks[i].chunk_index !== i) {
        return reply.code(400).send({ error: `Missing chunk index ${i}` });
      }
    }

    const totalEncryptedBytes = chunks.reduce((sum, c) => sum + c.ciphertext_bytes, 0);
    const now = new Date().toISOString();
    const env = parsed.data.keyEnvelope;

    await deps.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE files
         SET encrypted_manifest_b64 = ?, encrypted_manifest_nonce_b64 = ?,
             encrypted_total_bytes = ?, key_version = ?, upload_status = 'complete',
             zk_commitment = ?, zk_file_id_field = ?, updated_at = ?
         WHERE id = ?`,
        [
          parsed.data.encryptedManifestB64,
          parsed.data.encryptedManifestNonceB64,
          totalEncryptedBytes,
          env.keyVersion,
          parsed.data.zkCommitment ?? null,
          parsed.data.zkFileIdField ?? null,
          now,
          fileId,
        ]
      );

      await tx.execute(
        `INSERT INTO key_envelopes (
          id, file_id, recipient_user_id, recipient_device_id, granted_by_user_id,
          permission, kem_algorithm, kem_ciphertext_b64, wrap_nonce_b64, wrapped_fek_b64,
          key_version, file_version, revoked, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'write', 'ML-KEM-768', ?, ?, ?, ?, ?, 0, ?, ?)`,
        [
          crypto.randomUUID(),
          fileId,
          authUser.userId,
          env.recipientDeviceId,
          authUser.userId,
          env.kemCiphertextB64,
          env.wrapNonceB64,
          env.wrappedFekB64,
          env.keyVersion,
          env.fileVersion,
          now,
          now,
        ]
      );
    });

    await deps.audit.log({
      actorUserId: authUser.userId,
      actorDeviceId: env.recipientDeviceId,
      eventType: 'FILE_UPLOADED_ENCRYPTED',
      severity: 'info',
      category: 'vault',
      resourceType: 'file',
      resourceId: fileId,
      details: {
        totalChunks: file.total_chunks,
        encryptedTotalBytes: totalEncryptedBytes,
        aeadAlgorithm: 'XChaCha20-Poly1305',
        kemAlgorithm: 'ML-KEM-768',
        hasZkCommitment: Boolean(parsed.data.zkCommitment),
      },
      ipAddress: request.ip,
    });

    return {
      fileId,
      uploadStatus: 'complete',
      encryptedTotalBytes: totalEncryptedBytes,
      zkCommitment: parsed.data.zkCommitment ?? null,
    };
  });

  app.get('/api/v1/files/:fileId', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const authUser = request.authUser!;

    const file = await deps.db.queryOne<FileRow>('SELECT * FROM files WHERE id = ?', [fileId]);
    if (!file) return reply.code(404).send({ error: 'File not found' });

    const envelopes = await deps.db.queryAll<{
      id: string;
      recipient_device_id: string;
      permission: string;
      kem_algorithm: string;
      kem_ciphertext_b64: string;
      wrap_nonce_b64: string;
      wrapped_fek_b64: string;
      key_version: number;
      file_version: number;
    }>(
      `SELECT id, recipient_device_id, permission, kem_algorithm, kem_ciphertext_b64, wrap_nonce_b64, wrapped_fek_b64, key_version, file_version
       FROM key_envelopes
       WHERE file_id = ? AND file_version = ? AND recipient_user_id = ? AND revoked = 0`,
      [fileId, file.version, authUser.userId]
    );

    if (file.owner_id !== authUser.userId && envelopes.length === 0) {
      await deps.audit.log({
        actorUserId: authUser.userId,
        eventType: 'UNAUTHORIZED_ACCESS_ATTEMPT',
        severity: 'critical',
        category: 'tamper',
        resourceType: 'file',
        resourceId: fileId,
        details: { action: 'read_file' },
        ipAddress: request.ip,
      });
      return reply.code(403).send({ error: 'Access denied: no active key envelope for your account' });
    }

    const chunks = await deps.db.queryAll<{
      chunk_index: number;
      nonce_b64: string;
      ciphertext_bytes: number;
      ciphertext_blake3: string;
    }>(
      'SELECT chunk_index, nonce_b64, ciphertext_bytes, ciphertext_blake3 FROM file_chunks WHERE file_id = ? AND version = ? ORDER BY chunk_index ASC',
      [fileId, file.version]
    );

    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'FILE_DOWNLOAD_REQUESTED',
      severity: 'info',
      category: 'vault',
      resourceType: 'file',
      resourceId: fileId,
      details: { version: file.version, totalChunks: chunks.length },
      ipAddress: request.ip,
    });

    return {
      file: {
        id: file.id,
        ownerId: file.owner_id,
        isOwned: file.owner_id === authUser.userId,
        folderId: file.folder_id,
        encryptedMetadataB64: file.encrypted_metadata_b64,
        encryptedMetadataNonceB64: file.encrypted_metadata_nonce_b64,
        encryptedManifestB64: file.encrypted_manifest_b64,
        encryptedManifestNonceB64: file.encrypted_manifest_nonce_b64,
        aeadAlgorithm: file.aead_algorithm,
        kemAlgorithm: file.kem_algorithm,
        hashAlgorithm: file.hash_algorithm,
        version: file.version,
        keyVersion: file.key_version,
        chunkSize: file.chunk_size,
        totalChunks: file.total_chunks,
        encryptedTotalBytes: file.encrypted_total_bytes,
        zkCommitment: file.zk_commitment,
        zkFileIdField: file.zk_file_id_field,
        zkStatus: file.zk_status,
        zkVerifiedAt: file.zk_verified_at,
        createdAt: file.created_at,
        updatedAt: file.updated_at,
      },
      chunks: chunks.map((c) => ({
        index: c.chunk_index,
        nonceB64: c.nonce_b64,
        ciphertextBytes: c.ciphertext_bytes,
        ciphertextBlake3: c.ciphertext_blake3,
      })),
      envelopes: envelopes.map((e) => ({
        id: e.id,
        recipientDeviceId: e.recipient_device_id,
        permission: e.permission,
        kemAlgorithm: e.kem_algorithm,
        kemCiphertextB64: e.kem_ciphertext_b64,
        wrapNonceB64: e.wrap_nonce_b64,
        wrappedFekB64: e.wrapped_fek_b64,
        keyVersion: e.key_version,
        fileVersion: e.file_version,
      })),
    };
  });

  app.get('/api/v1/files/:fileId/chunks/:chunkIndex', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId, chunkIndex } = request.params as { fileId: string; chunkIndex: string };
    const idx = Number(chunkIndex);
    const authUser = request.authUser!;

    const file = await deps.db.queryOne<FileRow>('SELECT * FROM files WHERE id = ?', [fileId]);
    if (!file) return reply.code(404).send({ error: 'File not found' });

    if (file.owner_id !== authUser.userId) {
      const hasEnv = await deps.db.queryOne<{ id: string }>(
        'SELECT id FROM key_envelopes WHERE file_id = ? AND file_version = ? AND recipient_user_id = ? AND revoked = 0',
        [fileId, file.version, authUser.userId]
      );
      if (!hasEnv) {
        await deps.audit.log({
          actorUserId: authUser.userId,
          eventType: 'UNAUTHORIZED_CHUNK_ACCESS',
          severity: 'critical',
          category: 'tamper',
          resourceType: 'file',
          resourceId: fileId,
          details: { chunkIndex: idx },
          ipAddress: request.ip,
        });
        return reply.code(403).send({ error: 'Access denied' });
      }
    }

    const chunk = await deps.db.queryOne<{ object_key: string }>(
      'SELECT object_key FROM file_chunks WHERE file_id = ? AND version = ? AND chunk_index = ?',
      [fileId, file.version, idx]
    );
    if (!chunk) return reply.code(404).send({ error: 'Chunk not found' });

    const bytes = await deps.storage.getObject(chunk.object_key);
    reply.header('Content-Type', 'application/octet-stream');
    return reply.send(Buffer.from(bytes));
  });

  app.patch('/api/v1/files/:fileId', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const parsed = UpdateFileSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid update payload' });

    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found or not owned by user' });

    const now = new Date().toISOString();
    await deps.db.execute(
      `UPDATE files
       SET folder_id = ?, encrypted_metadata_b64 = ?, encrypted_metadata_nonce_b64 = ?, non_sensitive_label = ?, updated_at = ?
       WHERE id = ?`,
      [
        parsed.data.folderId !== undefined ? parsed.data.folderId : file.folder_id,
        parsed.data.encryptedMetadataB64 ?? file.encrypted_metadata_b64,
        parsed.data.encryptedMetadataNonceB64 ?? file.encrypted_metadata_nonce_b64,
        parsed.data.nonSensitiveLabel !== undefined
          ? parsed.data.nonSensitiveLabel
          : file.non_sensitive_label,
        now,
        fileId,
      ]
    );
    return { updated: true, fileId, updatedAt: now };
  });

  app.delete('/api/v1/files/:fileId', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found' });

    const chunks = await deps.db.queryAll<{ object_key: string }>(
      'SELECT object_key FROM file_chunks WHERE file_id = ?',
      [fileId]
    );
    for (const c of chunks) {
      await deps.storage.deleteObject(c.object_key);
    }

    await deps.db.execute('DELETE FROM files WHERE id = ? AND owner_id = ?', [
      fileId,
      authUser.userId,
    ]);

    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'FILE_DELETED',
      severity: 'info',
      category: 'vault',
      resourceType: 'file',
      resourceId: fileId,
      details: { deletedChunks: chunks.length },
      ipAddress: request.ip,
    });

    return { deleted: true, fileId };
  });

  // ---------------------- SHARING ----------------------
  app.post('/api/v1/files/:fileId/share', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const parsed = ShareFileSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid share payload', details: parsed.error.flatten() });
    }

    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found or not owned by user' });

    const now = new Date().toISOString();
    await deps.db.transaction(async (tx) => {
      for (const env of parsed.data.envelopes) {
        const existing = await tx.queryOne<{ id: string }>(
          'SELECT id FROM key_envelopes WHERE file_id = ? AND recipient_device_id = ? AND file_version = ?',
          [fileId, env.recipientDeviceId, env.fileVersion]
        );
        if (existing) {
          await tx.execute(
            `UPDATE key_envelopes
             SET permission = ?, kem_ciphertext_b64 = ?, wrap_nonce_b64 = ?, wrapped_fek_b64 = ?,
                 key_version = ?, revoked = 0, updated_at = ?
             WHERE id = ?`,
            [
              parsed.data.permission,
              env.kemCiphertextB64,
              env.wrapNonceB64,
              env.wrappedFekB64,
              env.keyVersion,
              now,
              existing.id,
            ]
          );
        } else {
          await tx.execute(
            `INSERT INTO key_envelopes (
              id, file_id, recipient_user_id, recipient_device_id, granted_by_user_id,
              permission, kem_algorithm, kem_ciphertext_b64, wrap_nonce_b64, wrapped_fek_b64,
              key_version, file_version, revoked, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'ML-KEM-768', ?, ?, ?, ?, ?, 0, ?, ?)`,
            [
              crypto.randomUUID(),
              fileId,
              parsed.data.recipientUserId,
              env.recipientDeviceId,
              authUser.userId,
              parsed.data.permission,
              env.kemCiphertextB64,
              env.wrapNonceB64,
              env.wrappedFekB64,
              env.keyVersion,
              env.fileVersion,
              now,
              now,
            ]
          );
        }
      }
    });

    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'FILE_SHARED_MLKEM',
      severity: 'info',
      category: 'sharing',
      resourceType: 'file',
      resourceId: fileId,
      details: {
        recipientUserId: parsed.data.recipientUserId,
        permission: parsed.data.permission,
        envelopeCount: parsed.data.envelopes.length,
      },
      ipAddress: request.ip,
    });

    return { shared: true, fileId, recipientUserId: parsed.data.recipientUserId };
  });

  app.get('/api/v1/files/:fileId/shares', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found' });

    const rows = await deps.db.queryAll<{
      recipient_user_id: string;
      email: string;
      display_name: string;
      recipient_device_id: string;
      permission: string;
      key_version: number;
      revoked: number;
      updated_at: string;
    }>(
      `SELECT ke.recipient_user_id, u.email, u.display_name, ke.recipient_device_id, ke.permission, ke.key_version, ke.revoked, ke.updated_at
       FROM key_envelopes ke
       INNER JOIN users u ON u.id = ke.recipient_user_id
       WHERE ke.file_id = ? AND ke.recipient_user_id != ?
       ORDER BY ke.updated_at DESC`,
      [fileId, authUser.userId]
    );

    return {
      shares: rows.map((r) => ({
        recipientUserId: r.recipient_user_id,
        email: r.email,
        displayName: r.display_name,
        recipientDeviceId: r.recipient_device_id,
        permission: r.permission,
        keyVersion: r.key_version,
        revoked: Boolean(r.revoked),
        updatedAt: r.updated_at,
      })),
    };
  });

  app.delete('/api/v1/files/:fileId/shares/:recipientUserId', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId, recipientUserId } = request.params as { fileId: string; recipientUserId: string };
    const authUser = request.authUser!;
    const file = await deps.db.queryOne<FileRow>(
      'SELECT * FROM files WHERE id = ? AND owner_id = ?',
      [fileId, authUser.userId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found' });

    const now = new Date().toISOString();
    const res = await deps.db.execute(
      `UPDATE key_envelopes SET revoked = 1, updated_at = ? WHERE file_id = ? AND recipient_user_id = ? AND revoked = 0`,
      [now, fileId, recipientUserId]
    );

    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'SHARE_REVOKED',
      severity: 'warning',
      category: 'sharing',
      resourceType: 'file',
      resourceId: fileId,
      details: { recipientUserId, revokedEnvelopes: res.changes },
      ipAddress: request.ip,
    });

    return { revoked: true, fileId, recipientUserId, revokedEnvelopes: res.changes };
  });
}
