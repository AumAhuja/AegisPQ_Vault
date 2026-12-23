import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { MLKEM768_PUBLIC_KEY_BYTES, fromBase64 } from '@pqc/crypto-engine';
import type { DatabaseAdapter } from '../db/index.js';
import type { SecurityAuditLogger } from '../audit/index.js';
import { buildRequireAuth } from '../auth/cryptoAuth.js';

const EnrollDeviceSchema = z.object({
  deviceName: z.string().min(1).max(100),
  kemPublicKeyB64: z.string().min(100),
  keyFingerprint: z.string().min(8).max(200),
});

const RotateDeviceKeySchema = z.object({
  newKemPublicKeyB64: z.string().min(100),
  newKeyFingerprint: z.string().min(8).max(200),
  rewrappedEnvelopes: z.array(
    z.object({
      fileId: z.string().min(1),
      fileVersion: z.number().int().min(1),
      kemCiphertextB64: z.string().min(100),
      wrapNonceB64: z.string().min(8),
      wrappedFekB64: z.string().min(16),
    })
  ),
});

export function registerDeviceAndKeyRoutes(
  app: FastifyInstance,
  deps: { db: DatabaseAdapter; audit: SecurityAuditLogger; jwtSecret: string }
) {
  const requireAuth = buildRequireAuth(deps.jwtSecret);

  app.get('/api/v1/devices', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;
    const rows = await deps.db.queryAll<{
      id: string;
      device_name: string;
      kem_algorithm: string;
      kem_public_key_b64: string;
      key_fingerprint: string;
      key_version: number;
      is_revoked: number;
      last_seen_at: string;
      created_at: string;
    }>('SELECT * FROM devices WHERE user_id = ? ORDER BY created_at ASC', [authUser.userId]);

    return {
      devices: rows.map((d) => ({
        id: d.id,
        deviceName: d.device_name,
        kemAlgorithm: d.kem_algorithm,
        kemPublicKeyB64: d.kem_public_key_b64,
        keyFingerprint: d.key_fingerprint,
        keyVersion: d.key_version,
        isRevoked: Boolean(d.is_revoked),
        lastSeenAt: d.last_seen_at,
        createdAt: d.created_at,
      })),
    };
  });

  app.post('/api/v1/devices', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = EnrollDeviceSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid device enrollment payload' });
    }
    const pkBytes = fromBase64(parsed.data.kemPublicKeyB64);
    if (pkBytes.length !== MLKEM768_PUBLIC_KEY_BYTES) {
      return reply.code(400).send({ error: 'Invalid ML-KEM-768 public key byte length' });
    }

    const authUser = request.authUser!;
    const deviceId = crypto.randomUUID();
    const now = new Date().toISOString();

    await deps.db.execute(
      `INSERT INTO devices (
        id, user_id, device_name, kem_algorithm, kem_public_key_b64,
        key_fingerprint, key_version, is_revoked, last_seen_at, created_at
      ) VALUES (?, ?, ?, 'ML-KEM-768', ?, ?, 1, 0, ?, ?)`,
      [
        deviceId,
        authUser.userId,
        parsed.data.deviceName.trim(),
        parsed.data.kemPublicKeyB64,
        parsed.data.keyFingerprint,
        now,
        now,
      ]
    );

    await deps.audit.log({
      actorUserId: authUser.userId,
      actorDeviceId: deviceId,
      eventType: 'DEVICE_ENROLLED',
      severity: 'info',
      category: 'key_mgmt',
      resourceType: 'device',
      resourceId: deviceId,
      details: {
        deviceName: parsed.data.deviceName.trim(),
        kemAlgorithm: 'ML-KEM-768',
        keyFingerprint: parsed.data.keyFingerprint,
      },
      ipAddress: request.ip,
    });

    return reply.code(201).send({
      device: {
        id: deviceId,
        deviceName: parsed.data.deviceName.trim(),
        kemAlgorithm: 'ML-KEM-768',
        kemPublicKeyB64: parsed.data.kemPublicKeyB64,
        keyFingerprint: parsed.data.keyFingerprint,
        keyVersion: 1,
        isRevoked: false,
        lastSeenAt: now,
        createdAt: now,
      },
    });
  });

  app.post('/api/v1/devices/:deviceId/rotate', { preHandler: requireAuth }, async (request, reply) => {
    const { deviceId } = request.params as { deviceId: string };
    const parsed = RotateDeviceKeySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid rotation payload', details: parsed.error.flatten() });
    }

    const pkBytes = fromBase64(parsed.data.newKemPublicKeyB64);
    if (pkBytes.length !== MLKEM768_PUBLIC_KEY_BYTES) {
      return reply.code(400).send({ error: 'Invalid ML-KEM-768 public key byte length' });
    }

    const authUser = request.authUser!;
    const device = await deps.db.queryOne<{
      id: string;
      user_id: string;
      key_version: number;
      key_fingerprint: string;
      is_revoked: number;
    }>('SELECT * FROM devices WHERE id = ? AND user_id = ?', [deviceId, authUser.userId]);

    if (!device) return reply.code(404).send({ error: 'Device not found' });
    if (device.is_revoked) return reply.code(400).send({ error: 'Cannot rotate revoked device' });

    const newKeyVersion = device.key_version + 1;
    const now = new Date().toISOString();

    await deps.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE devices SET kem_public_key_b64 = ?, key_fingerprint = ?, key_version = ?, last_seen_at = ? WHERE id = ?`,
        [
          parsed.data.newKemPublicKeyB64,
          parsed.data.newKeyFingerprint,
          newKeyVersion,
          now,
          deviceId,
        ]
      );

      for (const env of parsed.data.rewrappedEnvelopes) {
        await tx.execute(
          `UPDATE key_envelopes
           SET kem_ciphertext_b64 = ?, wrap_nonce_b64 = ?, wrapped_fek_b64 = ?, key_version = ?, updated_at = ?
           WHERE file_id = ? AND recipient_device_id = ? AND file_version = ? AND revoked = 0`,
          [
            env.kemCiphertextB64,
            env.wrapNonceB64,
            env.wrappedFekB64,
            newKeyVersion,
            now,
            env.fileId,
            deviceId,
            env.fileVersion,
          ]
        );
      }

      await tx.execute(
        `INSERT INTO key_rotation_history (
          id, user_id, device_id, old_key_version, new_key_version,
          old_fingerprint, new_fingerprint, rotation_scope, rotated_file_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ml-kem-768-device-rotation', ?, ?)`,
        [
          crypto.randomUUID(),
          authUser.userId,
          deviceId,
          device.key_version,
          newKeyVersion,
          device.key_fingerprint,
          parsed.data.newKeyFingerprint,
          parsed.data.rewrappedEnvelopes.length,
          now,
        ]
      );
    });

    await deps.audit.log({
      actorUserId: authUser.userId,
      actorDeviceId: deviceId,
      eventType: 'KEY_ROTATED_MLKEM',
      severity: 'info',
      category: 'key_mgmt',
      resourceType: 'device',
      resourceId: deviceId,
      details: {
        oldKeyVersion: device.key_version,
        newKeyVersion,
        oldFingerprint: device.key_fingerprint,
        newFingerprint: parsed.data.newKeyFingerprint,
        rewrappedFileCount: parsed.data.rewrappedEnvelopes.length,
      },
      ipAddress: request.ip,
    });

    return {
      deviceId,
      oldKeyVersion: device.key_version,
      newKeyVersion,
      newFingerprint: parsed.data.newKeyFingerprint,
      rewrappedFileCount: parsed.data.rewrappedEnvelopes.length,
    };
  });

  app.delete('/api/v1/devices/:deviceId', { preHandler: requireAuth }, async (request, reply) => {
    const { deviceId } = request.params as { deviceId: string };
    const authUser = request.authUser!;
    const device = await deps.db.queryOne<{ id: string }>(
      'SELECT id FROM devices WHERE id = ? AND user_id = ?',
      [deviceId, authUser.userId]
    );
    if (!device) return reply.code(404).send({ error: 'Device not found' });

    const now = new Date().toISOString();
    await deps.db.transaction(async (tx) => {
      await tx.execute('UPDATE devices SET is_revoked = 1, last_seen_at = ? WHERE id = ?', [
        now,
        deviceId,
      ]);
      await tx.execute(
        'UPDATE key_envelopes SET revoked = 1, updated_at = ? WHERE recipient_device_id = ?',
        [now, deviceId]
      );
    });

    await deps.audit.log({
      actorUserId: authUser.userId,
      actorDeviceId: deviceId,
      eventType: 'DEVICE_REVOKED',
      severity: 'warning',
      category: 'key_mgmt',
      resourceType: 'device',
      resourceId: deviceId,
      details: { deviceId },
      ipAddress: request.ip,
    });

    return { revoked: true, deviceId };
  });

  app.get('/api/v1/keys/users/lookup', { preHandler: requireAuth }, async (request, reply) => {
    const { email } = request.query as { email?: string };
    if (!email) {
      return reply.code(400).send({ error: 'email query parameter is required' });
    }
    const user = await deps.db.queryOne<{ id: string; email: string; display_name: string }>(
      'SELECT id, email, display_name FROM users WHERE email = ?',
      [email.trim().toLowerCase()]
    );
    if (!user) return reply.code(404).send({ error: 'Recipient user not found' });

    const devices = await deps.db.queryAll<{
      id: string;
      device_name: string;
      kem_algorithm: string;
      kem_public_key_b64: string;
      key_fingerprint: string;
      key_version: number;
    }>(
      'SELECT id, device_name, kem_algorithm, kem_public_key_b64, key_fingerprint, key_version FROM devices WHERE user_id = ? AND is_revoked = 0',
      [user.id]
    );

    return {
      user: { id: user.id, email: user.email, displayName: user.display_name },
      devices: devices.map((d) => ({
        id: d.id,
        deviceName: d.device_name,
        kemAlgorithm: d.kem_algorithm,
        kemPublicKeyB64: d.kem_public_key_b64,
        keyFingerprint: d.key_fingerprint,
        keyVersion: d.key_version,
      })),
    };
  });

  app.get('/api/v1/keys/rotation-history', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;
    const rows = await deps.db.queryAll<{
      id: string;
      device_id: string;
      old_key_version: number;
      new_key_version: number;
      old_fingerprint: string;
      new_fingerprint: string;
      rotation_scope: string;
      rotated_file_count: number;
      created_at: string;
    }>('SELECT * FROM key_rotation_history WHERE user_id = ? ORDER BY created_at DESC', [
      authUser.userId,
    ]);

    return {
      history: rows.map((r) => ({
        id: r.id,
        deviceId: r.device_id,
        oldKeyVersion: r.old_key_version,
        newKeyVersion: r.new_key_version,
        oldFingerprint: r.old_fingerprint,
        newFingerprint: r.new_fingerprint,
        rotationScope: r.rotation_scope,
        rotatedFileCount: r.rotated_file_count,
        createdAt: r.created_at,
      })),
    };
  });
}
