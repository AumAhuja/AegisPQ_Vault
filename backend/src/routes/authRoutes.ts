import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { MLKEM768_PUBLIC_KEY_BYTES, fromBase64 } from '@pqc/crypto-engine';
import type { DatabaseAdapter } from '../db/index.js';
import type { SecurityAuditLogger } from '../audit/index.js';
import {
  buildRequireAuth,
  hashPasswordArgon2id,
  signSessionJwt,
  verifyPasswordArgon2id,
} from '../auth/cryptoAuth.js';

const RegisterSchema = z.object({
  email: z.string().email().max(200),
  displayName: z.string().min(2).max(100),
  password: z.string().min(8).max(200),
  deviceName: z.string().min(1).max(100),
  kemPublicKeyB64: z.string().min(100),
  keyFingerprint: z.string().min(8).max(200),
});

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

const RecoveryCapsuleSchema = z.object({
  recoveryCapsuleB64: z.string().min(16),
  recoverySaltB64: z.string().min(8),
  recoveryNonceB64: z.string().min(8),
});

export function registerAuthRoutes(
  app: FastifyInstance,
  deps: { db: DatabaseAdapter; audit: SecurityAuditLogger; jwtSecret: string }
) {
  const requireAuth = buildRequireAuth(deps.jwtSecret);

  app.post('/api/v1/auth/register', async (request, reply) => {
    const parsed = RegisterSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid registration payload', details: parsed.error.flatten() });
    }

    const { email, displayName, password, deviceName, kemPublicKeyB64, keyFingerprint } = parsed.data;
    const normalizedEmail = email.trim().toLowerCase();

    let pkBytes: Uint8Array;
    try {
      pkBytes = fromBase64(kemPublicKeyB64);
    } catch {
      return reply.code(400).send({ error: 'Invalid base64 ML-KEM-768 public key' });
    }
    if (pkBytes.length !== MLKEM768_PUBLIC_KEY_BYTES) {
      return reply.code(400).send({
        error: `ML-KEM-768 public key must be ${MLKEM768_PUBLIC_KEY_BYTES} bytes, got ${pkBytes.length}`,
      });
    }

    const existing = await deps.db.queryOne<{ id: string }>(
      'SELECT id FROM users WHERE email = ?',
      [normalizedEmail]
    );
    if (existing) {
      return reply.code(409).send({ error: 'An account with this email already exists' });
    }

    const userId = crypto.randomUUID();
    const deviceId = crypto.randomUUID();
    const now = new Date().toISOString();
    const passwordHash = await hashPasswordArgon2id(password);

    await deps.db.transaction(async (tx) => {
      await tx.execute(
        `INSERT INTO users (id, email, display_name, password_hash, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [userId, normalizedEmail, displayName.trim(), passwordHash, now, now]
      );
      await tx.execute(
        `INSERT INTO devices (
          id, user_id, device_name, kem_algorithm, kem_public_key_b64,
          key_fingerprint, key_version, is_revoked, last_seen_at, created_at
        ) VALUES (?, ?, ?, 'ML-KEM-768', ?, ?, 1, 0, ?, ?)`,
        [deviceId, userId, deviceName.trim(), kemPublicKeyB64, keyFingerprint, now, now]
      );
    });

    await deps.audit.log({
      actorUserId: userId,
      actorDeviceId: deviceId,
      eventType: 'AUTH_REGISTER',
      severity: 'info',
      category: 'auth',
      resourceType: 'user',
      resourceId: userId,
      details: { email: normalizedEmail, kemAlgorithm: 'ML-KEM-768', keyFingerprint },
      ipAddress: request.ip,
    });

    const token = signSessionJwt(
      { userId, email: normalizedEmail, displayName: displayName.trim() },
      deps.jwtSecret
    );

    return reply.code(201).send({
      token,
      user: { id: userId, email: normalizedEmail, displayName: displayName.trim(), createdAt: now },
      device: {
        id: deviceId,
        deviceName: deviceName.trim(),
        kemAlgorithm: 'ML-KEM-768',
        kemPublicKeyB64,
        keyFingerprint,
        keyVersion: 1,
        isRevoked: false,
        createdAt: now,
      },
    });
  });

  app.post('/api/v1/auth/login', async (request, reply) => {
    const parsed = LoginSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid login payload' });
    }

    const normalizedEmail = parsed.data.email.trim().toLowerCase();
    const user = await deps.db.queryOne<{
      id: string;
      email: string;
      display_name: string;
      password_hash: string;
      recovery_capsule_b64: string | null;
      created_at: string;
    }>('SELECT * FROM users WHERE email = ?', [normalizedEmail]);

    if (!user) {
      await deps.audit.log({
        eventType: 'AUTH_LOGIN_FAILED',
        severity: 'warning',
        category: 'auth',
        details: { email: normalizedEmail, reason: 'unknown_account' },
        ipAddress: request.ip,
      });
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    const valid = await verifyPasswordArgon2id(user.password_hash, parsed.data.password);
    if (!valid) {
      await deps.audit.log({
        actorUserId: user.id,
        eventType: 'AUTH_LOGIN_FAILED',
        severity: 'warning',
        category: 'auth',
        resourceType: 'user',
        resourceId: user.id,
        details: { email: normalizedEmail, reason: 'invalid_password' },
        ipAddress: request.ip,
      });
      return reply.code(401).send({ error: 'Invalid email or password' });
    }

    const devices = await deps.db.queryAll<{
      id: string;
      device_name: string;
      kem_algorithm: string;
      kem_public_key_b64: string;
      key_fingerprint: string;
      key_version: number;
      is_revoked: number;
      last_seen_at: string;
      created_at: string;
    }>('SELECT * FROM devices WHERE user_id = ? ORDER BY created_at ASC', [user.id]);

    await deps.audit.log({
      actorUserId: user.id,
      eventType: 'AUTH_LOGIN_SUCCESS',
      severity: 'info',
      category: 'auth',
      resourceType: 'user',
      resourceId: user.id,
      details: { email: normalizedEmail },
      ipAddress: request.ip,
    });

    const token = signSessionJwt(
      { userId: user.id, email: user.email, displayName: user.display_name },
      deps.jwtSecret
    );

    return reply.send({
      token,
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        hasRecoveryCapsule: Boolean(user.recovery_capsule_b64),
        createdAt: user.created_at,
      },
      devices: devices.map((d) => ({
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
    });
  });

  app.get('/api/v1/auth/me', { preHandler: requireAuth }, async (request, reply) => {
    const authUser = request.authUser!;
    const user = await deps.db.queryOne<{
      id: string;
      email: string;
      display_name: string;
      recovery_capsule_b64: string | null;
      created_at: string;
    }>('SELECT id, email, display_name, recovery_capsule_b64, created_at FROM users WHERE id = ?', [
      authUser.userId,
    ]);
    if (!user) return reply.code(404).send({ error: 'User not found' });

    const devices = await deps.db.queryAll<{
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
      user: {
        id: user.id,
        email: user.email,
        displayName: user.display_name,
        hasRecoveryCapsule: Boolean(user.recovery_capsule_b64),
        createdAt: user.created_at,
      },
      devices: devices.map((d) => ({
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

  app.put('/api/v1/auth/recovery-capsule', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = RecoveryCapsuleSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid recovery capsule payload' });
    }
    const authUser = request.authUser!;
    const now = new Date().toISOString();
    await deps.db.execute(
      `UPDATE users SET recovery_capsule_b64 = ?, recovery_capsule_salt_b64 = ?, recovery_capsule_nonce_b64 = ?, updated_at = ? WHERE id = ?`,
      [
        parsed.data.recoveryCapsuleB64,
        parsed.data.recoverySaltB64,
        parsed.data.recoveryNonceB64,
        now,
        authUser.userId,
      ]
    );
    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: 'RECOVERY_CAPSULE_STORED',
      severity: 'info',
      category: 'key_mgmt',
      resourceType: 'user',
      resourceId: authUser.userId,
      details: { note: 'Client-encrypted recovery capsule stored (zero server access)' },
      ipAddress: request.ip,
    });
    return { saved: true, updatedAt: now };
  });

  app.get('/api/v1/auth/recovery-capsule', { preHandler: requireAuth }, async (request, reply) => {
    const authUser = request.authUser!;
    const user = await deps.db.queryOne<{
      recovery_capsule_b64: string | null;
      recovery_capsule_salt_b64: string | null;
      recovery_capsule_nonce_b64: string | null;
    }>(
      'SELECT recovery_capsule_b64, recovery_capsule_salt_b64, recovery_capsule_nonce_b64 FROM users WHERE id = ?',
      [authUser.userId]
    );
    if (!user || !user.recovery_capsule_b64 || !user.recovery_capsule_salt_b64 || !user.recovery_capsule_nonce_b64) {
      return reply.code(404).send({ error: 'No recovery capsule stored for this account' });
    }
    return {
      proto: 'pqzk-recovery-v1',
      ciphertextB64: user.recovery_capsule_b64,
      saltB64: user.recovery_capsule_salt_b64,
      nonceB64: user.recovery_capsule_nonce_b64,
    };
  });
}
