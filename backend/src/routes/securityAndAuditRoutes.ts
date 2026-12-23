import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { DatabaseAdapter } from '../db/index.js';
import type { SecurityAuditLogger, AuditRow } from '../audit/index.js';
import { buildRequireAuth } from '../auth/cryptoAuth.js';

const ClientEventSchema = z.object({
  eventType: z.string().min(3).max(80),
  severity: z.enum(['info', 'warning', 'critical']),
  category: z.enum(['crypto', 'vault', 'zkp', 'key_mgmt', 'tamper']),
  isSimulated: z.boolean().default(false),
  resourceId: z.string().optional(),
  details: z.record(z.unknown()).optional(),
});

export function registerSecurityAndAuditRoutes(
  app: FastifyInstance,
  deps: { db: DatabaseAdapter; audit: SecurityAuditLogger; jwtSecret: string }
) {
  const requireAuth = buildRequireAuth(deps.jwtSecret);

  app.get('/api/v1/audit/logs', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;
    const { category, severity, isSimulated, q, limit } = request.query as {
      category?: string;
      severity?: string;
      isSimulated?: string;
      q?: string;
      limit?: string;
    };

    const maxRows = Math.min(Math.max(Number(limit || 100), 1), 500);
    const rows = await deps.db.queryAll<AuditRow>(
      `SELECT * FROM security_audit_logs
       WHERE actor_user_id = ? OR actor_user_id IS NULL
       ORDER BY sequence_num DESC LIMIT ?`,
      [authUser.userId, maxRows]
    );

    const filtered = rows.filter((r) => {
      if (category && r.category !== category) return false;
      if (severity && r.severity !== severity) return false;
      if (isSimulated === 'true' && r.is_simulated !== 1) return false;
      if (isSimulated === 'false' && r.is_simulated !== 0) return false;
      if (q) {
        const needle = q.toLowerCase();
        const hit =
          r.event_type.toLowerCase().includes(needle) ||
          r.details_json.toLowerCase().includes(needle) ||
          (r.resource_id?.toLowerCase().includes(needle) ?? false);
        if (!hit) return false;
      }
      return true;
    });

    const chainIntegrity = await deps.audit.verifyChain();

    return {
      chainIntegrity,
      logs: filtered.map((r) => ({
        id: r.id,
        sequenceNum: r.sequence_num,
        actorUserId: r.actor_user_id,
        actorDeviceId: r.actor_device_id,
        eventType: r.event_type,
        severity: r.severity,
        category: r.category,
        isSimulated: Boolean(r.is_simulated),
        resourceType: r.resource_type,
        resourceId: r.resource_id,
        details: JSON.parse(r.details_json) as Record<string, unknown>,
        prevEntryHash: r.prev_entry_hash,
        entryHash: r.entry_hash,
        createdAt: r.created_at,
      })),
    };
  });

  app.post('/api/v1/audit/client-event', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = ClientEventSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'Invalid audit event payload' });

    const authUser = request.authUser!;
    const row = await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: parsed.data.eventType,
      severity: parsed.data.severity,
      category: parsed.data.category,
      isSimulated: parsed.data.isSimulated,
      resourceType: parsed.data.resourceId ? 'file' : null,
      resourceId: parsed.data.resourceId ?? null,
      details: parsed.data.details ?? {},
      ipAddress: request.ip,
    });

    return reply.code(201).send({ id: row.id, sequenceNum: row.sequence_num });
  });

  app.get('/api/v1/security/overview', { preHandler: requireAuth }, async (request) => {
    const authUser = request.authUser!;

    const fileStats = await deps.db.queryOne<{
      total_files: number;
      total_encrypted_bytes: number;
      zk_verified_files: number;
      zk_failed_files: number;
    }>(
      `SELECT
        COUNT(*) AS total_files,
        COALESCE(SUM(encrypted_total_bytes), 0) AS total_encrypted_bytes,
        COALESCE(SUM(CASE WHEN zk_status = 'verified' THEN 1 ELSE 0 END), 0) AS zk_verified_files,
        COALESCE(SUM(CASE WHEN zk_status = 'failed' THEN 1 ELSE 0 END), 0) AS zk_failed_files
       FROM files
       WHERE owner_id = ? AND upload_status = 'complete'`,
      [authUser.userId]
    );

    const sharedCount = await deps.db.queryOne<{ shared_files: number }>(
      `SELECT COUNT(DISTINCT file_id) AS shared_files
       FROM key_envelopes
       WHERE recipient_user_id = ? AND revoked = 0 AND granted_by_user_id != ?`,
      [authUser.userId, authUser.userId]
    );

    const deviceStats = await deps.db.queryOne<{
      active_devices: number;
      revoked_devices: number;
      max_key_version: number;
    }>(
      `SELECT
        COALESCE(SUM(CASE WHEN is_revoked = 0 THEN 1 ELSE 0 END), 0) AS active_devices,
        COALESCE(SUM(CASE WHEN is_revoked = 1 THEN 1 ELSE 0 END), 0) AS revoked_devices,
        COALESCE(MAX(key_version), 1) AS max_key_version
       FROM devices WHERE user_id = ?`,
      [authUser.userId]
    );

    const rotationCount = await deps.db.queryOne<{ total_rotations: number }>(
      'SELECT COUNT(*) AS total_rotations FROM key_rotation_history WHERE user_id = ?',
      [authUser.userId]
    );

    const eventCounts = await deps.db.queryOne<{
      failed_auth_count: number;
      tamper_events: number;
      decryption_failures: number;
      simulated_events: number;
    }>(
      `SELECT
        COALESCE(SUM(CASE WHEN event_type = 'AUTH_LOGIN_FAILED' THEN 1 ELSE 0 END), 0) AS failed_auth_count,
        COALESCE(SUM(CASE WHEN category = 'tamper' AND is_simulated = 0 THEN 1 ELSE 0 END), 0) AS tamper_events,
        COALESCE(SUM(CASE WHEN event_type IN ('CLIENT_DECRYPTION_FAILED', 'CLIENT_BLAKE3_MISMATCH') AND is_simulated = 0 THEN 1 ELSE 0 END), 0) AS decryption_failures,
        COALESCE(SUM(CASE WHEN is_simulated = 1 THEN 1 ELSE 0 END), 0) AS simulated_events
       FROM security_audit_logs
       WHERE actor_user_id = ? OR actor_user_id IS NULL`,
      [authUser.userId]
    );

    const chainIntegrity = await deps.audit.verifyChain();

    return {
      algorithms: {
        symmetric: 'XChaCha20-Poly1305',
        kem: 'ML-KEM-768 (FIPS 203)',
        kdf: 'HKDF-SHA-256 + Argon2id',
        hash: 'BLAKE3',
        zkp: 'Groth16 (BN128 / Poseidon)',
      },
      metrics: {
        totalFiles: Number(fileStats?.total_files ?? 0),
        sharedWithMeFiles: Number(sharedCount?.shared_files ?? 0),
        totalEncryptedBytes: Number(fileStats?.total_encrypted_bytes ?? 0),
        zkVerifiedFiles: Number(fileStats?.zk_verified_files ?? 0),
        zkFailedFiles: Number(fileStats?.zk_failed_files ?? 0),
        activeDevices: Number(deviceStats?.active_devices ?? 0),
        revokedDevices: Number(deviceStats?.revoked_devices ?? 0),
        currentMaxKeyVersion: Number(deviceStats?.max_key_version ?? 1),
        totalKeyRotations: Number(rotationCount?.total_rotations ?? 0),
        failedAuthAttempts: Number(eventCounts?.failed_auth_count ?? 0),
        tamperDetectionEvents: Number(eventCounts?.tamper_events ?? 0),
        decryptionFailureEvents: Number(eventCounts?.decryption_failures ?? 0),
        simulatedDemoEvents: Number(eventCounts?.simulated_events ?? 0),
      },
      auditChain: chainIntegrity,
    };
  });
}
