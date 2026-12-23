import crypto from 'node:crypto';
import type { DatabaseAdapter } from '../db/index.js';

const FORBIDDEN_SECRET_KEYS = new Set([
  'password',
  'passwordhash',
  'secretkey',
  'kemsecretkey',
  'kemsecretkeyb64',
  'fek',
  'privatekey',
  'plaintext',
  'witness',
  'recoverykey',
  'passphrase',
  'kek',
  'plaintextblake3',
  'blakedigest',
]);

/**
 * Strips any sensitive fields if accidentally passed so the audit log
 * never stores plaintext secrets, passwords, FEKs, private keys, or witnesses.
 */
export function redactAuditDetails(input: Record<string, unknown>): Record<string, unknown> {
  const sanitized: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(input)) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_SECRET_KEYS.has(lower) || lower.includes('secret') || lower.includes('private')) {
      sanitized[key] = '[REDACTED]';
      continue;
    }
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      sanitized[key] = redactAuditDetails(val as Record<string, unknown>);
    } else {
      sanitized[key] = val;
    }
  }
  return sanitized;
}

export interface AuditEventInput {
  actorUserId?: string | null;
  actorDeviceId?: string | null;
  eventType: string;
  severity: 'info' | 'warning' | 'critical';
  category: 'auth' | 'crypto' | 'vault' | 'sharing' | 'zkp' | 'key_mgmt' | 'tamper';
  isSimulated?: boolean;
  resourceType?: string | null;
  resourceId?: string | null;
  details?: Record<string, unknown>;
  ipAddress?: string | null;
}

export interface AuditRow {
  id: string;
  sequence_num: number;
  actor_user_id: string | null;
  actor_device_id: string | null;
  event_type: string;
  severity: string;
  category: string;
  is_simulated: number;
  resource_type: string | null;
  resource_id: string | null;
  details_json: string;
  prev_entry_hash: string;
  entry_hash: string;
  ip_address: string | null;
  created_at: string;
}

function computeEntryHash(params: {
  sequenceNum: number;
  prevEntryHash: string;
  eventType: string;
  actorUserId: string | null;
  detailsJson: string;
  createdAt: string;
}): string {
  const canonical = [
    String(params.sequenceNum),
    params.prevEntryHash,
    params.eventType,
    params.actorUserId ?? '',
    params.detailsJson,
    params.createdAt,
  ].join('|');
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export class SecurityAuditLogger {
  constructor(private readonly db: DatabaseAdapter) {}

  async log(event: AuditEventInput): Promise<AuditRow> {
    const safeDetails = redactAuditDetails(event.details ?? {});
    const detailsJson = JSON.stringify(safeDetails);
    const createdAt = new Date().toISOString();
    const id = crypto.randomUUID();

    return this.db.transaction(async (tx) => {
      const last = await tx.queryOne<{ sequence_num: number; entry_hash: string }>(
        'SELECT sequence_num, entry_hash FROM security_audit_logs ORDER BY sequence_num DESC LIMIT 1'
      );
      const sequenceNum = (last?.sequence_num ?? 0) + 1;
      const prevEntryHash = last?.entry_hash ?? '0'.repeat(64);
      const entryHash = computeEntryHash({
        sequenceNum,
        prevEntryHash,
        eventType: event.eventType,
        actorUserId: event.actorUserId ?? null,
        detailsJson,
        createdAt,
      });

      await tx.execute(
        `INSERT INTO security_audit_logs (
          id, sequence_num, actor_user_id, actor_device_id, event_type,
          severity, category, is_simulated, resource_type, resource_id,
          details_json, prev_entry_hash, entry_hash, ip_address, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          id,
          sequenceNum,
          event.actorUserId ?? null,
          event.actorDeviceId ?? null,
          event.eventType,
          event.severity,
          event.category,
          event.isSimulated ? 1 : 0,
          event.resourceType ?? null,
          event.resourceId ?? null,
          detailsJson,
          prevEntryHash,
          entryHash,
          event.ipAddress ?? null,
          createdAt,
        ]
      );

      return {
        id,
        sequence_num: sequenceNum,
        actor_user_id: event.actorUserId ?? null,
        actor_device_id: event.actorDeviceId ?? null,
        event_type: event.eventType,
        severity: event.severity,
        category: event.category,
        is_simulated: event.isSimulated ? 1 : 0,
        resource_type: event.resourceType ?? null,
        resource_id: event.resourceId ?? null,
        details_json: detailsJson,
        prev_entry_hash: prevEntryHash,
        entry_hash: entryHash,
        ip_address: event.ipAddress ?? null,
        created_at: createdAt,
      };
    });
  }

  async verifyChain(): Promise<{ valid: boolean; totalEntries: number; brokenAtSequence?: number }> {
    const rows = await this.db.queryAll<AuditRow>(
      'SELECT * FROM security_audit_logs ORDER BY sequence_num ASC'
    );
    let expectedPrev = '0'.repeat(64);
    for (const row of rows) {
      if (row.prev_entry_hash !== expectedPrev) {
        return { valid: false, totalEntries: rows.length, brokenAtSequence: row.sequence_num };
      }
      const recomputed = computeEntryHash({
        sequenceNum: row.sequence_num,
        prevEntryHash: row.prev_entry_hash,
        eventType: row.event_type,
        actorUserId: row.actor_user_id,
        detailsJson: row.details_json,
        createdAt: row.created_at,
      });
      if (recomputed !== row.entry_hash) {
        return { valid: false, totalEntries: rows.length, brokenAtSequence: row.sequence_num };
      }
      expectedPrev = row.entry_hash;
    }
    return { valid: true, totalEntries: rows.length };
  }
}
