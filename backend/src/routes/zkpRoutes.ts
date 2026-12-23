import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { verifyFileKnowledgeProof, type Groth16Proof } from '@pqc/zk-system';
import type { AppConfig } from '../config.js';
import type { DatabaseAdapter } from '../db/index.js';
import type { SecurityAuditLogger } from '../audit/index.js';
import { buildRequireAuth } from '../auth/cryptoAuth.js';

const VerifyZkSchema = z.object({
  fileId: z.string().min(1),
  challengeNonceHex: z.string().min(16).max(64),
  proof: z.object({
    pi_a: z.array(z.string()),
    pi_b: z.array(z.array(z.string())),
    pi_c: z.array(z.string()),
    protocol: z.string(),
    curve: z.string(),
  }),
  publicSignals: z.array(z.string()).length(4),
});

export function registerZkpRoutes(
  app: FastifyInstance,
  deps: { db: DatabaseAdapter; audit: SecurityAuditLogger; config: AppConfig }
) {
  const requireAuth = buildRequireAuth(deps.config.jwtSecret);
  const vkeyPath = path.join(deps.config.zkProvingKeysDir, 'verification_key.json');
  const wasmPath = path.join(deps.config.zkProvingKeysDir, 'file_commitment_js', 'file_commitment.wasm');
  const zkeyPath = path.join(deps.config.zkProvingKeysDir, 'file_commitment_final.zkey');

  function loadVerificationKey(): Record<string, unknown> | null {
    if (!fs.existsSync(vkeyPath)) return null;
    return JSON.parse(fs.readFileSync(vkeyPath, 'utf8')) as Record<string, unknown>;
  }

  app.get('/api/v1/zkp/verification-key', async () => {
    const vkey = loadVerificationKey();
    return {
      provingAssetsAvailable: Boolean(vkey && fs.existsSync(wasmPath) && fs.existsSync(zkeyPath)),
      circuitName: 'FileIntegrityCommitment',
      provingSystem: 'Groth16-BN128',
      hashFunction: 'Poseidon(6) & Poseidon(3)',
      verificationKey: vkey,
      semantics: {
        proves:
          'Knowledge of a 256-bit BLAKE3 digest, 256-bit HKDF-derived file secret, and 128-bit blinding salt opening the published Poseidon commitment bound to fileId and a fresh challengeNonce.',
        doesNotProve:
          'Does not prove inside the SNARK that the XChaCha20-Poly1305 ciphertext in object storage decrypts to that BLAKE3 digest; ciphertext integrity is enforced by Poly1305 AEAD tags + client BLAKE3 verification.',
      },
    };
  });

  app.get('/api/v1/zkp/artifacts/:asset', async (request, reply) => {
    const { asset } = request.params as { asset: string };
    let targetPath: string | null = null;
    let contentType = 'application/octet-stream';
    if (asset === 'file_commitment.wasm') {
      targetPath = wasmPath;
      contentType = 'application/wasm';
    } else if (asset === 'file_commitment_final.zkey') {
      targetPath = zkeyPath;
    } else {
      return reply.code(404).send({ error: 'Unknown ZK artifact' });
    }
    if (!fs.existsSync(targetPath)) {
      return reply.code(404).send({ error: 'ZK proving artifacts not compiled yet' });
    }
    reply.header('Content-Type', contentType);
    return reply.send(fs.readFileSync(targetPath));
  });

  app.post('/api/v1/zkp/challenge', { preHandler: requireAuth }, async () => {
    const challengeNonceHex = crypto.randomBytes(16).toString('hex');
    const challengeNonceDec = BigInt('0x' + challengeNonceHex).toString(10);
    return {
      challengeNonceHex,
      challengeNonceDec,
      issuedAt: new Date().toISOString(),
    };
  });

  app.post('/api/v1/zkp/verify', { preHandler: requireAuth }, async (request, reply) => {
    const parsed = VerifyZkSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid ZK proof payload', details: parsed.error.flatten() });
    }

    const vkey = loadVerificationKey();
    if (!vkey) {
      return reply.code(503).send({ error: 'ZK verification key is unavailable on server' });
    }

    const authUser = request.authUser!;
    const file = await deps.db.queryOne<{
      id: string;
      owner_id: string;
      zk_commitment: string | null;
      zk_file_id_field: string | null;
    }>('SELECT id, owner_id, zk_commitment, zk_file_id_field FROM files WHERE id = ?', [
      parsed.data.fileId,
    ]);

    if (!file) return reply.code(404).send({ error: 'File not found' });

    // Allow owner or authorized recipient to trigger verification
    if (file.owner_id !== authUser.userId) {
      const env = await deps.db.queryOne<{ id: string }>(
        'SELECT id FROM key_envelopes WHERE file_id = ? AND recipient_user_id = ? AND revoked = 0',
        [file.id, authUser.userId]
      );
      if (!env) return reply.code(403).send({ error: 'Access denied for ZK verification' });
    }

    const expectedChallengeDec = BigInt('0x' + parsed.data.challengeNonceHex.replace(/^0x/i, '')).toString(10);

    const verification = await verifyFileKnowledgeProof({
      verificationKey: vkey,
      proof: parsed.data.proof as Groth16Proof,
      publicSignals: parsed.data.publicSignals,
      expectedCommitment: file.zk_commitment ?? undefined,
      expectedFileIdField: file.zk_file_id_field ?? undefined,
      expectedChallengeNonce: expectedChallengeDec,
    });

    const now = new Date().toISOString();
    const proofId = crypto.randomUUID();
    const [commitment, sessionTag, fileIdField, challengeNonce] = parsed.data.publicSignals;

    await deps.db.transaction(async (tx) => {
      await tx.execute(
        `INSERT INTO zk_proofs (
          id, file_id, prover_user_id, commitment, file_id_field, challenge_nonce,
          session_tag, proof_json, public_signals_json, verified, verifier_note, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          proofId,
          file.id,
          authUser.userId,
          commitment,
          fileIdField,
          challengeNonce,
          sessionTag,
          JSON.stringify(parsed.data.proof),
          JSON.stringify(parsed.data.publicSignals),
          verification.valid ? 1 : 0,
          verification.reason ?? 'Groth16 BN128 pairing verified',
          now,
        ]
      );

      await tx.execute(
        `UPDATE files SET zk_status = ?, zk_verified_at = ?, updated_at = ? WHERE id = ?`,
        [verification.valid ? 'verified' : 'failed', now, now, file.id]
      );
    });

    await deps.audit.log({
      actorUserId: authUser.userId,
      eventType: verification.valid ? 'ZKP_VERIFIED' : 'ZKP_VERIFICATION_FAILED',
      severity: verification.valid ? 'info' : 'warning',
      category: 'zkp',
      resourceType: 'file',
      resourceId: file.id,
      details: {
        proofId,
        commitment,
        sessionTag,
        valid: verification.valid,
        reason: verification.reason ?? null,
      },
      ipAddress: request.ip,
    });

    return reply.code(verification.valid ? 200 : 400).send({
      proofId,
      valid: verification.valid,
      reason: verification.reason ?? 'Verified against Groth16 BN128 verification key',
      publicSignals: parsed.data.publicSignals,
      verifiedAt: now,
    });
  });

  app.get('/api/v1/zkp/proofs/:fileId', { preHandler: requireAuth }, async (request, reply) => {
    const { fileId } = request.params as { fileId: string };
    const authUser = request.authUser!;
    const file = await deps.db.queryOne<{ id: string; owner_id: string }>(
      'SELECT id, owner_id FROM files WHERE id = ?',
      [fileId]
    );
    if (!file) return reply.code(404).send({ error: 'File not found' });

    if (file.owner_id !== authUser.userId) {
      const env = await deps.db.queryOne<{ id: string }>(
        'SELECT id FROM key_envelopes WHERE file_id = ? AND recipient_user_id = ? AND revoked = 0',
        [fileId, authUser.userId]
      );
      if (!env) return reply.code(403).send({ error: 'Access denied' });
    }

    const proofs = await deps.db.queryAll<{
      id: string;
      commitment: string;
      file_id_field: string;
      challenge_nonce: string;
      session_tag: string;
      public_signals_json: string;
      verified: number;
      verifier_note: string | null;
      created_at: string;
    }>('SELECT * FROM zk_proofs WHERE file_id = ? ORDER BY created_at DESC', [fileId]);

    return {
      proofs: proofs.map((p) => ({
        id: p.id,
        commitment: p.commitment,
        fileIdField: p.file_id_field,
        challengeNonce: p.challenge_nonce,
        sessionTag: p.session_tag,
        publicSignals: JSON.parse(p.public_signals_json) as string[],
        verified: Boolean(p.verified),
        verifierNote: p.verifier_note,
        createdAt: p.created_at,
      })),
    };
  });
}
