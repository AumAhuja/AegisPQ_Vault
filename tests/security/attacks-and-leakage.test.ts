import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import {
  encryptFileForUpload,
  generateMlKem768KeyPair,
  toBase64,
  utf8Encode,
} from '@pqc/crypto-engine';
import { buildServer, type BuiltApp } from '@pqc/backend/src/app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const zkProvingDir = path.resolve(__dirname, '../../zk-system/proving-keys');

describe('Security Validation: Unauthorized Access, Interrupted Uploads, Tampering & Zero Leakage', () => {
  let ctx: BuiltApp;
  let tmpDir: string;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqzk-sec-'));
    ctx = await buildServer({
      nodeEnv: 'test',
      dbDriver: 'sqlite',
      sqlitePath: path.join(tmpDir, 'sec.sqlite'),
      storageDriver: 'local',
      localStoragePath: path.join(tmpDir, 'objects'),
      zkProvingKeysDir: zkProvingDir,
    });
  });

  afterAll(async () => {
    await ctx.app.close();
    await ctx.db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects interrupted uploads, blocks unauthorized access, and verifies zero plaintext/key leakage in DB, disk, and audit logs', async () => {
    const ownerKp = await generateMlKem768KeyPair(1);
    const attackerKp = await generateMlKem768KeyPair(1);

    const regOwner = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        email: 'owner@pqzk.local',
        displayName: 'Owner',
        password: 'OwnerPassword#2026',
        deviceName: 'OwnerDev',
        kemPublicKeyB64: toBase64(ownerKp.publicKey),
        keyFingerprint: ownerKp.fingerprint,
      },
    });
    const ownerToken = regOwner.json().token as string;
    const ownerDeviceId = regOwner.json().device.id as string;

    const regAttacker = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        email: 'attacker@pqzk.local',
        displayName: 'Attacker',
        password: 'AttackerPassword#2026',
        deviceName: 'AttackerDev',
        kemPublicKeyB64: toBase64(attackerKp.publicKey),
        keyFingerprint: attackerKp.fingerprint,
      },
    });
    const attackerToken = regAttacker.json().token as string;

    const secretMarker = 'UNIQUE_PLAINTEXT_CANARY_STRING_99887766';
    const fileId = crypto.randomUUID();
    const payload = utf8Encode(secretMarker.repeat(400));

    const encrypted = await encryptFileForUpload({
      fileId,
      fileName: 'top-secret-canary-filename.pdf',
      mimeType: 'application/pdf',
      data: payload,
      chunkSize: 4096,
      recipientPublicKey: ownerKp.publicKey,
      recipientDeviceId: ownerDeviceId,
      keyVersion: 1,
    });

    await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/files/init',
      headers: { authorization: `Bearer ${ownerToken}` },
      payload: {
        fileId,
        encryptedMetadataB64: encrypted.encryptedMetadataB64,
        encryptedMetadataNonceB64: encrypted.encryptedMetadataNonceB64,
        chunkSize: 4096,
        totalChunks: encrypted.chunks.length,
      },
    });

    // Simulate interrupted upload: upload only chunk 0 and try to finalize -> MUST fail
    const c0 = encrypted.chunks[0];
    await ctx.app.inject({
      method: 'PUT',
      url: `/api/v1/files/${fileId}/chunks/0`,
      headers: {
        authorization: `Bearer ${ownerToken}`,
        'content-type': 'application/octet-stream',
        'x-chunk-nonce': c0.nonceB64,
        'x-ciphertext-blake3': c0.ciphertextBlake3,
      },
      payload: Buffer.from(c0.ciphertext),
    });

    const prematureFinalize = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/files/${fileId}/finalize`,
      headers: { authorization: `Bearer ${ownerToken}` },
      payload: {
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        keyEnvelope: encrypted.keyEnvelope,
      },
    });
    expect(prematureFinalize.statusCode).toBe(400);
    expect(prematureFinalize.json().error).toMatch(/Incomplete chunk upload/);

    // Complete remaining chunks
    for (let i = 1; i < encrypted.chunks.length; i++) {
      const ch = encrypted.chunks[i];
      await ctx.app.inject({
        method: 'PUT',
        url: `/api/v1/files/${fileId}/chunks/${ch.index}`,
        headers: {
          authorization: `Bearer ${ownerToken}`,
          'content-type': 'application/octet-stream',
          'x-chunk-nonce': ch.nonceB64,
          'x-ciphertext-blake3': ch.ciphertextBlake3,
        },
        payload: Buffer.from(ch.ciphertext),
      });
    }

    const finOk = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/files/${fileId}/finalize`,
      headers: { authorization: `Bearer ${ownerToken}` },
      payload: {
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        keyEnvelope: encrypted.keyEnvelope,
      },
    });
    expect(finOk.statusCode).toBe(200);

    // Unauthorized access by Attacker -> 403 + recorded in audit log
    const unauthFile = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}`,
      headers: { authorization: `Bearer ${attackerToken}` },
    });
    expect(unauthFile.statusCode).toBe(403);

    const unauthChunk = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}/chunks/0`,
      headers: { authorization: `Bearer ${attackerToken}` },
    });
    expect(unauthChunk.statusCode).toBe(403);

    // Audit log redaction test: attempt to log a sensitive field -> must be [REDACTED]
    await ctx.audit.log({
      actorUserId: regOwner.json().user.id,
      eventType: 'SECURITY_REDACTION_CHECK',
      severity: 'info',
      category: 'crypto',
      details: {
        safeField: 'allowed',
        kemSecretKeyB64: 'SHOULD_NOT_APPEAR',
        fek: 'SHOULD_NOT_APPEAR',
        password: 'SHOULD_NOT_APPEAR',
      },
    });

    const chainCheck = await ctx.audit.verifyChain();
    expect(chainCheck.valid).toBe(true);

    // Verify ZERO plaintext content, filename, FEK, or private keys exist anywhere in SQLite DB or Object Storage
    const dbDump = fs.readFileSync(path.join(tmpDir, 'sec.sqlite'));
    expect(dbDump.includes(secretMarker)).toBe(false);
    expect(dbDump.includes('top-secret-canary-filename.pdf')).toBe(false);
    expect(dbDump.includes('SHOULD_NOT_APPEAR')).toBe(false);
    expect(dbDump.includes(toBase64(ownerKp.secretKey))).toBe(false);
    expect(dbDump.includes(toBase64(encrypted.fek))).toBe(false);

    const objDir = path.join(tmpDir, 'objects', 'files', fileId, 'v1');
    for (const entry of fs.readdirSync(objDir)) {
      const blob = fs.readFileSync(path.join(objDir, entry));
      expect(blob.includes(secretMarker)).toBe(false);
    }
  });
});
