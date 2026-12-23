import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, it, expect } from 'vitest';
import {
  decapsulateAndUnwrapFek,
  decryptFileFromChunks,
  deriveZkFileSecret,
  encapsulateAndWrapFek,
  encryptFileForUpload,
  fromBase64,
  generateMlKem768KeyPair,
  toBase64,
  utf8Encode,
} from '@pqc/crypto-engine';
import {
  buildZkWitnessInputs,
  computeFilePoseidonCommitment,
  generateFileKnowledgeProof,
} from '@pqc/zk-system';
import { buildServer, type BuiltApp } from '@pqc/backend/src/app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const zkProvingDir = path.resolve(__dirname, '../../zk-system/proving-keys');

describe('End-to-End Backend Integration: Upload, Decrypt, ZKP, Share, Revoke, Rotate', () => {
  let ctx: BuiltApp;
  let tmpDir: string;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqzk-int-'));
    ctx = await buildServer({
      nodeEnv: 'test',
      dbDriver: 'sqlite',
      sqlitePath: path.join(tmpDir, 'test.sqlite'),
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

  async function registerUser(email: string, displayName: string, deviceName: string) {
    const kp = await generateMlKem768KeyPair(1);
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        email,
        displayName,
        password: 'StrongPassword#2026',
        deviceName,
        kemPublicKeyB64: toBase64(kp.publicKey),
        keyFingerprint: kp.fingerprint,
      },
    });
    expect(res.statusCode).toBe(201);
    const body = res.json();
    return { token: body.token as string, user: body.user, device: body.device, kp };
  }

  it('completes encrypted chunked upload, retrieval, decryption, BLAKE3 verification, ZKP, sharing, revocation, and key rotation', async () => {
    const alice = await registerUser('alice@pqzk.local', 'Alice Quantum', 'Alice Laptop');
    const bob = await registerUser('bob@pqzk.local', 'Bob Verifier', 'Bob Workstation');

    const fileId = crypto.randomUUID();
    const originalData = utf8Encode('Confidential Post-Quantum Engineering Blueprint v1.0\n'.repeat(600));
    const encrypted = await encryptFileForUpload({
      fileId,
      fileName: 'quantum-blueprint.txt',
      mimeType: 'text/plain',
      data: originalData,
      chunkSize: 8192,
      recipientPublicKey: alice.kp.publicKey,
      recipientDeviceId: alice.device.id,
      recipientKeyFingerprint: alice.kp.fingerprint,
      keyVersion: 1,
    });

    const zkSecret = deriveZkFileSecret(encrypted.fek, encrypted.zkSecretSalt);
    const commitmentRec = await computeFilePoseidonCommitment({
      blake3DigestHex: encrypted.blake3DigestHex,
      zkFileSecret: zkSecret,
      zkSecretSalt: encrypted.zkSecretSalt,
      fileId,
    });

    // 1. Init upload
    const initRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/files/init',
      headers: { authorization: `Bearer ${alice.token}` },
      payload: {
        fileId,
        encryptedMetadataB64: encrypted.encryptedMetadataB64,
        encryptedMetadataNonceB64: encrypted.encryptedMetadataNonceB64,
        chunkSize: 8192,
        totalChunks: encrypted.chunks.length,
      },
    });
    expect(initRes.statusCode).toBe(201);

    // 2. Upload chunks
    for (const chunk of encrypted.chunks) {
      const chunkRes = await ctx.app.inject({
        method: 'PUT',
        url: `/api/v1/files/${fileId}/chunks/${chunk.index}`,
        headers: {
          authorization: `Bearer ${alice.token}`,
          'content-type': 'application/octet-stream',
          'x-chunk-nonce': chunk.nonceB64,
          'x-ciphertext-blake3': chunk.ciphertextBlake3,
        },
        payload: Buffer.from(chunk.ciphertext),
      });
      expect(chunkRes.statusCode).toBe(200);
    }

    // 3. Finalize upload
    const finRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/files/${fileId}/finalize`,
      headers: { authorization: `Bearer ${alice.token}` },
      payload: {
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        keyEnvelope: encrypted.keyEnvelope,
        zkCommitment: commitmentRec.commitment,
        zkFileIdField: commitmentRec.fileIdField,
      },
    });
    expect(finRes.statusCode).toBe(200);

    // 4. Download & decrypt as Alice
    const getFileRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}`,
      headers: { authorization: `Bearer ${alice.token}` },
    });
    expect(getFileRes.statusCode).toBe(200);
    const filePayload = getFileRes.json();

    const downloadedChunks = [];
    for (const c of filePayload.chunks) {
      const binRes = await ctx.app.inject({
        method: 'GET',
        url: `/api/v1/files/${fileId}/chunks/${c.index}`,
        headers: { authorization: `Bearer ${alice.token}` },
      });
      expect(binRes.statusCode).toBe(200);
      downloadedChunks.push({
        index: c.index,
        nonceB64: c.nonceB64,
        ciphertext: new Uint8Array(binRes.rawPayload),
      });
    }

    const decrypted = await decryptFileFromChunks({
      fileId,
      envelope: filePayload.envelopes[0],
      recipientSecretKey: alice.kp.secretKey,
      encryptedManifestB64: filePayload.file.encryptedManifestB64,
      encryptedManifestNonceB64: filePayload.file.encryptedManifestNonceB64,
      chunks: downloadedChunks,
    });
    expect(decrypted.integrityVerified).toBe(true);
    expect(decrypted.recomputedBlake3Hex).toBe(encrypted.blake3DigestHex);
    expect(Buffer.compare(decrypted.plaintext, originalData)).toBe(0);

    // 5. Generate & verify ZK Proof against backend
    const chalRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/zkp/challenge',
      headers: { authorization: `Bearer ${alice.token}` },
    });
    expect(chalRes.statusCode).toBe(200);
    const { challengeNonceHex } = chalRes.json();

    const witness = await buildZkWitnessInputs({
      blake3DigestHex: encrypted.blake3DigestHex,
      zkFileSecret: zkSecret,
      zkSecretSaltB64: toBase64(encrypted.zkSecretSalt),
      fileId,
      challengeNonceHex,
    });
    const proofBundle = await generateFileKnowledgeProof({
      witness,
      wasmPathOrBytes: path.join(zkProvingDir, 'file_commitment_js', 'file_commitment.wasm'),
      zkeyPathOrBytes: path.join(zkProvingDir, 'file_commitment_final.zkey'),
    });

    const verifyRes = await ctx.app.inject({
      method: 'POST',
      url: '/api/v1/zkp/verify',
      headers: { authorization: `Bearer ${alice.token}` },
      payload: {
        fileId,
        challengeNonceHex,
        proof: proofBundle.proof,
        publicSignals: proofBundle.publicSignals,
      },
    });
    expect(verifyRes.statusCode).toBe(200);
    expect(verifyRes.json().valid).toBe(true);

    // 6. Share file with Bob using Bob's ML-KEM-768 public key
    const lookupRes = await ctx.app.inject({
      method: 'GET',
      url: '/api/v1/keys/users/lookup?email=bob@pqzk.local',
      headers: { authorization: `Bearer ${alice.token}` },
    });
    expect(lookupRes.statusCode).toBe(200);
    const bobInfo = lookupRes.json();
    const bobDevice = bobInfo.devices[0];

    const bobEnvelope = await encapsulateAndWrapFek({
      fek: encrypted.fek,
      recipientPublicKey: fromBase64(bobDevice.kemPublicKeyB64),
      recipientDeviceId: bobDevice.id,
      recipientKeyFingerprint: bobDevice.keyFingerprint,
      fileId,
      fileVersion: 1,
      keyVersion: bobDevice.keyVersion,
    });

    const shareRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/files/${fileId}/share`,
      headers: { authorization: `Bearer ${alice.token}` },
      payload: {
        recipientUserId: bobInfo.user.id,
        permission: 'read',
        envelopes: [bobEnvelope],
      },
    });
    expect(shareRes.statusCode).toBe(200);

    // Bob retrieves and decrypts the shared file!
    const bobGetRes = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}`,
      headers: { authorization: `Bearer ${bob.token}` },
    });
    expect(bobGetRes.statusCode).toBe(200);
    const bobPayload = bobGetRes.json();
    const bobDecrypted = await decryptFileFromChunks({
      fileId,
      envelope: bobPayload.envelopes[0],
      recipientSecretKey: bob.kp.secretKey,
      encryptedManifestB64: bobPayload.file.encryptedManifestB64,
      encryptedManifestNonceB64: bobPayload.file.encryptedManifestNonceB64,
      chunks: downloadedChunks,
    });
    expect(Buffer.compare(bobDecrypted.plaintext, originalData)).toBe(0);

    // 7. Revoke Bob's share access -> Bob is blocked (403)
    const revokeRes = await ctx.app.inject({
      method: 'DELETE',
      url: `/api/v1/files/${fileId}/shares/${bobInfo.user.id}`,
      headers: { authorization: `Bearer ${alice.token}` },
    });
    expect(revokeRes.statusCode).toBe(200);

    const bobDenied = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}`,
      headers: { authorization: `Bearer ${bob.token}` },
    });
    expect(bobDenied.statusCode).toBe(403);

    // 8. Key Rotation for Alice's device (ML-KEM v1 -> v2)
    const newAliceKp = await generateMlKem768KeyPair(2);
    const unwrappedFek = await decapsulateAndUnwrapFek({
      envelope: filePayload.envelopes[0],
      recipientSecretKey: alice.kp.secretKey,
      fileId,
    });
    const rotatedEnvelope = await encapsulateAndWrapFek({
      fek: unwrappedFek,
      recipientPublicKey: newAliceKp.publicKey,
      recipientDeviceId: alice.device.id,
      recipientKeyFingerprint: newAliceKp.fingerprint,
      fileId,
      fileVersion: 1,
      keyVersion: 2,
    });

    const rotRes = await ctx.app.inject({
      method: 'POST',
      url: `/api/v1/devices/${alice.device.id}/rotate`,
      headers: { authorization: `Bearer ${alice.token}` },
      payload: {
        newKemPublicKeyB64: toBase64(newAliceKp.publicKey),
        newKeyFingerprint: newAliceKp.fingerprint,
        rewrappedEnvelopes: [
          {
            fileId,
            fileVersion: 1,
            kemCiphertextB64: rotatedEnvelope.kemCiphertextB64,
            wrapNonceB64: rotatedEnvelope.wrapNonceB64,
            wrappedFekB64: rotatedEnvelope.wrappedFekB64,
          },
        ],
      },
    });
    expect(rotRes.statusCode).toBe(200);
    expect(rotRes.json().newKeyVersion).toBe(2);

    // Verify Alice can decrypt using the rotated v2 secret key!
    const postRotFile = await ctx.app.inject({
      method: 'GET',
      url: `/api/v1/files/${fileId}`,
      headers: { authorization: `Bearer ${alice.token}` },
    });
    const postRotBody = postRotFile.json();
    expect(postRotBody.envelopes[0].keyVersion).toBe(2);

    const postRotDecrypted = await decryptFileFromChunks({
      fileId,
      envelope: postRotBody.envelopes[0],
      recipientSecretKey: newAliceKp.secretKey,
      encryptedManifestB64: postRotBody.file.encryptedManifestB64,
      encryptedManifestNonceB64: postRotBody.file.encryptedManifestNonceB64,
      chunks: downloadedChunks,
    });
    expect(Buffer.compare(postRotDecrypted.plaintext, originalData)).toBe(0);
  });
});
