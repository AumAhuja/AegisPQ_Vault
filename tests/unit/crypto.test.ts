import { describe, it, expect } from 'vitest';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import {
  MLKEM768_CIPHERTEXT_BYTES,
  MLKEM768_PUBLIC_KEY_BYTES,
  MLKEM768_SECRET_KEY_BYTES,
  blake3Hex,
  buildChunkAad,
  computeKeyFingerprint,
  createRecoveryCapsule,
  createStreamingBlake3,
  decapsulateAndUnwrapFek,
  decryptFileFromChunks,
  decryptSecretKeyBundle,
  decryptXChaCha20Poly1305,
  encapsulateAndWrapFek,
  encryptFileForUpload,
  encryptSecretKeyBundle,
  encryptXChaCha20Poly1305,
  fromHex,
  generateFek,
  generateMlKem768KeyPair,
  generateRecoveryKey,
  openRecoveryCapsule,
  toBase64,
  toHex,
  utf8Encode,
} from '@pqc/crypto-engine';

describe('Cryptographic Known-Answer Tests (KAT) & Core Primitives', () => {
  it('matches official BLAKE3 KAT vectors (empty string & "abc")', async () => {
    // Official BLAKE3 test vectors from https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json
    const emptyDigest = await blake3Hex(new Uint8Array(0));
    expect(emptyDigest).toBe('af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');

    const abcDigest = await blake3Hex('abc');
    expect(abcDigest).toBe('6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85');

    const streaming = await createStreamingBlake3();
    streaming.update(utf8Encode('a'));
    streaming.update(utf8Encode('bc'));
    expect(streaming.digestHex()).toBe(abcDigest);
  });

  it('matches RFC 5869 HKDF-SHA-256 Test Case 1 KAT vector', () => {
    const ikm = fromHex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b');
    const salt = fromHex('000102030405060708090a0b0c');
    const info = fromHex('f0f1f2f3f4f5f6f7f8f9');
    const okm = hkdf(sha256, ikm, salt, info, 42);
    expect(toHex(okm)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'
    );
  });

  it('encrypts and decrypts with XChaCha20-Poly1305 and rejects tampered ciphertext or AAD', async () => {
    const key = await generateFek();
    const plaintext = utf8Encode('Top secret post-quantum payload');
    const aad = buildChunkAad({ fileId: 'f-1', version: 1, chunkIndex: 0, totalChunks: 1 });
    const { ciphertext, nonce } = await encryptXChaCha20Poly1305(plaintext, key, aad);

    const decrypted = await decryptXChaCha20Poly1305(ciphertext, key, nonce, aad);
    expect(Buffer.from(decrypted).toString('utf8')).toBe('Top secret post-quantum payload');

    // Flip 1 bit in ciphertext
    const badCiphertext = new Uint8Array(ciphertext);
    badCiphertext[0] ^= 0x01;
    await expect(decryptXChaCha20Poly1305(badCiphertext, key, nonce, aad)).rejects.toThrow();

    // Wrong AAD (chunk index swap)
    const wrongAad = buildChunkAad({ fileId: 'f-1', version: 1, chunkIndex: 1, totalChunks: 1 });
    await expect(decryptXChaCha20Poly1305(ciphertext, key, nonce, wrongAad)).rejects.toThrow();

    // Wrong key
    const wrongKey = await generateFek();
    await expect(decryptXChaCha20Poly1305(ciphertext, wrongKey, nonce, aad)).rejects.toThrow();
  });

  it('performs FIPS 203 ML-KEM-768 keygen, encapsulation, decapsulation, and rejects tampered KEM ciphertext', async () => {
    const deterministicSeed = new Uint8Array(64).fill(0x42);
    const kp = await generateMlKem768KeyPair(1, deterministicSeed);
    expect(kp.publicKey.length).toBe(MLKEM768_PUBLIC_KEY_BYTES);
    expect(kp.secretKey.length).toBe(MLKEM768_SECRET_KEY_BYTES);

    // Deterministic seed yields identical public key & fingerprint
    const kpRepeat = await generateMlKem768KeyPair(1, deterministicSeed);
    expect(await computeKeyFingerprint(kpRepeat.publicKey)).toBe(kp.fingerprint);

    const fek = await generateFek();
    const envelope = await encapsulateAndWrapFek({
      fek,
      recipientPublicKey: kp.publicKey,
      recipientDeviceId: 'dev-1',
      fileId: 'file-123',
      fileVersion: 1,
      keyVersion: 1,
    });

    const ctBytes = Buffer.from(envelope.kemCiphertextB64, 'base64');
    expect(ctBytes.length).toBe(MLKEM768_CIPHERTEXT_BYTES);

    const unwrapped = await decapsulateAndUnwrapFek({
      envelope,
      recipientSecretKey: kp.secretKey,
      fileId: 'file-123',
    });
    expect(toHex(unwrapped)).toBe(toHex(fek));

    // Tamper ML-KEM ciphertext -> implicit rejection yields different shared secret -> AEAD unwrap fails
    const tamperedCt = new Uint8Array(ctBytes);
    tamperedCt[10] ^= 0xff;
    await expect(
      decapsulateAndUnwrapFek({
        envelope: { ...envelope, kemCiphertextB64: toBase64(tamperedCt) },
        recipientSecretKey: kp.secretKey,
        fileId: 'file-123',
      })
    ).rejects.toThrow();
  });

  it('encrypts/decrypts chunked files and rejects missing, reordered, or corrupted chunks', async () => {
    const kp = await generateMlKem768KeyPair(1);
    const data = new Uint8Array(25000).map((_, i) => (i * 17) & 0xff);

    const encrypted = await encryptFileForUpload({
      fileId: 'file-chunked-1',
      fileName: 'binary.dat',
      mimeType: 'application/octet-stream',
      data,
      chunkSize: 8192, // 4 chunks
      recipientPublicKey: kp.publicKey,
      recipientDeviceId: 'dev-1',
      keyVersion: 1,
    });

    expect(encrypted.chunks.length).toBe(4);

    // Valid decrypt
    const decrypted = await decryptFileFromChunks({
      fileId: 'file-chunked-1',
      envelope: encrypted.keyEnvelope,
      recipientSecretKey: kp.secretKey,
      encryptedManifestB64: encrypted.encryptedManifestB64,
      encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
      chunks: encrypted.chunks.map((c) => ({
        index: c.index,
        nonceB64: c.nonceB64,
        ciphertext: c.ciphertext,
      })),
    });
    expect(decrypted.integrityVerified).toBe(true);
    expect(decrypted.recomputedBlake3Hex).toBe(encrypted.blake3DigestHex);
    expect(Buffer.compare(decrypted.plaintext, data)).toBe(0);

    // Missing chunk
    await expect(
      decryptFileFromChunks({
        fileId: 'file-chunked-1',
        envelope: encrypted.keyEnvelope,
        recipientSecretKey: kp.secretKey,
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        chunks: encrypted.chunks.slice(0, 3).map((c) => ({
          index: c.index,
          nonceB64: c.nonceB64,
          ciphertext: c.ciphertext,
        })),
      })
    ).rejects.toThrow(/Chunk count mismatch/);

    // Reordered chunks
    const reordered = [
      encrypted.chunks[0],
      encrypted.chunks[2],
      encrypted.chunks[1],
      encrypted.chunks[3],
    ].map((c) => ({ index: c.index, nonceB64: c.nonceB64, ciphertext: c.ciphertext }));
    await expect(
      decryptFileFromChunks({
        fileId: 'file-chunked-1',
        envelope: encrypted.keyEnvelope,
        recipientSecretKey: kp.secretKey,
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        chunks: reordered,
      })
    ).rejects.toThrow(/Chunk order mismatch/);

    // Corrupted chunk ciphertext
    const corrupted = encrypted.chunks.map((c, idx) => {
      const ct = new Uint8Array(c.ciphertext);
      if (idx === 1) ct[5] ^= 0x80;
      return { index: c.index, nonceB64: c.nonceB64, ciphertext: ct };
    });
    await expect(
      decryptFileFromChunks({
        fileId: 'file-chunked-1',
        envelope: encrypted.keyEnvelope,
        recipientSecretKey: kp.secretKey,
        encryptedManifestB64: encrypted.encryptedManifestB64,
        encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
        chunks: corrupted,
      })
    ).rejects.toThrow(/tampering or corruption/);
  });

  it('protects client secret key bundles with Argon2id + recovery capsule without backdoors', async () => {
    const kp = await generateMlKem768KeyPair(1);
    const bundle = {
      proto: 'pqzk-keystore-v1' as const,
      userId: 'user-1',
      deviceId: 'dev-1',
      keyVersion: 1,
      kemPublicKeyB64: toBase64(kp.publicKey),
      kemSecretKeyB64: toBase64(kp.secretKey),
      keyFingerprint: kp.fingerprint,
      previousKeys: [],
      createdAt: new Date().toISOString(),
    };

    const encryptedRecord = await encryptSecretKeyBundle(bundle, 'CorrectVaultPass#2026');
    const restored = await decryptSecretKeyBundle(encryptedRecord, 'CorrectVaultPass#2026');
    expect(restored.keyFingerprint).toBe(kp.fingerprint);
    await expect(decryptSecretKeyBundle(encryptedRecord, 'WrongPassphrase#999')).rejects.toThrow();

    const recoveryKey = await generateRecoveryKey();
    const capsule = await createRecoveryCapsule(bundle, recoveryKey);
    const recovered = await openRecoveryCapsule(capsule, recoveryKey, 'user-1');
    expect(recovered.kemSecretKeyB64).toBe(bundle.kemSecretKeyB64);

    const wrongRecoveryKey = await generateRecoveryKey();
    await expect(openRecoveryCapsule(capsule, wrongRecoveryKey, 'user-1')).rejects.toThrow();
  });
});
