import {
  DEFAULT_CHUNK_SIZE,
  createRecoveryCapsule,
  decapsulateAndUnwrapFek,
  decryptFileFromChunks,
  decryptFileMetadata,
  deriveZkFileSecret,
  encapsulateAndWrapFek,
  encryptFileForUpload,
  encryptFileMetadataWithFek,
  encryptSecretKeyBundle,
  fromBase64,
  generateMlKem768KeyPair,
  generateRecoveryKey,
  openRecoveryCapsule,
  rotateDeviceKeyBundle,
  secureZero,
  toBase64,
  type ClientSecretKeyBundle,
  type FileMetadataPlaintext,
  type KeyEnvelope,
  type RecoveryCapsule,
} from '@pqc/crypto-engine';
import {
  buildZkWitnessInputs,
  computeFilePoseidonCommitment,
  generateFileKnowledgeProof,
  type ZkProofBundle,
} from '@pqc/zk-system';
import { api, type ApiFileSummary } from '../api/client';
import { saveEncryptedKeyRecord } from './indexedDbKeystore';

let cachedWasmBytes: Uint8Array | null = null;
let cachedZkeyBytes: Uint8Array | null = null;

async function getBrowserZkProvingArtifacts(): Promise<{ wasm: Uint8Array; zkey: Uint8Array }> {
  if (!cachedWasmBytes) {
    cachedWasmBytes = await api.fetchZkArtifact('file_commitment.wasm');
  }
  if (!cachedZkeyBytes) {
    cachedZkeyBytes = await api.fetchZkArtifact('file_commitment_final.zkey');
  }
  return { wasm: cachedWasmBytes, zkey: cachedZkeyBytes };
}

/**
 * Extracts the appropriate ML-KEM-768 secret key (current or retired version)
 * from the unlocked client bundle to decapsulate a given KeyEnvelope.
 */
export function selectSecretKeyForEnvelope(
  bundle: ClientSecretKeyBundle,
  envelope: KeyEnvelope
): Uint8Array {
  if (bundle.keyVersion === envelope.keyVersion) {
    return fromBase64(bundle.kemSecretKeyB64);
  }
  const historical = bundle.previousKeys.find((k) => k.keyVersion === envelope.keyVersion);
  if (historical) {
    return fromBase64(historical.kemSecretKeyB64);
  }
  // Fallback to active key if keyVersion matches current device
  return fromBase64(bundle.kemSecretKeyB64);
}

export function findEnvelopeForBundle(
  file: ApiFileSummary,
  bundle: ClientSecretKeyBundle
): KeyEnvelope | null {
  const match =
    file.envelopes.find((e) => e.recipientDeviceId === bundle.deviceId) ?? file.envelopes[0];
  if (!match) return null;
  return {
    kemAlgorithm: 'ML-KEM-768',
    kemCiphertextB64: match.kemCiphertextB64,
    wrapNonceB64: match.wrapNonceB64,
    wrappedFekB64: match.wrappedFekB64,
    keyVersion: match.keyVersion,
    fileVersion: match.fileVersion,
    recipientDeviceId: match.recipientDeviceId,
    recipientKeyFingerprint: bundle.keyFingerprint,
  };
}

export async function createIdentityAndKeystore(params: {
  userId: string;
  deviceId: string;
  passphrase: string;
  existingKp?: { publicKey: Uint8Array; secretKey: Uint8Array; fingerprint: string };
}): Promise<{
  bundle: ClientSecretKeyBundle;
  recoveryKey: string;
  recoveryCapsule: RecoveryCapsule;
}> {
  const kp = params.existingKp ?? (await generateMlKem768KeyPair(1));
  const bundle: ClientSecretKeyBundle = {
    proto: 'pqzk-keystore-v1',
    userId: params.userId,
    deviceId: params.deviceId,
    keyVersion: 1,
    kemPublicKeyB64: toBase64(kp.publicKey),
    kemSecretKeyB64: toBase64(kp.secretKey),
    keyFingerprint: kp.fingerprint,
    previousKeys: [],
    createdAt: new Date().toISOString(),
  };

  const encryptedRecord = await encryptSecretKeyBundle(bundle, params.passphrase);
  await saveEncryptedKeyRecord(encryptedRecord);

  const recoveryKey = await generateRecoveryKey();
  const recoveryCapsule = await createRecoveryCapsule(bundle, recoveryKey);

  return { bundle, recoveryKey, recoveryCapsule };
}

export async function recoverIdentityToDevice(params: {
  capsule: RecoveryCapsule;
  recoveryKey: string;
  userId: string;
  newPassphrase: string;
}): Promise<ClientSecretKeyBundle> {
  const bundle = await openRecoveryCapsule(params.capsule, params.recoveryKey, params.userId);
  const encryptedRecord = await encryptSecretKeyBundle(bundle, params.newPassphrase);
  await saveEncryptedKeyRecord(encryptedRecord);
  return bundle;
}

export async function decryptSummaryMetadata(
  file: ApiFileSummary,
  bundle: ClientSecretKeyBundle
): Promise<FileMetadataPlaintext | null> {
  const envelope = findEnvelopeForBundle(file, bundle);
  if (!envelope) return null;
  const sk = selectSecretKeyForEnvelope(bundle, envelope);
  let fek: Uint8Array | null = null;
  try {
    const res = await decryptFileMetadata({
      fileId: file.id,
      version: file.version,
      envelope,
      recipientSecretKey: sk,
      encryptedMetadataB64: file.encryptedMetadataB64,
      encryptedMetadataNonceB64: file.encryptedMetadataNonceB64,
    });
    fek = res.fek;
    return res.metadata;
  } catch {
    return null;
  } finally {
    secureZero(sk);
    secureZero(fek);
  }
}

export async function encryptAndUploadBrowserFile(params: {
  file: File;
  folderId: string | null;
  bundle: ClientSecretKeyBundle;
  nonSensitiveLabel?: string;
  onStage?: (stage: string, pct: number) => void;
}): Promise<{ fileId: string; blake3DigestHex: string; zkCommitment: string }> {
  const fileId = crypto.randomUUID();
  params.onStage?.('Reading plaintext bytes locally...', 10);
  const buffer = new Uint8Array(await params.file.arrayBuffer());

  params.onStage?.('Computing BLAKE3 + XChaCha20-Poly1305 chunks + ML-KEM-768...', 30);
  const encrypted = await encryptFileForUpload({
    fileId,
    fileName: params.file.name,
    mimeType: params.file.type || 'application/octet-stream',
    data: buffer,
    chunkSize: DEFAULT_CHUNK_SIZE,
    recipientPublicKey: fromBase64(params.bundle.kemPublicKeyB64),
    recipientDeviceId: params.bundle.deviceId,
    recipientKeyFingerprint: params.bundle.keyFingerprint,
    keyVersion: params.bundle.keyVersion,
  });

  params.onStage?.('Computing Poseidon Zero-Knowledge file commitment...', 50);
  const zkSecret = deriveZkFileSecret(encrypted.fek, encrypted.zkSecretSalt);
  const commitmentRec = await computeFilePoseidonCommitment({
    blake3DigestHex: encrypted.blake3DigestHex,
    zkFileSecret: zkSecret,
    zkSecretSalt: encrypted.zkSecretSalt,
    fileId,
  });
  secureZero(zkSecret);
  secureZero(encrypted.fek);

  params.onStage?.('Initializing encrypted cloud upload...', 60);
  await api.initFileUpload({
    fileId,
    folderId: params.folderId,
    encryptedMetadataB64: encrypted.encryptedMetadataB64,
    encryptedMetadataNonceB64: encrypted.encryptedMetadataNonceB64,
    chunkSize: DEFAULT_CHUNK_SIZE,
    totalChunks: encrypted.chunks.length,
    nonSensitiveLabel: params.nonSensitiveLabel,
  });

  for (let i = 0; i < encrypted.chunks.length; i++) {
    const chunk = encrypted.chunks[i];
    const pct = 60 + Math.round(((i + 1) / encrypted.chunks.length) * 30);
    params.onStage?.(`Uploading encrypted chunk ${i + 1}/${encrypted.chunks.length}...`, pct);
    await api.uploadChunk(
      fileId,
      chunk.index,
      chunk.ciphertext,
      chunk.nonceB64,
      chunk.ciphertextBlake3,
      encrypted.version
    );
  }

  params.onStage?.('Finalizing encrypted manifest & ML-KEM-768 key envelope...', 95);
  await api.finalizeFileUpload(fileId, {
    encryptedManifestB64: encrypted.encryptedManifestB64,
    encryptedManifestNonceB64: encrypted.encryptedManifestNonceB64,
    keyEnvelope: encrypted.keyEnvelope,
    zkCommitment: commitmentRec.commitment,
    zkFileIdField: commitmentRec.fileIdField,
  });

  params.onStage?.('Encrypted & verified in cloud vault', 100);
  return {
    fileId,
    blake3DigestHex: encrypted.blake3DigestHex,
    zkCommitment: commitmentRec.commitment,
  };
}

export async function downloadAndDecryptBrowserFile(params: {
  fileId: string;
  bundle: ClientSecretKeyBundle;
  onStage?: (stage: string, pct: number) => void;
}) {
  params.onStage?.('Fetching encrypted manifest and ML-KEM-768 envelope...', 15);
  const detail = await api.getFileDetail(params.fileId);

  const envelopeRaw =
    detail.envelopes.find((e) => e.recipientDeviceId === params.bundle.deviceId) ??
    detail.envelopes[0];
  if (!envelopeRaw) {
    throw new Error('No active key envelope found for this device');
  }

  const envelope: KeyEnvelope = {
    kemAlgorithm: 'ML-KEM-768',
    kemCiphertextB64: envelopeRaw.kemCiphertextB64,
    wrapNonceB64: envelopeRaw.wrapNonceB64,
    wrappedFekB64: envelopeRaw.wrappedFekB64,
    keyVersion: envelopeRaw.keyVersion,
    fileVersion: envelopeRaw.fileVersion,
    recipientDeviceId: envelopeRaw.recipientDeviceId,
    recipientKeyFingerprint: params.bundle.keyFingerprint,
  };

  const downloadedChunks = [];
  for (let i = 0; i < detail.chunks.length; i++) {
    const ch = detail.chunks[i];
    const pct = 20 + Math.round(((i + 1) / detail.chunks.length) * 50);
    params.onStage?.(`Downloading encrypted chunk ${i + 1}/${detail.chunks.length}...`, pct);
    const ciphertext = await api.downloadChunk(params.fileId, ch.index);
    downloadedChunks.push({ index: ch.index, nonceB64: ch.nonceB64, ciphertext });
  }

  params.onStage?.('Decapsulating ML-KEM-768 & verifying Poly1305 + BLAKE3...', 85);
  const sk = selectSecretKeyForEnvelope(params.bundle, envelope);
  try {
    const decrypted = await decryptFileFromChunks({
      fileId: params.fileId,
      envelope,
      recipientSecretKey: sk,
      encryptedManifestB64: detail.file.encryptedManifestB64,
      encryptedManifestNonceB64: detail.file.encryptedManifestNonceB64,
      chunks: downloadedChunks,
    });
    params.onStage?.('Decryption & BLAKE3 integrity check passed', 100);
    return { detail, decrypted };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Decryption failed';
    await api
      .reportClientSecurityEvent({
        eventType: message.toLowerCase().includes('blake3')
          ? 'CLIENT_BLAKE3_MISMATCH'
          : 'CLIENT_DECRYPTION_FAILED',
        severity: 'critical',
        category: 'tamper',
        isSimulated: false,
        resourceId: params.fileId,
        details: { error: message },
      })
      .catch(() => {});
    throw err;
  } finally {
    secureZero(sk);
  }
}

export async function renameEncryptedFile(params: {
  file: ApiFileSummary;
  newName: string;
  bundle: ClientSecretKeyBundle;
}): Promise<void> {
  const envelope = findEnvelopeForBundle(params.file, params.bundle);
  if (!envelope) throw new Error('Missing key envelope');
  const sk = selectSecretKeyForEnvelope(params.bundle, envelope);
  let fek: Uint8Array | null = null;
  try {
    const res = await decryptFileMetadata({
      fileId: params.file.id,
      version: params.file.version,
      envelope,
      recipientSecretKey: sk,
      encryptedMetadataB64: params.file.encryptedMetadataB64,
      encryptedMetadataNonceB64: params.file.encryptedMetadataNonceB64,
    });
    fek = res.fek;
    const updatedMeta: FileMetadataPlaintext = {
      ...res.metadata,
      originalName: params.newName.trim(),
    };
    const reEncrypted = await encryptFileMetadataWithFek({
      fileId: params.file.id,
      version: params.file.version,
      fek,
      metadata: updatedMeta,
    });
    await api.updateFileMetadata(params.file.id, {
      encryptedMetadataB64: reEncrypted.encryptedMetadataB64,
      encryptedMetadataNonceB64: reEncrypted.encryptedMetadataNonceB64,
    });
  } finally {
    secureZero(sk);
    secureZero(fek);
  }
}

export async function shareEncryptedFileWithRecipient(params: {
  file: ApiFileSummary;
  recipientEmail: string;
  permission: 'read' | 'write';
  bundle: ClientSecretKeyBundle;
}): Promise<{ recipientEmail: string; deviceCount: number }> {
  const envelope = findEnvelopeForBundle(params.file, params.bundle);
  if (!envelope) throw new Error('No key envelope available to share this file');
  const lookup = await api.lookupUserKeys(params.recipientEmail);
  if (lookup.devices.length === 0) {
    throw new Error('Recipient has no active enrolled ML-KEM-768 devices');
  }

  const sk = selectSecretKeyForEnvelope(params.bundle, envelope);
  const fek = await decapsulateAndUnwrapFek({
    envelope,
    recipientSecretKey: sk,
    fileId: params.file.id,
  });

  try {
    const recipientEnvelopes: KeyEnvelope[] = [];
    for (const dev of lookup.devices) {
      const wrapped = await encapsulateAndWrapFek({
        fek,
        recipientPublicKey: fromBase64(dev.kemPublicKeyB64),
        recipientDeviceId: dev.id,
        recipientKeyFingerprint: dev.keyFingerprint,
        fileId: params.file.id,
        fileVersion: params.file.version,
        keyVersion: dev.keyVersion,
      });
      recipientEnvelopes.push(wrapped);
    }

    await api.shareFile(params.file.id, {
      recipientUserId: lookup.user.id,
      permission: params.permission,
      envelopes: recipientEnvelopes,
    });

    return { recipientEmail: lookup.user.email, deviceCount: recipientEnvelopes.length };
  } finally {
    secureZero(sk);
    secureZero(fek);
  }
}

export async function rotateCurrentDeviceMlKemKeys(params: {
  bundle: ClientSecretKeyBundle;
  passphrase: string;
  files: ApiFileSummary[];
}): Promise<ClientSecretKeyBundle> {
  const { updatedBundle, newKeyVersion } = await rotateDeviceKeyBundle(params.bundle);
  const newPublicKey = fromBase64(updatedBundle.kemPublicKeyB64);

  const rewrappedEnvelopes = [];
  for (const file of params.files) {
    const existingEnv = file.envelopes.find((e) => e.recipientDeviceId === params.bundle.deviceId);
    if (!existingEnv) continue;

    const fullEnv: KeyEnvelope = {
      kemAlgorithm: 'ML-KEM-768',
      kemCiphertextB64: existingEnv.kemCiphertextB64,
      wrapNonceB64: existingEnv.wrapNonceB64,
      wrappedFekB64: existingEnv.wrappedFekB64,
      keyVersion: existingEnv.keyVersion,
      fileVersion: existingEnv.fileVersion,
      recipientDeviceId: existingEnv.recipientDeviceId,
      recipientKeyFingerprint: params.bundle.keyFingerprint,
    };

    const oldSk = selectSecretKeyForEnvelope(params.bundle, fullEnv);
    const fek = await decapsulateAndUnwrapFek({
      envelope: fullEnv,
      recipientSecretKey: oldSk,
      fileId: file.id,
    });

    const newEnv = await encapsulateAndWrapFek({
      fek,
      recipientPublicKey: newPublicKey,
      recipientDeviceId: params.bundle.deviceId,
      recipientKeyFingerprint: updatedBundle.keyFingerprint,
      fileId: file.id,
      fileVersion: file.version,
      keyVersion: newKeyVersion,
    });

    secureZero(oldSk);
    secureZero(fek);

    rewrappedEnvelopes.push({
      fileId: file.id,
      fileVersion: file.version,
      kemCiphertextB64: newEnv.kemCiphertextB64,
      wrapNonceB64: newEnv.wrapNonceB64,
      wrappedFekB64: newEnv.wrappedFekB64,
    });
  }

  await api.rotateDeviceKey(params.bundle.deviceId, {
    newKemPublicKeyB64: updatedBundle.kemPublicKeyB64,
    newKeyFingerprint: updatedBundle.keyFingerprint,
    rewrappedEnvelopes,
  });

  const encryptedRecord = await encryptSecretKeyBundle(updatedBundle, params.passphrase);
  await saveEncryptedKeyRecord(encryptedRecord);
  return updatedBundle;
}

export async function generateAndVerifyFileZkProof(params: {
  fileId: string;
  bundle: ClientSecretKeyBundle;
  onProgress?: (msg: string) => void;
}): Promise<{
  proofBundle: ZkProofBundle;
  challengeNonceHex: string;
  verification: {
    proofId: string;
    valid: boolean;
    reason: string;
    publicSignals: string[];
    verifiedAt: string;
  };
}> {
  params.onProgress?.('Decrypting file manifest locally to obtain BLAKE3 digest & ZK salt...');
  const { decrypted } = await downloadAndDecryptBrowserFile({
    fileId: params.fileId,
    bundle: params.bundle,
  });

  // Unwrap FEK again briefly to derive the HKDF ZK file secret
  const detail = await api.getFileDetail(params.fileId);
  const envRaw =
    detail.envelopes.find((e) => e.recipientDeviceId === params.bundle.deviceId) ??
    detail.envelopes[0];
  if (!envRaw) throw new Error('Missing key envelope');
  const fullEnv: KeyEnvelope = {
    kemAlgorithm: 'ML-KEM-768',
    kemCiphertextB64: envRaw.kemCiphertextB64,
    wrapNonceB64: envRaw.wrapNonceB64,
    wrappedFekB64: envRaw.wrappedFekB64,
    keyVersion: envRaw.keyVersion,
    fileVersion: envRaw.fileVersion,
    recipientDeviceId: envRaw.recipientDeviceId,
    recipientKeyFingerprint: params.bundle.keyFingerprint,
  };
  const sk = selectSecretKeyForEnvelope(params.bundle, fullEnv);
  const fek = await decapsulateAndUnwrapFek({
    envelope: fullEnv,
    recipientSecretKey: sk,
    fileId: params.fileId,
  });

  try {
    const zkSecret = deriveZkFileSecret(fek, fromBase64(decrypted.manifest.zkSecretSaltB64));
    params.onProgress?.('Requesting fresh 128-bit verifier challenge nonce...');
    const { challengeNonceHex } = await api.issueZkChallenge();

    const witness = await buildZkWitnessInputs({
      blake3DigestHex: decrypted.recomputedBlake3Hex,
      zkFileSecret: zkSecret,
      zkSecretSaltB64: decrypted.manifest.zkSecretSaltB64,
      fileId: params.fileId,
      challengeNonceHex,
    });
    secureZero(zkSecret);

    params.onProgress?.('Loading Groth16 proving circuit (.wasm + .zkey)...');
    const { wasm, zkey } = await getBrowserZkProvingArtifacts();

    params.onProgress?.('Generating Groth16 BN128 Zero-Knowledge proof locally...');
    const proofBundle = await generateFileKnowledgeProof({
      witness,
      wasmPathOrBytes: wasm,
      zkeyPathOrBytes: zkey,
    });

    params.onProgress?.('Submitting proof & public signals to verifier...');
    const verification = await api.verifyZkProof({
      fileId: params.fileId,
      challengeNonceHex,
      proof: proofBundle.proof as unknown as Record<string, unknown>,
      publicSignals: proofBundle.publicSignals,
    });

    return { proofBundle, challengeNonceHex, verification };
  } finally {
    secureZero(sk);
    secureZero(fek);
  }
}
