import {
  buildChunkAad,
  buildManifestAad,
  buildMetadataAad,
  decryptXChaCha20Poly1305,
  encryptXChaCha20Poly1305,
  generateFek,
} from '../encryption/xchacha20.js';
import { blake3Hex, createStreamingBlake3 } from '../hashing/blake3.js';
import {
  decapsulateAndUnwrapFek,
  encapsulateAndWrapFek,
} from '../key-encapsulation/mlkem768.js';
import {
  fromBase64,
  randomBytes,
  secureZero,
  toBase64,
  utf8Decode,
  utf8Encode,
} from '../utils.js';
import type {
  ChunkDescriptor,
  EncryptedChunkUpload,
  EncryptedFileManifest,
  FileMetadataPlaintext,
  KeyEnvelope,
} from '../types.js';

export const DEFAULT_CHUNK_SIZE = 1024 * 1024; // 1 MiB

export interface EncryptFileResult {
  fileId: string;
  version: number;
  fek: Uint8Array;
  zkSecretSalt: Uint8Array;
  blake3DigestHex: string;
  manifest: EncryptedFileManifest;
  encryptedManifestB64: string;
  encryptedManifestNonceB64: string;
  encryptedMetadataB64: string;
  encryptedMetadataNonceB64: string;
  chunks: EncryptedChunkUpload[];
  keyEnvelope: KeyEnvelope;
}

export interface DecryptFileInput {
  fileId: string;
  envelope: KeyEnvelope;
  recipientSecretKey: Uint8Array;
  encryptedManifestB64: string;
  encryptedManifestNonceB64: string;
  chunks: Array<{ index: number; nonceB64: string; ciphertext: Uint8Array }>;
}

export interface DecryptFileResult {
  plaintext: Uint8Array;
  manifest: EncryptedFileManifest;
  recomputedBlake3Hex: string;
  integrityVerified: boolean;
}

/**
 * Encrypts a file client-side into authenticated XChaCha20-Poly1305 chunks,
 * computes streaming BLAKE3 digests, creates an encrypted manifest and metadata envelope,
 * and wraps the random 256-bit FEK using ML-KEM-768.
 */
export async function encryptFileForUpload(params: {
  fileId: string;
  version?: number;
  fileName: string;
  mimeType: string;
  data: Uint8Array;
  chunkSize?: number;
  recipientPublicKey: Uint8Array;
  recipientDeviceId: string;
  recipientKeyFingerprint?: string;
  keyVersion: number;
  onProgress?: (progress: { stage: string; chunkIndex?: number; totalChunks?: number }) => void;
}): Promise<EncryptFileResult> {
  const version = params.version ?? 1;
  const chunkSize = params.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const totalChunks = Math.max(1, Math.ceil(params.data.length / chunkSize));

  const fek = await generateFek();
  const zkSecretSalt = await randomBytes(16);
  const fullHasher = await createStreamingBlake3();

  const chunks: EncryptedChunkUpload[] = [];
  const chunkDescriptors: ChunkDescriptor[] = [];

  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, params.data.length);
    const slice = params.data.subarray(start, end);

    fullHasher.update(slice);
    const plaintextBlake3 = await blake3Hex(slice);
    const aad = buildChunkAad({
      fileId: params.fileId,
      version,
      chunkIndex: i,
      totalChunks,
    });

    const encrypted = await encryptXChaCha20Poly1305(slice, fek, aad);
    const ciphertextBlake3 = await blake3Hex(encrypted.ciphertext);
    const nonceB64 = toBase64(encrypted.nonce);

    chunks.push({
      index: i,
      nonceB64,
      ciphertext: encrypted.ciphertext,
      ciphertextBlake3,
      plaintextBlake3,
      plaintextSize: slice.length,
    });

    chunkDescriptors.push({
      index: i,
      plaintextSize: slice.length,
      encryptedSize: encrypted.ciphertext.length,
      plaintextBlake3,
      ciphertextBlake3,
      nonceB64,
    });

    params.onProgress?.({ stage: 'encrypting', chunkIndex: i + 1, totalChunks });
  }

  const blake3DigestHex = fullHasher.digestHex();
  const createdAt = new Date().toISOString();

  const manifest: EncryptedFileManifest = {
    proto: 'pqzk-manifest-v1',
    fileId: params.fileId,
    version,
    originalName: params.fileName,
    mimeType: params.mimeType || 'application/octet-stream',
    originalSize: params.data.length,
    chunkSize,
    totalChunks,
    blake3DigestHex,
    zkSecretSaltB64: toBase64(zkSecretSalt),
    chunks: chunkDescriptors,
    createdAt,
  };

  const manifestBytes = utf8Encode(JSON.stringify(manifest));
  const encryptedManifest = await encryptXChaCha20Poly1305(
    manifestBytes,
    fek,
    buildManifestAad(params.fileId, version)
  );

  const metadataPlaintext: FileMetadataPlaintext = {
    proto: 'pqzk-meta-v1',
    originalName: params.fileName,
    mimeType: params.mimeType || 'application/octet-stream',
    originalSize: params.data.length,
    createdAt,
  };
  const encryptedMetadata = await encryptXChaCha20Poly1305(
    utf8Encode(JSON.stringify(metadataPlaintext)),
    fek,
    buildMetadataAad(params.fileId, version)
  );

  const keyEnvelope = await encapsulateAndWrapFek({
    fek,
    recipientPublicKey: params.recipientPublicKey,
    recipientDeviceId: params.recipientDeviceId,
    recipientKeyFingerprint: params.recipientKeyFingerprint,
    fileId: params.fileId,
    fileVersion: version,
    keyVersion: params.keyVersion,
  });

  return {
    fileId: params.fileId,
    version,
    fek,
    zkSecretSalt,
    blake3DigestHex,
    manifest,
    encryptedManifestB64: toBase64(encryptedManifest.ciphertext),
    encryptedManifestNonceB64: toBase64(encryptedManifest.nonce),
    encryptedMetadataB64: toBase64(encryptedMetadata.ciphertext),
    encryptedMetadataNonceB64: toBase64(encryptedMetadata.nonce),
    chunks,
    keyEnvelope,
  };
}

/**
 * Decrypts only the lightweight encrypted file metadata envelope for Vault listing
 * without downloading file chunks.
 */
export async function decryptFileMetadata(params: {
  fileId: string;
  version: number;
  envelope: KeyEnvelope;
  recipientSecretKey: Uint8Array;
  encryptedMetadataB64: string;
  encryptedMetadataNonceB64: string;
}): Promise<{ metadata: FileMetadataPlaintext; fek: Uint8Array }> {
  const fek = await decapsulateAndUnwrapFek({
    envelope: params.envelope,
    recipientSecretKey: params.recipientSecretKey,
    fileId: params.fileId,
  });

  const plaintextBytes = await decryptXChaCha20Poly1305(
    fromBase64(params.encryptedMetadataB64),
    fek,
    fromBase64(params.encryptedMetadataNonceB64),
    buildMetadataAad(params.fileId, params.version)
  );

  const metadata = JSON.parse(utf8Decode(plaintextBytes)) as FileMetadataPlaintext;
  return { metadata, fek };
}

/**
 * Encrypts updated metadata (e.g., encrypted file rename) using the existing FEK.
 */
export async function encryptFileMetadataWithFek(params: {
  fileId: string;
  version: number;
  fek: Uint8Array;
  metadata: FileMetadataPlaintext;
}): Promise<{ encryptedMetadataB64: string; encryptedMetadataNonceB64: string }> {
  const encrypted = await encryptXChaCha20Poly1305(
    utf8Encode(JSON.stringify(params.metadata)),
    params.fek,
    buildMetadataAad(params.fileId, params.version)
  );
  return {
    encryptedMetadataB64: toBase64(encrypted.ciphertext),
    encryptedMetadataNonceB64: toBase64(encrypted.nonce),
  };
}

/**
 * Decapsulates ML-KEM-768 envelope, decrypts and validates the manifest,
 * decrypts every chunk with strict index/order/AAD validation, reconstructs plaintext,
 * and verifies per-chunk and full-file BLAKE3 integrity.
 */
export async function decryptFileFromChunks(input: DecryptFileInput): Promise<DecryptFileResult> {
  const fek = await decapsulateAndUnwrapFek({
    envelope: input.envelope,
    recipientSecretKey: input.recipientSecretKey,
    fileId: input.fileId,
  });

  try {
    const manifestBytes = await decryptXChaCha20Poly1305(
      fromBase64(input.encryptedManifestB64),
      fek,
      fromBase64(input.encryptedManifestNonceB64),
      buildManifestAad(input.fileId, input.envelope.fileVersion)
    );
    const manifest = JSON.parse(utf8Decode(manifestBytes)) as EncryptedFileManifest;

    if (manifest.fileId !== input.fileId || manifest.version !== input.envelope.fileVersion) {
      throw new Error('Manifest fileId or version mismatch');
    }

    if (input.chunks.length !== manifest.totalChunks) {
      throw new Error(
        `Chunk count mismatch: manifest expects ${manifest.totalChunks}, received ${input.chunks.length}`
      );
    }

    // Reject missing, duplicated, or out-of-order chunks strictly.
    const seen = new Set<number>();
    for (let i = 0; i < input.chunks.length; i++) {
      const chunk = input.chunks[i];
      if (chunk.index !== i) {
        throw new Error(
          `Chunk order mismatch at position ${i}: received chunk index ${chunk.index}`
        );
      }
      if (seen.has(chunk.index)) {
        throw new Error(`Duplicate chunk index detected: ${chunk.index}`);
      }
      seen.add(chunk.index);
    }

    const fullHasher = await createStreamingBlake3();
    const decryptedParts: Uint8Array[] = [];
    let totalBytes = 0;

    for (let i = 0; i < manifest.totalChunks; i++) {
      const expectedDesc = manifest.chunks[i];
      const chunk = input.chunks[i];

      if (!expectedDesc || expectedDesc.index !== i) {
        throw new Error(`Missing manifest descriptor for chunk ${i}`);
      }

      if (chunk.nonceB64 !== expectedDesc.nonceB64) {
        throw new Error(`Chunk ${i} nonce does not match encrypted manifest`);
      }

      const cipherHash = await blake3Hex(chunk.ciphertext);
      if (cipherHash !== expectedDesc.ciphertextBlake3) {
        throw new Error(`Chunk ${i} ciphertext BLAKE3 mismatch (tampering or corruption detected)`);
      }

      const aad = buildChunkAad({
        fileId: input.fileId,
        version: manifest.version,
        chunkIndex: i,
        totalChunks: manifest.totalChunks,
      });

      const plainChunk = await decryptXChaCha20Poly1305(
        chunk.ciphertext,
        fek,
        fromBase64(chunk.nonceB64),
        aad
      );

      const plainChunkHash = await blake3Hex(plainChunk);
      if (plainChunkHash !== expectedDesc.plaintextBlake3) {
        throw new Error(`Chunk ${i} plaintext BLAKE3 mismatch`);
      }

      fullHasher.update(plainChunk);
      decryptedParts.push(plainChunk);
      totalBytes += plainChunk.length;
    }

    if (totalBytes !== manifest.originalSize) {
      throw new Error(
        `Reconstructed file size mismatch: expected ${manifest.originalSize}, got ${totalBytes}`
      );
    }

    const recomputedBlake3Hex = fullHasher.digestHex();
    if (recomputedBlake3Hex !== manifest.blake3DigestHex) {
      throw new Error('Full-file BLAKE3 integrity verification failed');
    }

    const plaintext = new Uint8Array(totalBytes);
    let offset = 0;
    for (const part of decryptedParts) {
      plaintext.set(part, offset);
      offset += part.length;
    }

    return {
      plaintext,
      manifest,
      recomputedBlake3Hex,
      integrityVerified: true,
    };
  } finally {
    secureZero(fek);
  }
}
