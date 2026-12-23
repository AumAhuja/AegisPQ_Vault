import { getSodium, utf8Encode } from '../utils.js';
import type { EncryptedPayload } from '../types.js';

export const XCHACHA20_KEY_BYTES = 32; // 256-bit
export const XCHACHA20_NONCE_BYTES = 24; // 192-bit
export const POLY1305_TAG_BYTES = 16; // 128-bit

/**
 * Generates a cryptographically secure random 256-bit File Encryption Key (FEK).
 */
export async function generateFek(): Promise<Uint8Array> {
  const s = await getSodium();
  return s.crypto_aead_xchacha20poly1305_ietf_keygen();
}

/**
 * Generates a unique 192-bit (24-byte) random nonce for XChaCha20-Poly1305.
 */
export async function generateXChaChaNonce(): Promise<Uint8Array> {
  const s = await getSodium();
  return s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
}

/**
 * Canonical AAD builders prevent chunk swapping, reordering, or cross-file substitution.
 */
export function buildChunkAad(params: {
  fileId: string;
  version: number;
  chunkIndex: number;
  totalChunks: number;
}): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      proto: 'pqzk-v1',
      kind: 'chunk',
      fileId: params.fileId,
      version: params.version,
      chunkIndex: params.chunkIndex,
      totalChunks: params.totalChunks,
    })
  );
}

export function buildManifestAad(fileId: string, version: number): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      proto: 'pqzk-v1',
      kind: 'manifest',
      fileId,
      version,
    })
  );
}

export function buildMetadataAad(fileId: string, version: number): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      proto: 'pqzk-v1',
      kind: 'metadata',
      fileId,
      version,
    })
  );
}

export function buildKeyWrapAad(params: {
  fileId: string;
  fileVersion: number;
  keyVersion: number;
  recipientDeviceId: string;
}): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      proto: 'pqzk-v1',
      kind: 'fek-wrap',
      fileId: params.fileId,
      fileVersion: params.fileVersion,
      keyVersion: params.keyVersion,
      recipientDeviceId: params.recipientDeviceId,
    })
  );
}

/**
 * Encrypts plaintext with XChaCha20-Poly1305-IETF (libsodium).
 * Automatically generates a fresh 192-bit nonce if none is supplied.
 */
export async function encryptXChaCha20Poly1305(
  plaintext: Uint8Array,
  key: Uint8Array,
  aad: Uint8Array | null = null,
  explicitNonce?: Uint8Array
): Promise<EncryptedPayload> {
  if (key.length !== XCHACHA20_KEY_BYTES) {
    throw new Error(`Invalid XChaCha20-Poly1305 key length: expected ${XCHACHA20_KEY_BYTES}, got ${key.length}`);
  }
  const s = await getSodium();
  const nonce = explicitNonce ?? s.randombytes_buf(XCHACHA20_NONCE_BYTES);
  if (nonce.length !== XCHACHA20_NONCE_BYTES) {
    throw new Error(`Invalid nonce length: expected ${XCHACHA20_NONCE_BYTES}, got ${nonce.length}`);
  }

  const ciphertext = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aad,
    null,
    nonce,
    key
  );

  return { ciphertext, nonce };
}

/**
 * Decrypts and verifies ciphertext with XChaCha20-Poly1305-IETF (libsodium).
 * Throws an authentication error if ciphertext, nonce, key, or AAD is modified.
 */
export async function decryptXChaCha20Poly1305(
  ciphertext: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array | null = null
): Promise<Uint8Array> {
  if (key.length !== XCHACHA20_KEY_BYTES) {
    throw new Error(`Invalid key length: expected ${XCHACHA20_KEY_BYTES}, got ${key.length}`);
  }
  if (nonce.length !== XCHACHA20_NONCE_BYTES) {
    throw new Error(`Invalid nonce length: expected ${XCHACHA20_NONCE_BYTES}, got ${nonce.length}`);
  }

  const s = await getSodium();
  return s.crypto_aead_xchacha20poly1305_ietf_decrypt(
    null,
    ciphertext,
    aad,
    nonce,
    key
  );
}
