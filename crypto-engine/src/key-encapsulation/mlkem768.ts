import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { blake3Hex } from '../hashing/blake3.js';
import {
  buildKeyWrapAad,
  decryptXChaCha20Poly1305,
  encryptXChaCha20Poly1305,
  XCHACHA20_KEY_BYTES,
} from '../encryption/xchacha20.js';
import {
  fromBase64,
  randomBytes,
  secureZero,
  toBase64,
  utf8Encode,
} from '../utils.js';
import type { KeyEnvelope, KeyPairMLKEM768 } from '../types.js';

export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
export const MLKEM768_SECRET_KEY_BYTES = 2400;
export const MLKEM768_CIPHERTEXT_BYTES = 1088;
export const MLKEM768_SHARED_SECRET_BYTES = 32;

/**
 * Computes a human-verifiable key fingerprint from an ML-KEM-768 public key using BLAKE3.
 */
export async function computeKeyFingerprint(publicKey: Uint8Array): Promise<string> {
  if (publicKey.length !== MLKEM768_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid ML-KEM-768 public key size: ${publicKey.length}`);
  }
  const digest = await blake3Hex(publicKey);
  const shortHex = digest.slice(0, 32).toUpperCase();
  const groups = shortHex.match(/.{1,4}/g) ?? [];
  return `PQZK-768:${groups.join(':')}`;
}

/**
 * Generates a FIPS 203 compliant ML-KEM-768 key pair.
 * Optional 64-byte seed allows deterministic key generation from a master recovery seed.
 */
export async function generateMlKem768KeyPair(
  keyVersion = 1,
  seed64?: Uint8Array
): Promise<KeyPairMLKEM768> {
  const seed = seed64 ?? (await randomBytes(64));
  if (seed.length !== 64) {
    throw new Error(`ML-KEM-768 keygen seed must be 64 bytes, got ${seed.length}`);
  }
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  const fingerprint = await computeKeyFingerprint(publicKey);
  return {
    publicKey,
    secretKey,
    fingerprint,
    keyVersion,
  };
}

/**
 * Derives a 256-bit key-wrapping key (KWK) from an ML-KEM-768 shared secret
 * using HKDF-SHA-256 with strict domain separation.
 */
export function deriveWrappingKey(
  sharedSecret: Uint8Array,
  context: {
    fileId: string;
    fileVersion: number;
    keyVersion: number;
    recipientDeviceId: string;
  }
): Uint8Array {
  if (sharedSecret.length !== MLKEM768_SHARED_SECRET_BYTES) {
    throw new Error(`Invalid ML-KEM shared secret length: ${sharedSecret.length}`);
  }
  const salt = utf8Encode(`PQZK-Storage-v1|salt|${context.fileId}|${context.recipientDeviceId}`);
  const info = utf8Encode(
    `PQZK-Storage-v1|ML-KEM-768|FEK-Wrap|fv=${context.fileVersion}|kv=${context.keyVersion}`
  );
  return hkdf(sha256, sharedSecret, salt, info, XCHACHA20_KEY_BYTES);
}

/**
 * Encapsulates a shared secret to the recipient's ML-KEM-768 public key, derives a
 * wrapping key via HKDF-SHA-256, and wraps the 256-bit File Encryption Key (FEK).
 */
export async function encapsulateAndWrapFek(params: {
  fek: Uint8Array;
  recipientPublicKey: Uint8Array;
  recipientDeviceId: string;
  recipientKeyFingerprint?: string;
  fileId: string;
  fileVersion: number;
  keyVersion: number;
}): Promise<KeyEnvelope> {
  if (params.recipientPublicKey.length !== MLKEM768_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid recipient ML-KEM-768 public key length: ${params.recipientPublicKey.length}`
    );
  }
  if (params.fek.length !== XCHACHA20_KEY_BYTES) {
    throw new Error(`Invalid FEK length: ${params.fek.length}`);
  }

  const fingerprint =
    params.recipientKeyFingerprint ?? (await computeKeyFingerprint(params.recipientPublicKey));

  const { cipherText, sharedSecret } = ml_kem768.encapsulate(params.recipientPublicKey);
  const wrappingKey = deriveWrappingKey(sharedSecret, {
    fileId: params.fileId,
    fileVersion: params.fileVersion,
    keyVersion: params.keyVersion,
    recipientDeviceId: params.recipientDeviceId,
  });

  try {
    const aad = buildKeyWrapAad({
      fileId: params.fileId,
      fileVersion: params.fileVersion,
      keyVersion: params.keyVersion,
      recipientDeviceId: params.recipientDeviceId,
    });
    const wrapped = await encryptXChaCha20Poly1305(params.fek, wrappingKey, aad);

    return {
      kemAlgorithm: 'ML-KEM-768',
      kemCiphertextB64: toBase64(cipherText),
      wrapNonceB64: toBase64(wrapped.nonce),
      wrappedFekB64: toBase64(wrapped.ciphertext),
      keyVersion: params.keyVersion,
      fileVersion: params.fileVersion,
      recipientDeviceId: params.recipientDeviceId,
      recipientKeyFingerprint: fingerprint,
    };
  } finally {
    secureZero(sharedSecret);
    secureZero(wrappingKey);
  }
}

/**
 * Decapsulates the ML-KEM-768 ciphertext using the recipient's private secret key,
 * re-derives the wrapping key via HKDF-SHA-256, and unwraps the 256-bit FEK.
 * Rejects tampered KEM ciphertexts (implicit rejection in ML-KEM -> AEAD failure).
 */
export async function decapsulateAndUnwrapFek(params: {
  envelope: KeyEnvelope;
  recipientSecretKey: Uint8Array;
  fileId: string;
}): Promise<Uint8Array> {
  if (params.recipientSecretKey.length !== MLKEM768_SECRET_KEY_BYTES) {
    throw new Error(
      `Invalid ML-KEM-768 secret key length: ${params.recipientSecretKey.length}`
    );
  }

  const kemCiphertext = fromBase64(params.envelope.kemCiphertextB64);
  if (kemCiphertext.length !== MLKEM768_CIPHERTEXT_BYTES) {
    throw new Error(`Invalid ML-KEM-768 ciphertext length: ${kemCiphertext.length}`);
  }

  const sharedSecret = ml_kem768.decapsulate(kemCiphertext, params.recipientSecretKey);
  const wrappingKey = deriveWrappingKey(sharedSecret, {
    fileId: params.fileId,
    fileVersion: params.envelope.fileVersion,
    keyVersion: params.envelope.keyVersion,
    recipientDeviceId: params.envelope.recipientDeviceId,
  });

  try {
    const aad = buildKeyWrapAad({
      fileId: params.fileId,
      fileVersion: params.envelope.fileVersion,
      keyVersion: params.envelope.keyVersion,
      recipientDeviceId: params.envelope.recipientDeviceId,
    });
    const wrapNonce = fromBase64(params.envelope.wrapNonceB64);
    const wrappedFek = fromBase64(params.envelope.wrappedFekB64);

    return await decryptXChaCha20Poly1305(wrappedFek, wrappingKey, wrapNonce, aad);
  } finally {
    secureZero(sharedSecret);
    secureZero(wrappingKey);
  }
}
