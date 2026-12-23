import { argon2idAsync } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import {
  decryptXChaCha20Poly1305,
  encryptXChaCha20Poly1305,
  XCHACHA20_KEY_BYTES,
} from '../encryption/xchacha20.js';
import { generateMlKem768KeyPair } from '../key-encapsulation/mlkem768.js';
import {
  fromBase64,
  fromHex,
  randomBytes,
  secureZero,
  toBase64,
  toHex,
  utf8Decode,
  utf8Encode,
} from '../utils.js';
import type {
  ClientSecretKeyBundle,
  EncryptedKeyBundleRecord,
  RecoveryCapsule,
} from '../types.js';

export const ARGON2ID_SALT_BYTES = 16;
export const DEFAULT_ARGON2ID_TIME_COST = 2;
export const DEFAULT_ARGON2ID_MEM_KIB = 16384; // 16 MiB

/**
 * Derives a 256-bit Key Encryption Key (KEK) from a user's Vault Passphrase
 * using RFC 9106 Argon2id (@noble/hashes/argon2).
 */
export async function deriveKekArgon2id(
  passphrase: string,
  salt: Uint8Array,
  opsLimit?: number,
  memLimit?: number
): Promise<{ kek: Uint8Array; opsLimit: number; memLimit: number }> {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Vault passphrase must be at least 8 characters');
  }
  if (salt.length !== ARGON2ID_SALT_BYTES) {
    throw new Error(`Invalid Argon2id salt length: expected ${ARGON2ID_SALT_BYTES}`);
  }
  const t = opsLimit ?? DEFAULT_ARGON2ID_TIME_COST;
  const m = memLimit ?? DEFAULT_ARGON2ID_MEM_KIB;

  const kek = await argon2idAsync(passphrase, salt, {
    t,
    m,
    p: 1,
    dkLen: XCHACHA20_KEY_BYTES,
  });

  return { kek, opsLimit: t, memLimit: m };
}

/**
 * Encrypts the client's ML-KEM-768 private key bundle using an Argon2id-derived KEK
 * so only encrypted ciphertext is ever persisted to IndexedDB.
 */
export async function encryptSecretKeyBundle(
  bundle: ClientSecretKeyBundle,
  passphrase: string
): Promise<EncryptedKeyBundleRecord> {
  const salt = await randomBytes(ARGON2ID_SALT_BYTES);
  const { kek, opsLimit, memLimit } = await deriveKekArgon2id(passphrase, salt);

  try {
    const aad = utf8Encode(`PQZK-KeyStore-v1|${bundle.userId}|${bundle.deviceId}`);
    const payload = utf8Encode(JSON.stringify(bundle));
    const encrypted = await encryptXChaCha20Poly1305(payload, kek, aad);

    return {
      proto: 'pqzk-encrypted-keystore-v1',
      userId: bundle.userId,
      deviceId: bundle.deviceId,
      saltB64: toBase64(salt),
      nonceB64: toBase64(encrypted.nonce),
      ciphertextB64: toBase64(encrypted.ciphertext),
      kdf: 'Argon2id',
      opsLimit,
      memLimit,
      updatedAt: new Date().toISOString(),
    };
  } finally {
    secureZero(kek);
  }
}

/**
 * Decrypts the stored encrypted key bundle from IndexedDB using the Vault Passphrase.
 */
export async function decryptSecretKeyBundle(
  record: EncryptedKeyBundleRecord,
  passphrase: string
): Promise<ClientSecretKeyBundle> {
  const salt = fromBase64(record.saltB64);
  const { kek } = await deriveKekArgon2id(
    passphrase,
    salt,
    record.opsLimit,
    record.memLimit
  );

  try {
    const aad = utf8Encode(`PQZK-KeyStore-v1|${record.userId}|${record.deviceId}`);
    const plaintext = await decryptXChaCha20Poly1305(
      fromBase64(record.ciphertextB64),
      kek,
      fromBase64(record.nonceB64),
      aad
    );
    return JSON.parse(utf8Decode(plaintext)) as ClientSecretKeyBundle;
  } finally {
    secureZero(kek);
  }
}

/**
 * Generates a 256-bit offline Recovery Key formatted into 8 readable 4-byte hex groups.
 */
export async function generateRecoveryKey(): Promise<string> {
  const raw = await randomBytes(32);
  const hex = toHex(raw).toUpperCase();
  secureZero(raw);
  const groups = hex.match(/.{1,8}/g) ?? [];
  return `PQZK-REC-${groups.join('-')}`;
}

function parseRecoveryKeyBytes(recoveryKey: string): Uint8Array {
  const normalized = recoveryKey.trim().toUpperCase().replace(/^PQZK-REC-/, '').replace(/-/g, '');
  if (normalized.length !== 64) {
    throw new Error('Invalid recovery key format (expected 256-bit PQZK-REC-... key)');
  }
  return fromHex(normalized);
}

/**
 * Encrypts the client's secret key bundle into a zero-knowledge Recovery Capsule.
 * The server may store the capsule ciphertext, but cannot decrypt it without the
 * offline 256-bit Recovery Key (zero server backdoor).
 */
export async function createRecoveryCapsule(
  bundle: ClientSecretKeyBundle,
  recoveryKey: string
): Promise<RecoveryCapsule> {
  const rawKey = parseRecoveryKeyBytes(recoveryKey);
  const salt = await randomBytes(32);
  const recoveryWrapKey = hkdf(
    sha256,
    rawKey,
    salt,
    utf8Encode(`PQZK-Storage-v1|RecoveryCapsule|${bundle.userId}`),
    XCHACHA20_KEY_BYTES
  );

  try {
    const aad = utf8Encode(`PQZK-Recovery-v1|${bundle.userId}`);
    const encrypted = await encryptXChaCha20Poly1305(
      utf8Encode(JSON.stringify(bundle)),
      recoveryWrapKey,
      aad
    );

    return {
      proto: 'pqzk-recovery-v1',
      saltB64: toBase64(salt),
      nonceB64: toBase64(encrypted.nonce),
      ciphertextB64: toBase64(encrypted.ciphertext),
    };
  } finally {
    secureZero(rawKey);
    secureZero(recoveryWrapKey);
  }
}

/**
 * Restores the client's ML-KEM-768 key bundle from a Recovery Capsule using the offline Recovery Key.
 */
export async function openRecoveryCapsule(
  capsule: RecoveryCapsule,
  recoveryKey: string,
  userId: string
): Promise<ClientSecretKeyBundle> {
  const rawKey = parseRecoveryKeyBytes(recoveryKey);
  const salt = fromBase64(capsule.saltB64);
  const recoveryWrapKey = hkdf(
    sha256,
    rawKey,
    salt,
    utf8Encode(`PQZK-Storage-v1|RecoveryCapsule|${userId}`),
    XCHACHA20_KEY_BYTES
  );

  try {
    const aad = utf8Encode(`PQZK-Recovery-v1|${userId}`);
    const plaintext = await decryptXChaCha20Poly1305(
      fromBase64(capsule.ciphertextB64),
      recoveryWrapKey,
      fromBase64(capsule.nonceB64),
      aad
    );
    return JSON.parse(utf8Decode(plaintext)) as ClientSecretKeyBundle;
  } finally {
    secureZero(rawKey);
    secureZero(recoveryWrapKey);
  }
}

/**
 * Derives a dedicated 256-bit ZK file secret from the FEK + random salt using HKDF-SHA-256.
 * This ensures the ZK circuit witness never uses the raw encryption key directly.
 */
export function deriveZkFileSecret(fek: Uint8Array, zkSecretSalt: Uint8Array): Uint8Array {
  if (fek.length !== XCHACHA20_KEY_BYTES) {
    throw new Error('Invalid FEK length for ZK secret derivation');
  }
  return hkdf(
    sha256,
    fek,
    zkSecretSalt,
    utf8Encode('PQZK-Storage-v1|ZK-File-Secret'),
    32
  );
}

/**
 * Rotates a device's ML-KEM-768 keypair locally while keeping retired secret keys
 * in the encrypted bundle's history for historical envelope recovery if needed.
 */
export async function rotateDeviceKeyBundle(
  current: ClientSecretKeyBundle
): Promise<{ updatedBundle: ClientSecretKeyBundle; newKeyVersion: number }> {
  const nextVersion = current.keyVersion + 1;
  const nextKeys = await generateMlKem768KeyPair(nextVersion);

  const updatedBundle: ClientSecretKeyBundle = {
    ...current,
    keyVersion: nextVersion,
    kemPublicKeyB64: toBase64(nextKeys.publicKey),
    kemSecretKeyB64: toBase64(nextKeys.secretKey),
    keyFingerprint: nextKeys.fingerprint,
    previousKeys: [
      ...current.previousKeys,
      {
        keyVersion: current.keyVersion,
        kemPublicKeyB64: current.kemPublicKeyB64,
        kemSecretKeyB64: current.kemSecretKeyB64,
        keyFingerprint: current.keyFingerprint,
        retiredAt: new Date().toISOString(),
      },
    ],
  };

  return { updatedBundle, newKeyVersion: nextVersion };
}
