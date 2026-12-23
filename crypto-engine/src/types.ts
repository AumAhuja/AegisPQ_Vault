export type Base64String = string;
export type HexString = string;

export interface EncryptedPayload {
  ciphertext: Uint8Array;
  nonce: Uint8Array;
}

export interface KeyPairMLKEM768 {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  fingerprint: string;
  keyVersion: number;
}

export interface KeyEnvelope {
  kemAlgorithm: 'ML-KEM-768';
  kemCiphertextB64: Base64String;
  wrapNonceB64: Base64String;
  wrappedFekB64: Base64String;
  keyVersion: number;
  fileVersion: number;
  recipientDeviceId: string;
  recipientKeyFingerprint: string;
}

export interface ChunkDescriptor {
  index: number;
  plaintextSize: number;
  encryptedSize: number;
  plaintextBlake3: HexString;
  ciphertextBlake3: HexString;
  nonceB64: Base64String;
}

export interface EncryptedChunkUpload {
  index: number;
  nonceB64: Base64String;
  ciphertext: Uint8Array;
  ciphertextBlake3: HexString;
  plaintextBlake3: HexString;
  plaintextSize: number;
}

export interface EncryptedFileManifest {
  proto: 'pqzk-manifest-v1';
  fileId: string;
  version: number;
  originalName: string;
  mimeType: string;
  originalSize: number;
  chunkSize: number;
  totalChunks: number;
  blake3DigestHex: HexString;
  zkSecretSaltB64: Base64String;
  chunks: ChunkDescriptor[];
  createdAt: string;
}

export interface FileMetadataPlaintext {
  proto: 'pqzk-meta-v1';
  originalName: string;
  mimeType: string;
  originalSize: number;
  createdAt: string;
}

export interface ClientSecretKeyBundle {
  proto: 'pqzk-keystore-v1';
  userId: string;
  deviceId: string;
  keyVersion: number;
  kemPublicKeyB64: Base64String;
  kemSecretKeyB64: Base64String;
  keyFingerprint: string;
  previousKeys: Array<{
    keyVersion: number;
    kemPublicKeyB64: Base64String;
    kemSecretKeyB64: Base64String;
    keyFingerprint: string;
    retiredAt: string;
  }>;
  createdAt: string;
}

export interface EncryptedKeyBundleRecord {
  proto: 'pqzk-encrypted-keystore-v1';
  userId: string;
  deviceId: string;
  saltB64: Base64String;
  nonceB64: Base64String;
  ciphertextB64: Base64String;
  kdf: 'Argon2id';
  opsLimit: number;
  memLimit: number;
  updatedAt: string;
}

export interface RecoveryCapsule {
  proto: 'pqzk-recovery-v1';
  saltB64: Base64String;
  nonceB64: Base64String;
  ciphertextB64: Base64String;
}
