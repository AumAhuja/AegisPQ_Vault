import { createBLAKE3 } from 'hash-wasm';
import { utf8Encode } from '../utils.js';

export interface StreamingBlake3Hasher {
  update(chunk: Uint8Array): void;
  digestHex(): string;
  digestBytes(): Uint8Array;
}

/**
 * Computes a 256-bit BLAKE3 hex digest of a buffer or UTF-8 string.
 */
export async function blake3Hex(data: Uint8Array | string): Promise<string> {
  const hasher = await createBLAKE3();
  hasher.init();
  hasher.update(typeof data === 'string' ? utf8Encode(data) : data);
  return hasher.digest('hex');
}

/**
 * Computes a 256-bit (32-byte) BLAKE3 digest as Uint8Array.
 */
export async function blake3Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const hasher = await createBLAKE3();
  hasher.init();
  hasher.update(typeof data === 'string' ? utf8Encode(data) : data);
  return hasher.digest('binary');
}

/**
 * Creates a streaming incremental BLAKE3 hasher for large files and chunks.
 */
export async function createStreamingBlake3(): Promise<StreamingBlake3Hasher> {
  const hasher = await createBLAKE3();
  hasher.init();
  return {
    update(chunk: Uint8Array): void {
      hasher.update(chunk);
    },
    digestHex(): string {
      return hasher.digest('hex');
    },
    digestBytes(): Uint8Array {
      return hasher.digest('binary');
    },
  };
}
