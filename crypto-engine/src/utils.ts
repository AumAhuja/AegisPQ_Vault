import type sodiumType from 'libsodium-wrappers';

let sodiumReadyPromise: Promise<typeof sodiumType> | null = null;

/**
 * Ensures the libsodium WebAssembly runtime is loaded once before use.
 * Uses CJS resolution in Node.js to avoid libsodium-wrappers@0.7.16's broken ESM relative `./libsodium.mjs` path.
 */
export async function getSodium(): Promise<typeof sodiumType> {
  if (!sodiumReadyPromise) {
    sodiumReadyPromise = (async () => {
      let s: typeof sodiumType;
      if (typeof process !== 'undefined' && process.versions?.node && typeof window === 'undefined') {
        const { createRequire } = await import('node:module');
        const req = createRequire(import.meta.url);
        s = req('libsodium-wrappers') as typeof sodiumType;
      } else {
        const mod = await import('libsodium-wrappers');
        s = ((mod as unknown as { default?: typeof sodiumType }).default ?? mod) as typeof sodiumType;
      }
      await s.ready;
      return s;
    })();
  }
  return sodiumReadyPromise;
}

export function utf8Encode(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function secureZero(buf: Uint8Array | null | undefined): void {
  if (buf) {
    buf.fill(0);
  }
}

export async function randomBytes(length: number): Promise<Uint8Array> {
  const s = await getSodium();
  return s.randombytes_buf(length);
}
