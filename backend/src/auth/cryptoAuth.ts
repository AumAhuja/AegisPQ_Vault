import crypto from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { argon2idAsync } from '@noble/hashes/argon2';
import { fromBase64, toBase64 } from '@pqc/crypto-engine';

export interface AuthUser {
  userId: string;
  email: string;
  displayName: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    authUser?: AuthUser;
  }
}

const ARGON2ID_M_KIB = 16384; // 16 MiB
const ARGON2ID_T = 2;
const ARGON2ID_P = 1;

/**
 * Hashes a user's login password using RFC 9106 Argon2id in PHC format.
 */
export async function hashPasswordArgon2id(password: string): Promise<string> {
  const salt = new Uint8Array(crypto.randomBytes(16));
  const digest = await argon2idAsync(password, salt, {
    t: ARGON2ID_T,
    m: ARGON2ID_M_KIB,
    p: ARGON2ID_P,
    dkLen: 32,
  });
  return `$argon2id$v=19$m=${ARGON2ID_M_KIB},t=${ARGON2ID_T},p=${ARGON2ID_P}$${toBase64(salt)}$${toBase64(digest)}`;
}

/**
 * Verifies a plaintext password against a stored PHC Argon2id hash in constant time.
 */
export async function verifyPasswordArgon2id(
  storedHash: string,
  password: string
): Promise<boolean> {
  try {
    const parts = storedHash.split('$');
    // ['', 'argon2id', 'v=19', 'm=...,t=...,p=...', saltB64, hashB64]
    if (parts.length !== 6 || parts[1] !== 'argon2id') return false;
    const params = Object.fromEntries(
      parts[3].split(',').map((kv) => {
        const [k, v] = kv.split('=');
        return [k, Number(v)];
      })
    );
    const salt = fromBase64(parts[4]);
    const expected = fromBase64(parts[5]);
    const actual = await argon2idAsync(password, salt, {
      t: params.t || ARGON2ID_T,
      m: params.m || ARGON2ID_M_KIB,
      p: params.p || ARGON2ID_P,
      dkLen: expected.length,
    });
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(input: string): string {
  const pad = 4 - (input.length % 4 || 4);
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad % 4);
  return Buffer.from(normalized, 'base64').toString('utf8');
}

export function signSessionJwt(
  payload: AuthUser,
  secret: string,
  ttlSeconds = 60 * 60 * 24
): string {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(
    JSON.stringify({
      sub: payload.userId,
      email: payload.email,
      displayName: payload.displayName,
      iat: now,
      exp: now + ttlSeconds,
    })
  );
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest();
  return `${header}.${body}.${base64UrlEncode(sig)}`;
}

export function verifySessionJwt(token: string, secret: string): AuthUser | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expectedSig = base64UrlEncode(
    crypto.createHmac('sha256', secret).update(`${header}.${body}`).digest()
  );
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const claims = JSON.parse(base64UrlDecode(body)) as {
      sub?: string;
      email?: string;
      displayName?: string;
      exp?: number;
    };
    const now = Math.floor(Date.now() / 1000);
    if (!claims.sub || !claims.email || !claims.exp || claims.exp < now) {
      return null;
    }
    return {
      userId: claims.sub,
      email: claims.email,
      displayName: claims.displayName || claims.email,
    };
  } catch {
    return null;
  }
}

export function buildRequireAuth(jwtSecret: string) {
  return async function requireAuth(request: FastifyRequest, reply: FastifyReply) {
    const authHeader = request.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return reply.code(401).send({ error: 'Authentication required' });
    }
    const token = authHeader.slice('Bearer '.length).trim();
    const user = verifySessionJwt(token, jwtSecret);
    if (!user) {
      return reply.code(401).send({ error: 'Invalid or expired session token' });
    }
    request.authUser = user;
  };
}
