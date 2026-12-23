import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '../..');

dotenv.config({ path: path.join(REPO_ROOT, '.env') });

export interface AppConfig {
  nodeEnv: string;
  port: number;
  host: string;
  corsOrigin: string;
  jwtSecret: string;
  dbDriver: 'sqlite' | 'postgres';
  sqlitePath: string;
  databaseUrl: string;
  storageDriver: 'local' | 'minio';
  localStoragePath: string;
  minioEndpoint: string;
  minioRegion: string;
  minioBucket: string;
  minioAccessKey: string;
  minioSecretKey: string;
  defaultChunkSizeBytes: number;
  maxFileSizeBytes: number;
  zkProvingKeysDir: string;
}

function resolveJwtSecret(): string {
  const configured = process.env.JWT_SECRET?.trim();
  if (configured && configured !== 'replace-with-cryptographically-random-64-hex-secret') {
    return configured;
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('JWT_SECRET must be set in production');
  }
  // Ephemeral random dev secret generated at runtime; never hardcoded.
  return crypto.randomBytes(32).toString('hex');
}

export function loadConfig(): AppConfig {
  const sqliteRel = process.env.SQLITE_PATH || './storage/pqzk.sqlite';
  const localStorageRel = process.env.LOCAL_STORAGE_PATH || './storage/objects';

  return {
    nodeEnv: process.env.NODE_ENV || 'development',
    port: Number(process.env.PORT || 4000),
    host: process.env.HOST || '127.0.0.1',
    corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:5173',
    jwtSecret: resolveJwtSecret(),
    dbDriver: (process.env.DB_DRIVER === 'postgres' ? 'postgres' : 'sqlite'),
    sqlitePath: path.isAbsolute(sqliteRel) ? sqliteRel : path.resolve(REPO_ROOT, sqliteRel),
    databaseUrl: process.env.DATABASE_URL || 'postgresql://pqzk:pqzk_dev_password@localhost:5432/pqzk_storage',
    storageDriver: (process.env.STORAGE_DRIVER === 'minio' ? 'minio' : 'local'),
    localStoragePath: path.isAbsolute(localStorageRel)
      ? localStorageRel
      : path.resolve(REPO_ROOT, localStorageRel),
    minioEndpoint: process.env.MINIO_ENDPOINT || 'http://localhost:9000',
    minioRegion: process.env.MINIO_REGION || 'us-east-1',
    minioBucket: process.env.MINIO_BUCKET || 'pqzk-encrypted-blobs',
    minioAccessKey: process.env.MINIO_ACCESS_KEY || 'minioadmin',
    minioSecretKey: process.env.MINIO_SECRET_KEY || 'minioadmin_dev_secret',
    defaultChunkSizeBytes: Number(process.env.DEFAULT_CHUNK_SIZE_BYTES || 1048576),
    maxFileSizeBytes: Number(process.env.MAX_FILE_SIZE_BYTES || 536870912),
    zkProvingKeysDir: path.join(REPO_ROOT, 'zk-system', 'proving-keys'),
  };
}

export function ensureMigrationsSql(): string {
  const sqlPath = path.join(REPO_ROOT, 'database', 'migrations', '001_init.sql');
  return fs.readFileSync(sqlPath, 'utf8');
}
