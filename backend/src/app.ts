import fs from 'node:fs';
import path from 'node:path';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import { getSodium } from '@pqc/crypto-engine';
import { loadConfig, type AppConfig } from './config.js';
import { createDatabase, type DatabaseAdapter } from './db/index.js';
import { createObjectStorage, type ObjectStorageAdapter } from './storage/index.js';
import { SecurityAuditLogger } from './audit/index.js';
import { registerAuthRoutes } from './routes/authRoutes.js';
import { registerDeviceAndKeyRoutes } from './routes/deviceAndKeyRoutes.js';
import { registerVaultRoutes } from './routes/vaultRoutes.js';
import { registerZkpRoutes } from './routes/zkpRoutes.js';
import { registerSecurityAndAuditRoutes } from './routes/securityAndAuditRoutes.js';

export interface BuiltApp {
  app: ReturnType<typeof Fastify>;
  db: DatabaseAdapter;
  storage: ObjectStorageAdapter;
  audit: SecurityAuditLogger;
  config: AppConfig;
}

export async function buildServer(overrides?: Partial<AppConfig>): Promise<BuiltApp> {
  await getSodium();
  const config = { ...loadConfig(), ...overrides };
  const db = await createDatabase(config);
  const storage = await createObjectStorage(config);
  const audit = new SecurityAuditLogger(db);

  const app = Fastify({
    logger: config.nodeEnv === 'test' ? false : { level: 'info' },
    bodyLimit: 64 * 1024 * 1024,
  });

  // Accept raw binary encrypted chunks on application/octet-stream
  app.addContentTypeParser(
    'application/octet-stream',
    { parseAs: 'buffer' },
    (_req, body, done) => {
      done(null, body);
    }
  );

  await app.register(cors, {
    origin: true,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  });

  await app.register(swagger, {
    openapi: {
      info: {
        title: 'Post-Quantum Zero-Knowledge Secure Cloud Storage API',
        version: '1.0.0',
        description:
          'Zero-knowledge storage server storing only XChaCha20-Poly1305 ciphertexts, ML-KEM-768 key envelopes, and Groth16 Poseidon commitments.',
      },
    },
  });

  await app.register(swaggerUi, {
    routePrefix: '/docs',
  });

  app.get('/api/v1/health', async () => {
    const vkeyExists = fs.existsSync(path.join(config.zkProvingKeysDir, 'verification_key.json'));
    const wasmExists = fs.existsSync(
      path.join(config.zkProvingKeysDir, 'file_commitment_js', 'file_commitment.wasm')
    );
    return {
      status: 'ok',
      dbDriver: db.driver,
      storageDriver: storage.driver,
      zkReady: vkeyExists && wasmExists,
      timestamp: new Date().toISOString(),
    };
  });

  registerAuthRoutes(app, { db, audit, jwtSecret: config.jwtSecret });
  registerDeviceAndKeyRoutes(app, { db, audit, jwtSecret: config.jwtSecret });
  registerVaultRoutes(app, { db, storage, audit, jwtSecret: config.jwtSecret });
  registerZkpRoutes(app, { db, audit, config });
  registerSecurityAndAuditRoutes(app, { db, audit, jwtSecret: config.jwtSecret });

  return { app, db, storage, audit, config };
}
