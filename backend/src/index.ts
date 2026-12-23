import { buildServer } from './app.js';

async function main() {
  const { app, db, config } = await buildServer();

  const shutdown = async () => {
    await app.close();
    await db.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ port: config.port, host: config.host });
  console.log(
    `[PQZK Backend] Listening on http://${config.host}:${config.port} (db=${db.driver}, storage=${config.storageDriver})`
  );
}

main().catch((err) => {
  console.error('[PQZK Backend] Fatal startup error:', err);
  process.exit(1);
});
