import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [
    react(),
    nodePolyfills({
      include: ['buffer', 'events', 'stream', 'util', 'crypto', 'process'],
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
    }),
  ],
  resolve: {
    alias: {
      'libsodium-wrappers': path.resolve(
        __dirname,
        '../node_modules/libsodium-wrappers/dist/modules/libsodium-wrappers.js'
      ),
      '@pqc/crypto-engine': path.resolve(__dirname, '../crypto-engine/src/index.ts'),
      '@pqc/zk-system': path.resolve(__dirname, '../zk-system/verification/index.ts'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:4000',
        changeOrigin: true,
      },
    },
  },
  build: {
    target: 'es2022',
  },
});
