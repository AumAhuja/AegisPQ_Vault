import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn, type ChildProcess } from 'node:child_process';
import { test, expect } from '@playwright/test';
import { buildServer, type BuiltApp } from '../../backend/dist/app.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const zkProvingDir = path.join(repoRoot, 'zk-system', 'proving-keys');

let backendCtx: BuiltApp;
let tmpDir: string;
let frontendProc: ChildProcess;

async function waitForHttp(url: string, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

test.beforeAll(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqzk-e2e-'));
  backendCtx = await buildServer({
    nodeEnv: 'test',
    port: 4001,
    host: '127.0.0.1',
    dbDriver: 'sqlite',
    sqlitePath: path.join(tmpDir, 'e2e.sqlite'),
    storageDriver: 'local',
    localStoragePath: path.join(tmpDir, 'objects'),
    zkProvingKeysDir: zkProvingDir,
  });
  await backendCtx.app.listen({ port: 4001, host: '127.0.0.1' });

  const viteBin = path.join(repoRoot, 'node_modules', 'vite', 'bin', 'vite.js');
  frontendProc = spawn(
    process.execPath,
    [viteBin, '--port', '5174', '--host', '127.0.0.1'],
    {
      cwd: path.join(repoRoot, 'frontend'),
      env: {
        ...process.env,
        VITE_API_BASE_URL: 'http://127.0.0.1:4001/api/v1',
      },
      stdio: 'pipe',
    }
  );
  await waitForHttp('http://127.0.0.1:5174');
});

test.afterAll(async () => {
  if (frontendProc) frontendProc.kill();
  if (backendCtx) {
    await backendCtx.app.close();
    await backendCtx.db.close();
  }
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('Full E2E Post-Quantum Zero-Knowledge Workflow in Browser', async ({ page }) => {
  // 1. Landing Page -> Register
  await page.goto('/');
  await expect(page.getByText('Your data. Your privacy. Forever secure.')).toBeVisible();
  await page.getByRole('link', { name: /Start Your Vault/i }).click();

  // 2. Registration & Key Generation
  await page.getByPlaceholder('Alice Quantum').fill('Alice E2E');
  await page.getByPlaceholder('alice@example.com').fill('e2e-alice@pqzk.local');
  await page.getByPlaceholder('Min 8 characters').fill('StrongAccountPass#2026');
  await page.getByPlaceholder('Encrypts private keys in IndexedDB').fill('StrongVaultPass#2026');
  await page.getByRole('button', { name: /Register & Generate Keys/i }).click();

  await expect(page.getByText('Post-Quantum Identity Enrolled')).toBeVisible({ timeout: 20000 });
  await expect(page.getByText(/PQZK-REC-/)).toBeVisible();
  await page.getByRole('button', { name: /Continue to Encrypted Vault/i }).click();

  // 3. Dashboard check
  await expect(page.getByText('Security & Storage Dashboard')).toBeVisible();

  // Verify localStorage has ZERO private keys
  const lsDump = await page.evaluate(() => JSON.stringify(localStorage));
  expect(lsDump).not.toContain('kemSecretKey');

  // 4. Upload encrypted file in My Vault & locally decrypt preview
  await page.getByRole('link', { name: 'My Vault' }).click();
  await expect(page.getByText('Encrypted Vault')).toBeVisible();

  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles({
    name: 'quantum-e2e-secret.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('E2E Post-Quantum Secret Content Line 1\nVerified via BLAKE3 + XChaCha20-Poly1305.'),
  });

  await expect(page.getByText('quantum-e2e-secret.txt')).toBeVisible({ timeout: 20000 });

  // Preview locally decrypted content
  await page.getByTitle('Decrypt & Preview Locally').first().click();
  await expect(page.getByText(/Verified BLAKE3:/)).toBeVisible({ timeout: 15000 });
  await expect(page.getByText(/E2E Post-Quantum Secret Content Line 1/)).toBeVisible();
  await page.locator('.fixed button').first().click();

  // 5. Zero-Knowledge Proof Generation & Verification in Browser
  await page.getByRole('link', { name: 'ZK Verification' }).click();
  await page.getByRole('button', { name: /Generate & Verify ZK Proof/i }).click();
  await expect(page.getByText('Groth16 Proof Verified Cryptographically')).toBeVisible({
    timeout: 30000,
  });

  // 6. Security Center Tamper Simulation Lab
  await page.getByRole('link', { name: 'Security Center' }).click();
  await page.getByRole('button', { name: /Run Ciphertext Bit-Flip Test/i }).click();
  await expect(page.getByText(/ATTACK BLOCKED/)).toBeVisible({ timeout: 15000 });

  // 7. Key Rotation (v1 -> v2)
  await page.getByRole('link', { name: 'Key Management' }).click();
  await page.getByPlaceholder(/Confirm Vault Passphrase/i).fill('StrongVaultPass#2026');
  await page.getByRole('button', { name: /Rotate ML-KEM-768 Keypair/i }).click();
  await expect(page.getByText(/Rotated ML-KEM-768 keypair to v2/)).toBeVisible({ timeout: 20000 });

  // 8. Audit Logs Chain Verification
  await page.getByRole('link', { name: 'Audit Logs' }).click();
  await expect(page.getByText(/Hash-Chain Verified/)).toBeVisible();
  await expect(page.getByText('ZKP_VERIFIED')).toBeVisible();
  await expect(page.getByText('KEY_ROTATED_MLKEM')).toBeVisible();
});
