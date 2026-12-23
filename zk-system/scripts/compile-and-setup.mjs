import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import * as snarkjs from 'snarkjs';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const zkRoot = path.resolve(__dirname, '..');
const circuitRelPath = 'circuits/file_commitment.circom';
const buildDir = path.join(zkRoot, 'proving-keys');

fs.mkdirSync(buildDir, { recursive: true });

// Resolve circomlib parent directory relative to zkRoot with POSIX slashes for WASI circom2
const circomlibPkg = require.resolve('circomlib/package.json');
const circomlibParentDir = path.resolve(path.dirname(circomlibPkg), '..');
const circuitsDir = path.join(zkRoot, 'circuits');
const circomlibRel = path.relative(circuitsDir, circomlibParentDir).replace(/\\/g, '/');
const circomCliPath = require.resolve('circom2/cli.js');

// Pre-create output subdir in case WASI mkdir fails on relative path
const tempJsDir = path.join(circuitsDir, 'file_commitment_js');
fs.mkdirSync(tempJsDir, { recursive: true });

console.log('[zk-setup] Compiling file_commitment.circom via circom2...');
execFileSync(
  process.execPath,
  [
    circomCliPath,
    'file_commitment.circom',
    '--r1cs',
    '--wasm',
    '--sym',
    '-l',
    circomlibRel,
  ],
  {
    cwd: circuitsDir,
    stdio: 'inherit',
  }
);

for (const name of ['file_commitment.r1cs', 'file_commitment.sym', 'file_commitment_js']) {
  const src = path.join(circuitsDir, name);
  const dst = path.join(buildDir, name);
  if (fs.existsSync(dst)) fs.rmSync(dst, { recursive: true, force: true });
  if (fs.existsSync(src)) fs.renameSync(src, dst);
}

const r1csPath = path.join(buildDir, 'file_commitment.r1cs');
if (!fs.existsSync(r1csPath)) {
  throw new Error(`Expected R1CS not found at ${r1csPath}`);
}

console.log('[zk-setup] Running Powers of Tau (bn128, 2^12 constraints) + Groth16 setup...');
const pot0 = path.join(buildDir, 'pot12_0000.ptau');
const pot1 = path.join(buildDir, 'pot12_0001.ptau');
const potFinal = path.join(buildDir, 'pot12_final.ptau');
const zkey0 = path.join(buildDir, 'file_commitment_0000.zkey');
const zkeyFinal = path.join(buildDir, 'file_commitment_final.zkey');
const vkeyPath = path.join(buildDir, 'verification_key.json');

const entropy1 = crypto.randomBytes(32).toString('hex');
const entropy2 = crypto.randomBytes(32).toString('hex');

const bn128 = await snarkjs.curves.getCurveFromName('bn128');

await snarkjs.powersOfTau.newAccumulator(bn128, 12, pot0);
await snarkjs.powersOfTau.contribute(pot0, pot1, 'PQZK-Phase1-Local-Setup', entropy1);
await snarkjs.powersOfTau.preparePhase2(pot1, potFinal);

await snarkjs.zKey.newZKey(r1csPath, potFinal, zkey0);
await snarkjs.zKey.contribute(zkey0, zkeyFinal, 'PQZK-Phase2-Circuit-Setup', entropy2);

const vkey = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
fs.writeFileSync(vkeyPath, JSON.stringify(vkey, null, 2));

await bn128.terminate();

for (const tmp of [pot0, pot1, potFinal, zkey0]) {
  if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
}

console.log('[zk-setup] Setup complete:');
console.log('  - R1CS:', r1csPath);
console.log('  - WASM:', path.join(buildDir, 'file_commitment_js', 'file_commitment.wasm'));
console.log('  - ZKEY:', zkeyFinal);
console.log('  - VKEY:', vkeyPath);
process.exit(0);
