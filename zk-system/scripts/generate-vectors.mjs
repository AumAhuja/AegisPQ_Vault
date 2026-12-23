import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blake3Hex, deriveZkFileSecret, randomBytes, toBase64 } from '@pqc/crypto-engine';
import {
  buildZkWitnessInputs,
  computeFilePoseidonCommitment,
  generateFileKnowledgeProof,
  verifyFileKnowledgeProof,
} from '../dist/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const zkRoot = path.resolve(__dirname, '..');
const wasmPath = path.join(zkRoot, 'proving-keys', 'file_commitment_js', 'file_commitment.wasm');
const zkeyPath = path.join(zkRoot, 'proving-keys', 'file_commitment_final.zkey');
const vkeyPath = path.join(zkRoot, 'proving-keys', 'verification_key.json');

const vkey = JSON.parse(fs.readFileSync(vkeyPath, 'utf8'));
const fileId = '00000000-0000-4000-8000-000000000042';
const sampleBytes = new TextEncoder().encode('PQZK deterministic test vector payload');
const digestHex = await blake3Hex(sampleBytes);
const fek = await randomBytes(32);
const salt = await randomBytes(16);
const zkSecret = deriveZkFileSecret(fek, salt);
const challengeNonceHex = '00112233445566778899aabbccddeeff';

const commitmentRec = await computeFilePoseidonCommitment({
  blake3DigestHex: digestHex,
  zkFileSecret: zkSecret,
  zkSecretSalt: salt,
  fileId,
});

const witness = await buildZkWitnessInputs({
  blake3DigestHex: digestHex,
  zkFileSecret: zkSecret,
  zkSecretSaltB64: toBase64(salt),
  fileId,
  challengeNonceHex,
});

const bundle = await generateFileKnowledgeProof({
  witness,
  wasmPathOrBytes: wasmPath,
  zkeyPathOrBytes: zkeyPath,
});

const validResult = await verifyFileKnowledgeProof({
  verificationKey: vkey,
  proof: bundle.proof,
  publicSignals: bundle.publicSignals,
  expectedCommitment: commitmentRec.commitment,
  expectedFileIdField: commitmentRec.fileIdField,
  expectedChallengeNonce: BigInt('0x' + challengeNonceHex).toString(10),
});

const forgedSignals = [...bundle.publicSignals];
forgedSignals[0] = (BigInt(forgedSignals[0]) + 1n).toString(10);
const invalidResult = await verifyFileKnowledgeProof({
  verificationKey: vkey,
  proof: bundle.proof,
  publicSignals: forgedSignals,
});

const outPath = path.join(zkRoot, 'verification', 'test-vectors.json');
fs.writeFileSync(
  outPath,
  JSON.stringify(
    {
      circuit: 'FileIntegrityCommitment',
      validCase: {
        fileId,
        commitment: commitmentRec.commitment,
        fileIdField: commitmentRec.fileIdField,
        challengeNonceHex,
        publicSignals: bundle.publicSignals,
        verified: validResult.valid,
      },
      invalidCase: {
        forgedCommitment: forgedSignals[0],
        verified: invalidResult.valid,
        reason: invalidResult.reason,
      },
    },
    null,
    2
  )
);

console.log('[zk-vectors] Generated & checked test vectors:', {
  valid: validResult.valid,
  invalidRejected: !invalidResult.valid,
});
if (!validResult.valid || invalidResult.valid) {
  process.exit(1);
}
process.exit(0);
