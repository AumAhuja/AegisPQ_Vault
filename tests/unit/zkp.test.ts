import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { blake3Hex, deriveZkFileSecret, randomBytes, toBase64 } from '@pqc/crypto-engine';
import {
  buildZkWitnessInputs,
  computeFilePoseidonCommitment,
  generateFileKnowledgeProof,
  verifyFileKnowledgeProof,
} from '@pqc/zk-system';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const provingDir = path.resolve(__dirname, '../../zk-system/proving-keys');
const wasmPath = path.join(provingDir, 'file_commitment_js', 'file_commitment.wasm');
const zkeyPath = path.join(provingDir, 'file_commitment_final.zkey');
const vkeyPath = path.join(provingDir, 'verification_key.json');

describe('Zero-Knowledge Groth16 Circuit (FileIntegrityCommitment)', () => {
  it('generates and verifies a valid Groth16 proof without exposing private witnesses', async () => {
    const vkey = JSON.parse(fs.readFileSync(vkeyPath, 'utf8'));
    const fileId = '11111111-2222-4333-8444-555555555555';
    const digestHex = await blake3Hex('Zero-Knowledge File Content');
    const fek = await randomBytes(32);
    const salt = await randomBytes(16);
    const zkSecret = deriveZkFileSecret(fek, salt);
    const challengeNonceHex = 'aabbccddeeff00112233445566778899';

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

    expect(bundle.commitment).toBe(commitmentRec.commitment);
    expect(bundle.fileIdField).toBe(commitmentRec.fileIdField);

    // Public signals must never contain raw private digest or secret limbs
    const serializedPublic = JSON.stringify(bundle.publicSignals);
    expect(serializedPublic).not.toContain(witness.digestHi);
    expect(serializedPublic).not.toContain(witness.secretHi);

    const verified = await verifyFileKnowledgeProof({
      verificationKey: vkey,
      proof: bundle.proof,
      publicSignals: bundle.publicSignals,
      expectedCommitment: commitmentRec.commitment,
      expectedFileIdField: commitmentRec.fileIdField,
      expectedChallengeNonce: BigInt('0x' + challengeNonceHex).toString(10),
    });
    expect(verified.valid).toBe(true);
  });

  it('rejects forged proofs, wrong commitments, and replayed challenge nonces', async () => {
    const vkey = JSON.parse(fs.readFileSync(vkeyPath, 'utf8'));
    const fileId = '11111111-2222-4333-8444-666666666666';
    const digestHex = await blake3Hex('Authentic content');
    const fek = await randomBytes(32);
    const salt = await randomBytes(16);
    const zkSecret = deriveZkFileSecret(fek, salt);
    const challengeHex = '1234567890abcdef1234567890abcdef';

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
      challengeNonceHex: challengeHex,
    });

    const bundle = await generateFileKnowledgeProof({
      witness,
      wasmPathOrBytes: wasmPath,
      zkeyPathOrBytes: zkeyPath,
    });

    // 1. Mutate public signal (commitment)
    const badSignals = [...bundle.publicSignals];
    badSignals[0] = (BigInt(badSignals[0]) + 1n).toString(10);
    const forgedCheck = await verifyFileKnowledgeProof({
      verificationKey: vkey,
      proof: bundle.proof,
      publicSignals: badSignals,
    });
    expect(forgedCheck.valid).toBe(false);

    // 2. Replay under different challenge nonce
    const replayCheck = await verifyFileKnowledgeProof({
      verificationKey: vkey,
      proof: bundle.proof,
      publicSignals: bundle.publicSignals,
      expectedCommitment: commitmentRec.commitment,
      expectedFileIdField: commitmentRec.fileIdField,
      expectedChallengeNonce: BigInt('0xffffffffffffffffffffffffffffffff').toString(10),
    });
    expect(replayCheck.valid).toBe(false);

    // 3. Mutate pi_a proof coordinate
    const badProof = structuredClone(bundle.proof);
    badProof.pi_a[0] = (BigInt(badProof.pi_a[0]) + 1n).toString(10);
    const badProofCheck = await verifyFileKnowledgeProof({
      verificationKey: vkey,
      proof: badProof,
      publicSignals: bundle.publicSignals,
    });
    expect(badProofCheck.valid).toBe(false);
  });
});
