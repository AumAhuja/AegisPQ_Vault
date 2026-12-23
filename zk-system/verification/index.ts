import * as snarkjs from 'snarkjs';
import { buildPoseidon } from 'circomlibjs';
import { blake3Bytes, fromBase64, fromHex, toHex } from '@pqc/crypto-engine';

export interface Groth16Proof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
  protocol: string;
  curve: string;
}

export interface ZkWitnessInputs {
  digestHi: string;
  digestLo: string;
  secretHi: string;
  secretLo: string;
  nonceSalt: string;
  fileIdField: string;
  challengeNonce: string;
}

export interface ZkCommitmentRecord {
  commitment: string;
  fileIdField: string;
}

export interface ZkProofBundle {
  proof: Groth16Proof;
  publicSignals: string[];
  commitment: string;
  sessionTag: string;
  fileIdField: string;
  challengeNonce: string;
}

let poseidonPromise: ReturnType<typeof buildPoseidon> | null = null;

async function getPoseidon() {
  if (!poseidonPromise) {
    poseidonPromise = buildPoseidon();
  }
  return poseidonPromise;
}

/**
 * Splits a 32-byte value into two unsigned 128-bit bigint decimal strings (hi, lo).
 */
export function split256BitsTo128Limbs(bytes32: Uint8Array): { hi: string; lo: string } {
  if (bytes32.length !== 32) {
    throw new Error(`Expected 32 bytes for 256-bit split, got ${bytes32.length}`);
  }
  const hiHex = toHex(bytes32.subarray(0, 16));
  const loHex = toHex(bytes32.subarray(16, 32));
  return {
    hi: BigInt('0x' + hiHex).toString(10),
    lo: BigInt('0x' + loHex).toString(10),
  };
}

/**
 * Converts a 16-byte (128-bit) buffer into an unsigned 128-bit decimal string.
 */
export function bytes16ToFieldString(bytes16: Uint8Array): string {
  if (bytes16.length !== 16) {
    throw new Error(`Expected 16 bytes, got ${bytes16.length}`);
  }
  return BigInt('0x' + toHex(bytes16)).toString(10);
}

/**
 * Deterministically maps a file UUID/string to a 128-bit field element via BLAKE3.
 */
export async function computeFileIdField(fileId: string): Promise<string> {
  const hash = await blake3Bytes(`PQZK-FILE-ID|${fileId}`);
  return bytes16ToFieldString(hash.subarray(0, 16));
}

/**
 * Computes the public Poseidon(6) file commitment without running the full SNARK prover.
 * Used during file upload to register the commitment on the server.
 */
export async function computeFilePoseidonCommitment(params: {
  blake3DigestHex: string;
  zkFileSecret: Uint8Array;
  zkSecretSalt: Uint8Array;
  fileId: string;
}): Promise<ZkCommitmentRecord> {
  const poseidon = await getPoseidon();
  const digestBytes = fromHex(params.blake3DigestHex);
  const { hi: digestHi, lo: digestLo } = split256BitsTo128Limbs(digestBytes);
  const { hi: secretHi, lo: secretLo } = split256BitsTo128Limbs(params.zkFileSecret);
  const nonceSalt = bytes16ToFieldString(params.zkSecretSalt);
  const fileIdField = await computeFileIdField(params.fileId);

  const hash = poseidon([
    BigInt(digestHi),
    BigInt(digestLo),
    BigInt(secretHi),
    BigInt(secretLo),
    BigInt(nonceSalt),
    BigInt(fileIdField),
  ]);

  return {
    commitment: poseidon.F.toString(hash, 10),
    fileIdField,
  };
}

/**
 * Builds private + public witness inputs for FileIntegrityCommitment.circom.
 */
export async function buildZkWitnessInputs(params: {
  blake3DigestHex: string;
  zkFileSecret: Uint8Array;
  zkSecretSaltB64: string;
  fileId: string;
  challengeNonceHex: string;
}): Promise<ZkWitnessInputs> {
  const digestBytes = fromHex(params.blake3DigestHex);
  const { hi: digestHi, lo: digestLo } = split256BitsTo128Limbs(digestBytes);
  const { hi: secretHi, lo: secretLo } = split256BitsTo128Limbs(params.zkFileSecret);
  const nonceSalt = bytes16ToFieldString(fromBase64(params.zkSecretSaltB64));
  const fileIdField = await computeFileIdField(params.fileId);
  const challengeNonce = BigInt('0x' + params.challengeNonceHex.replace(/^0x/i, '')).toString(10);

  return {
    digestHi,
    digestLo,
    secretHi,
    secretLo,
    nonceSalt,
    fileIdField,
    challengeNonce,
  };
}

/**
 * Generates a Groth16 zero-knowledge proof locally using snarkjs.
 */
export async function generateFileKnowledgeProof(params: {
  witness: ZkWitnessInputs;
  wasmPathOrBytes: string | Uint8Array;
  zkeyPathOrBytes: string | Uint8Array;
}): Promise<ZkProofBundle> {
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    params.witness as unknown as Record<string, string>,
    params.wasmPathOrBytes,
    params.zkeyPathOrBytes
  );

  // Circom Groth16 publicSignals order: [outputs..., publicInputs...]
  // => [commitment, sessionTag, fileIdField, challengeNonce]
  return {
    proof,
    publicSignals,
    commitment: publicSignals[0],
    sessionTag: publicSignals[1],
    fileIdField: publicSignals[2],
    challengeNonce: publicSignals[3],
  };
}

/**
 * Verifies a Groth16 zero-knowledge proof against the circuit's verification key
 * and ensures public signals match expected file commitment, fileIdField, and challengeNonce.
 */
export async function verifyFileKnowledgeProof(params: {
  verificationKey: Record<string, unknown>;
  proof: Groth16Proof;
  publicSignals: string[];
  expectedCommitment?: string;
  expectedFileIdField?: string;
  expectedChallengeNonce?: string;
}): Promise<{ valid: boolean; reason?: string }> {
  if (!Array.isArray(params.publicSignals) || params.publicSignals.length !== 4) {
    return { valid: false, reason: 'Invalid publicSignals length (expected 4)' };
  }

  const [commitment, , fileIdField, challengeNonce] = params.publicSignals;

  if (params.expectedCommitment && commitment !== params.expectedCommitment) {
    return { valid: false, reason: 'Proof commitment does not match stored file commitment' };
  }
  if (params.expectedFileIdField && fileIdField !== params.expectedFileIdField) {
    return { valid: false, reason: 'Proof fileIdField does not match target file' };
  }
  if (params.expectedChallengeNonce && challengeNonce !== params.expectedChallengeNonce) {
    return { valid: false, reason: 'Proof challengeNonce mismatch (stale or replayed proof)' };
  }

  const ok = await snarkjs.groth16.verify(
    params.verificationKey,
    params.publicSignals,
    params.proof
  );

  return ok ? { valid: true } : { valid: false, reason: 'Groth16 pairing check failed' };
}
