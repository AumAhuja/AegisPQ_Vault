pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";

/*
 * FileIntegrityCommitment (Groth16 over BN128)
 *
 * Security Semantics:
 * - Proves knowledge of a 256-bit BLAKE3 digest (digestHi, digestLo),
 *   a 256-bit ZK file secret (secretHi, secretLo), and a 128-bit blinding salt
 *   (nonceSalt) that open the published Poseidon commitment bound to fileIdField.
 * - Binds a fresh challengeNonce into sessionTag = Poseidon(commitment, challengeNonce, secretLo)
 *   to prevent replay attacks across verification sessions.
 * - Does NOT prove inside the SNARK that an arbitrary ciphertext in object storage
 *   decrypts to (digestHi, digestLo); ciphertext-to-plaintext integrity is enforced
 *   by XChaCha20-Poly1305 AEAD tags + client-side BLAKE3 verification on decryption.
 */
template FileIntegrityCommitment() {
    // Private witness signals (never disclosed to server or verifier)
    signal input digestHi;
    signal input digestLo;
    signal input secretHi;
    signal input secretLo;
    signal input nonceSalt;

    // Public input signals
    signal input fileIdField;
    signal input challengeNonce;

    // Public output signals
    signal output commitment;
    signal output sessionTag;

    // Constrain every limb to 128 bits to prevent modular field aliasing
    component rcDigestHi = Num2Bits(128);
    rcDigestHi.in <== digestHi;

    component rcDigestLo = Num2Bits(128);
    rcDigestLo.in <== digestLo;

    component rcSecretHi = Num2Bits(128);
    rcSecretHi.in <== secretHi;

    component rcSecretLo = Num2Bits(128);
    rcSecretLo.in <== secretLo;

    component rcSalt = Num2Bits(128);
    rcSalt.in <== nonceSalt;

    component rcFileId = Num2Bits(128);
    rcFileId.in <== fileIdField;

    component rcChallenge = Num2Bits(128);
    rcChallenge.in <== challengeNonce;

    // Public file commitment
    component commitHasher = Poseidon(6);
    commitHasher.inputs[0] <== digestHi;
    commitHasher.inputs[1] <== digestLo;
    commitHasher.inputs[2] <== secretHi;
    commitHasher.inputs[3] <== secretLo;
    commitHasher.inputs[4] <== nonceSalt;
    commitHasher.inputs[5] <== fileIdField;
    commitment <== commitHasher.out;

    // Replay-resistant challenge response tag
    component tagHasher = Poseidon(3);
    tagHasher.inputs[0] <== commitment;
    tagHasher.inputs[1] <== challengeNonce;
    tagHasher.inputs[2] <== secretLo;
    sessionTag <== tagHasher.out;
}

component main {public [fileIdField, challengeNonce]} = FileIntegrityCommitment();
