use risc0_zkvm::guest::env;
use bitcoin::{Transaction, TxOut};
use bitcoin::sighash::{SighashCache, Prevouts, TapSighashType};
use bitcoin::hashes::Hash;
use sha2::{Sha256, Digest};
use serde::{Serialize, Deserialize};

#[derive(Serialize, Deserialize)]
struct Commitments {
    timelock_commitment: [u8; 32],
    message_commitment: [u8; 32],
}

fn main() {
    // Read the input
    let tx: Transaction = env::read();
    let nsequence_salt: [u8; 32] = env::read();
    let nsequence: u32 = env::read();
    let message_salt: [u8; 32] = env::read();
    let prevouts: Vec<TxOut> = env::read();

    // Verify transaction has exactly one input
    assert_eq!(tx.input.len(), 1, "Transaction must have exactly one input");

    // Verify the input's nSequence matches the committed value
    let input_nsequence = tx.input[0].sequence.to_consensus_u32();
    assert_eq!(
        input_nsequence, nsequence,
        "Input nSequence does not match committed value"
    );

    // Compute timelock commitment: SHA256(nsequence_salt || nSequence)
    let mut hasher = Sha256::new();
    hasher.update(nsequence_salt);
    hasher.update(nsequence.to_le_bytes());
    let timelock_commitment: [u8; 32] = hasher.finalize().into();

    // Compute the BIP-341 taproot sighash (same as blind-vault does)
    // This matches: psbt.sighash_taproot(0, &mut cache, None) in blind-vault
    let prevouts_slice: Vec<&TxOut> = prevouts.iter().collect();
    let prevouts = Prevouts::All(&prevouts_slice);

    let mut sighash_cache = SighashCache::new(&tx);
    let sighash = sighash_cache
        .taproot_key_spend_signature_hash(0, &prevouts, TapSighashType::Default)
        .expect("Failed to compute taproot sighash");

    // The sighash is the message that will be signed
    let message = sighash.as_byte_array();

    // Compute message commitment: SHA256(sighash || message_salt)
    let mut msg_hasher = Sha256::new();
    msg_hasher.update(&message);
    msg_hasher.update(&message_salt);
    let message_commitment: [u8; 32] = msg_hasher.finalize().into();

    // Commit both commitments as a single struct
    let commitments = Commitments {
        timelock_commitment,
        message_commitment,
    };
    env::commit(&commitments);
}
