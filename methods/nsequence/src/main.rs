use risc0_zkvm::guest::env;
use bitcoin::Transaction;
use sha2::{Sha256, Digest};

fn main() {
    // Read the input
    let tx: Transaction = env::read();
    let salt: [u8; 32] = env::read();
    let nsequence: u32 = env::read();

    // Verify transaction has exactly one input
    assert_eq!(tx.input.len(), 1, "Transaction must have exactly one input");

    // Verify the input's nSequence matches the committed value
    let input_nsequence = tx.input[0].sequence.to_consensus_u32();
    assert_eq!(
        input_nsequence, nsequence,
        "Input nSequence does not match committed value"
    );

    // Compute timelock commitment: SHA256(salt || nSequence)
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(nsequence.to_le_bytes());
    let timelock_commitment: [u8; 32] = hasher.finalize().into();

    // Commit timelock commitment as public output to the journal
    env::commit(&timelock_commitment);
}
