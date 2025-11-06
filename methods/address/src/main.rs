use risc0_zkvm::guest::env;
use bitcoin::{Transaction, Address};
use std::str::FromStr;

fn main() {
    // Read the input
    let tx: Transaction = env::read();
    let address: String = env::read();

    // Parse and validate the address
    let addr = Address::from_str(&address)
        .expect("Invalid address format")
        .assume_checked();

    // Verify transaction has at least one output
    assert!(!tx.output.is_empty(), "Transaction must have at least one output");

    // Verify the first output's script_pubkey matches the address
    assert_eq!(
        tx.output[0].script_pubkey,
        addr.script_pubkey(),
        "First output script_pubkey does not match address"
    );

    // Commit address as public output to the journal
    env::commit(&address);
}
