use risc0_zkvm::guest::env;
use k256::PublicKey;
use musig2::{
    AggNonce, KeyAggContext, PubNonce, compute_challenge_hash_tweak,
};
use musig2::secp::{G, MaybePoint, MaybeScalar, Point, Scalar};
use bitcoin::{Transaction, BlockHash, XOnlyPublicKey, Address};
use std::str::FromStr;
use hex::ToHex;

fn main() {
    // TODO: Implement your guest code here

    // read the input
    let tx: Transaction = env::read();
    let address: String = env::read();
    let addr = Address::from_str(&address).unwrap().assume_checked();
    assert_eq!(tx.output[0].script_pubkey, addr.script_pubkey());

    env::commit(&address);
}