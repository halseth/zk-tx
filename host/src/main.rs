use bitcoin::consensus::deserialize;
use bitcoin::Transaction;
use clap::{Parser, Subcommand};
use hex;
use methods::{NSEQUENCE_ELF, NSEQUENCE_ID, ADDRESS_ELF, ADDRESS_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, ProverOpts, Receipt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "zk-tx")]
#[command(about = "Generic ZK transaction proving tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate a ZK proof for a transaction property
    Prove {
        /// Proof type to generate (nsequence, address, nlocktime, etc.)
        proof_type: String,

        /// Path to config JSON file
        #[arg(long)]
        config: PathBuf,

        /// Path to output proof JSON file
        #[arg(long)]
        output: PathBuf,

        /// Proof generation mode (fast, succinct, groth16, composite)
        #[arg(long, default_value = "fast")]
        proof_kind: String,
    },
    /// Verify a ZK proof
    Verify {
        /// Proof type to verify (nsequence, address, nlocktime, etc.)
        proof_type: String,

        /// Path to proof JSON file
        #[arg(long)]
        proof: PathBuf,
    },
}

// Proof-specific config structures
#[derive(Deserialize, Serialize, Debug, Clone)]
struct NSequenceConfig {
    pub tx_hex: String,
    pub salt: String,     // Hex-encoded 32-byte salt
    pub nsequence: u32,   // nSequence value to verify
}

#[derive(Deserialize, Serialize, Debug, Clone)]
struct AddressConfig {
    pub tx_hex: String,
    pub address: String,  // Bitcoin address to verify
}

// Output structures
#[derive(Deserialize, Serialize, Debug)]
struct ProofOutput {
    pub proof_type: String,
    pub receipt_hex: String,
    pub journal: Value,
}

#[derive(Deserialize, Serialize, Debug)]
struct VerifyOutput {
    pub verified: bool,
    pub proof_type: String,
    pub image_id: String,
    pub journal: Value,
}

fn main() {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Prove {
            proof_type,
            config,
            output,
            proof_kind,
        } => {
            if let Err(e) = prove_command(&proof_type, &config, &output, &proof_kind) {
                eprintln!("Error generating proof: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Verify { proof_type, proof } => {
            if let Err(e) = verify_command(&proof_type, &proof) {
                eprintln!("Error verifying proof: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn prove_command(
    proof_type: &str,
    config_path: &PathBuf,
    output_path: &PathBuf,
    proof_kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match proof_type {
        "nsequence" => prove_nsequence(config_path, output_path, proof_kind),
        "address" => prove_address(config_path, output_path, proof_kind),
        _ => Err(format!("Unknown proof type: {}", proof_type).into()),
    }
}

fn prove_nsequence(
    config_path: &PathBuf,
    output_path: &PathBuf,
    proof_kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Load config
    let config_json = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read config file: {}", e))?;
    let config: NSequenceConfig = serde_json::from_str(&config_json)
        .map_err(|e| format!("Failed to parse config JSON: {}", e))?;

    // Parse transaction
    let tx_bytes = hex::decode(&config.tx_hex)
        .map_err(|e| format!("Failed to decode tx_hex: {}", e))?;
    let tx: Transaction = deserialize(&tx_bytes)
        .map_err(|e| format!("Failed to deserialize transaction: {}", e))?;

    // Parse and validate salt
    let salt_bytes = hex::decode(&config.salt)?;
    if salt_bytes.len() != 32 {
        return Err("Salt must be 32 bytes".into());
    }
    let salt: [u8; 32] = salt_bytes.try_into().unwrap();

    // Build executor environment
    let env = ExecutorEnv::builder()
        .write(&tx)?
        .write(&salt)?
        .write(&config.nsequence)?
        .build()?;

    // Select proof options
    let proof_opts = match proof_kind {
        "fast" => ProverOpts::fast(),
        "succinct" => ProverOpts::succinct(),
        "groth16" => ProverOpts::groth16(),
        "composite" => ProverOpts::composite(),
        _ => ProverOpts::default(),
    };

    println!("Generating proof (mode: {})...", proof_kind);

    // Generate proof
    let prover = default_prover();
    let prove_info = prover.prove_with_opts(env, NSEQUENCE_ELF, &proof_opts)
        .map_err(|e| format!("Prover error: {:?}", e))?;
    let receipt = prove_info.receipt;

    // Decode journal
    let timelock_commitment: [u8; 32] = receipt.journal.decode()?;

    // Create output
    let proof_output = ProofOutput {
        proof_type: "nsequence".to_string(),
        receipt_hex: hex::encode(bincode::serialize(&receipt)?),
        journal: serde_json::json!({
            "timelock_commitment": hex::encode(timelock_commitment)
        }),
    };

    // Write output
    fs::write(output_path, serde_json::to_string_pretty(&proof_output)?)?;

    println!("✓ Proof generated successfully");
    println!("  Output: {}", output_path.display());
    println!("  Timelock commitment: {}", hex::encode(timelock_commitment));

    Ok(())
}

fn verify_command(
    proof_type: &str,
    proof_path: &PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    // Load proof
    let proof_json = fs::read_to_string(proof_path)?;
    let proof_output: ProofOutput = serde_json::from_str(&proof_json)?;

    // Verify proof type matches
    if proof_output.proof_type != proof_type {
        return Err(format!(
            "Proof type mismatch: expected {}, got {}",
            proof_type, proof_output.proof_type
        )
        .into());
    }

    match proof_type {
        "nsequence" => verify_nsequence(&proof_output),
        "address" => verify_address(&proof_output),
        _ => Err(format!("Unknown proof type: {}", proof_type).into()),
    }
}

fn verify_nsequence(proof_output: &ProofOutput) -> Result<(), Box<dyn std::error::Error>> {
    // Decode receipt
    let receipt_bytes = hex::decode(&proof_output.receipt_hex)?;
    let receipt: Receipt = bincode::deserialize(&receipt_bytes)?;

    // Verify the proof
    receipt.verify(NSEQUENCE_ID)?;

    // Decode journal
    let timelock_commitment: [u8; 32] = receipt.journal.decode()?;

    // Create verification output
    let verify_output = VerifyOutput {
        verified: true,
        proof_type: "nsequence".to_string(),
        image_id: format!("{:?}", NSEQUENCE_ID),
        journal: serde_json::json!({
            "timelock_commitment": hex::encode(timelock_commitment)
        }),
    };

    // Output verification result
    println!("{}", serde_json::to_string_pretty(&verify_output)?);

    Ok(())
}

fn prove_address(
    config_path: &PathBuf,
    output_path: &PathBuf,
    proof_kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Load config
    let config_json = fs::read_to_string(config_path)
        .map_err(|e| format!("Failed to read config file: {}", e))?;
    let config: AddressConfig = serde_json::from_str(&config_json)
        .map_err(|e| format!("Failed to parse config JSON: {}", e))?;

    // Parse transaction
    let tx_bytes = hex::decode(&config.tx_hex)
        .map_err(|e| format!("Failed to decode tx_hex: {}", e))?;
    let tx: Transaction = deserialize(&tx_bytes)
        .map_err(|e| format!("Failed to deserialize transaction: {}", e))?;

    // Build executor environment
    let env = ExecutorEnv::builder()
        .write(&tx)?
        .write(&config.address)?
        .build()?;

    // Select proof options
    let proof_opts = match proof_kind {
        "fast" => ProverOpts::fast(),
        "succinct" => ProverOpts::succinct(),
        "groth16" => ProverOpts::groth16(),
        "composite" => ProverOpts::composite(),
        _ => ProverOpts::default(),
    };

    println!("Generating proof (mode: {})...", proof_kind);

    // Generate proof
    let prover = default_prover();
    let prove_info = prover.prove_with_opts(env, ADDRESS_ELF, &proof_opts)
        .map_err(|e| format!("Prover error: {:?}", e))?;
    let receipt = prove_info.receipt;

    // Decode journal
    let address: String = receipt.journal.decode()?;

    // Create output
    let proof_output = ProofOutput {
        proof_type: "address".to_string(),
        receipt_hex: hex::encode(bincode::serialize(&receipt)?),
        journal: serde_json::json!({
            "address": address
        }),
    };

    // Write output
    fs::write(output_path, serde_json::to_string_pretty(&proof_output)?)?;

    println!("✓ Proof generated successfully");
    println!("  Output: {}", output_path.display());
    println!("  Address: {}", address);

    Ok(())
}

fn verify_address(proof_output: &ProofOutput) -> Result<(), Box<dyn std::error::Error>> {
    // Decode receipt
    let receipt_bytes = hex::decode(&proof_output.receipt_hex)?;
    let receipt: Receipt = bincode::deserialize(&receipt_bytes)?;

    // Verify the proof
    receipt.verify(ADDRESS_ID)?;

    // Decode journal
    let address: String = receipt.journal.decode()?;

    // Create verification output
    let verify_output = VerifyOutput {
        verified: true,
        proof_type: "address".to_string(),
        image_id: format!("{:?}", ADDRESS_ID),
        journal: serde_json::json!({
            "address": address
        }),
    };

    // Output verification result
    println!("{}", serde_json::to_string_pretty(&verify_output)?);

    Ok(())
}
