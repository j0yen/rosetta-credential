#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod key;
pub mod vc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "rosetta-credential", about = "W3C VC issuer/verifier for ousia-guard verdicts")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Issue a signed Verifiable Credential from a verdict JSON file
    Issue {
        /// Path to verdict JSON file
        #[arg(long)]
        verdict: PathBuf,
        /// Optional PROV-O provenance JSON file
        #[arg(long)]
        prov: Option<PathBuf>,
    },
    /// Verify a Verifiable Credential's signature
    Verify {
        /// Path to VC JSON-LD file
        #[arg(long)]
        credential: PathBuf,
    },
    /// Inspect a Verifiable Credential's metadata without verifying
    Inspect {
        /// Path to VC JSON-LD file
        #[arg(long)]
        credential: PathBuf,
    },
}

pub fn run_main() {
    if let Err(e) = run() {
        eprintln!("error: {:#}", e);
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Issue { verdict, prov } => cmd_issue(&verdict, prov.as_deref()),
        Commands::Verify { credential } => cmd_verify(&credential),
        Commands::Inspect { credential } => cmd_inspect(&credential),
    }
}

fn cmd_issue(verdict_path: &std::path::Path, prov_path: Option<&std::path::Path>) -> Result<()> {
    let verdict_json = std::fs::read_to_string(verdict_path)
        .with_context(|| format!("read verdict file {}", verdict_path.display()))?;
    let verdict: vc::VerdictInput = serde_json::from_str(&verdict_json)
        .with_context(|| "parse verdict JSON")?;

    let prov_value = prov_path
        .map(|p| -> Result<serde_json::Value> {
            let s = std::fs::read_to_string(p)
                .with_context(|| format!("read prov file {}", p.display()))?;
            serde_json::from_str(&s).with_context(|| "parse prov JSON")
        })
        .transpose()?;

    let (signing_key, key_id) = key::load_key_and_id()?;
    let credential = vc::issue_credential(&verdict, &signing_key, &key_id, prov_value)?;

    let output = serde_json::to_string_pretty(&credential)
        .with_context(|| "serialize VC to JSON")?;
    println!("{}", output);
    Ok(())
}

fn cmd_verify(credential_path: &std::path::Path) -> Result<()> {
    let json = std::fs::read_to_string(credential_path)
        .with_context(|| format!("read credential file {}", credential_path.display()))?;
    let credential: vc::VerifiableCredential = serde_json::from_str(&json)
        .with_context(|| "parse credential JSON")?;

    if credential.proof.is_none() {
        eprintln!("error: unsigned credential: no proof field present");
        std::process::exit(1);
    }

    match vc::verify_credential(&credential) {
        Ok(true) => {
            let proof = credential.proof.as_ref().ok_or_else(|| anyhow::anyhow!("no proof"))?;
            println!("✓ signature valid");
            println!("  issuer:             {}", credential.issuer);
            println!("  verificationMethod: {}", proof.verification_method);
            Ok(())
        }
        Ok(false) => {
            eprintln!("✗ signature mismatch: credential has been tampered with");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("✗ verification error: {:#}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_inspect(credential_path: &std::path::Path) -> Result<()> {
    let json = std::fs::read_to_string(credential_path)
        .with_context(|| format!("read credential file {}", credential_path.display()))?;
    let credential: vc::VerifiableCredential = serde_json::from_str(&json)
        .with_context(|| "parse credential JSON")?;

    println!("=== credentialSubject ===");
    println!("  action:     {}", credential.credential_subject.action);
    println!("  verdict:    {}", credential.credential_subject.verdict);
    println!(
        "  rulesFired: {:?}",
        credential.credential_subject.rules_fired
    );
    let prov_str = serde_json::to_string(&credential.credential_subject.provenance)
        .unwrap_or_else(|_| "(unparseable)".to_string());
    println!("  provenance: {}", prov_str);

    println!("\n=== Proof Metadata ===");
    match &credential.proof {
        Some(proof) => {
            println!("  type:                  {}", proof.proof_type);
            println!("  cryptosuite:           {}", proof.cryptosuite);
            println!("  verificationMethod:    {}", proof.verification_method);
            println!("  created:               {}", proof.created);
            println!("  canonicalizationMethod:{}", proof.canonicalization_method);
            println!("  (proofValue not shown)");
        }
        None => {
            println!("  (no proof present — unsigned credential)");
        }
    }

    Ok(())
}
