//! `rosetta-credential` — wrap ousia-guard verdicts as signed W3C Verifiable Credentials.
//!
//! # Usage
//!
//! ```text
//! rosetta-credential issue  --verdict v.json [--prov prov.ttl]  # → signed VC (JSON-LD)
//! rosetta-credential verify --credential vc.jsonld              # check sig + claim → exit 0/1
//! rosetta-credential inspect --credential vc.jsonld             # print subject without verifying
//! ```

use anyhow::Result;
use clap::{Parser, Subcommand};
use sigpipe::reset;

mod credential;
mod signet;

/// W3C Verifiable Credential wrapper for ousia-guard ethical verdicts.
#[derive(Parser)]
#[command(name = "rosetta-credential", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Issue a signed Verifiable Credential from a verdict JSON file.
    Issue {
        /// Path to the verdict JSON file (ousia-guard output).
        #[arg(long)]
        verdict: std::path::PathBuf,

        /// Optional path to PROV-O provenance Turtle file to embed.
        #[arg(long)]
        prov: Option<std::path::PathBuf>,
    },
    /// Verify the signature on a Verifiable Credential. Exits 0 if valid, 1 if not.
    Verify {
        /// Path to the Verifiable Credential JSON-LD file.
        #[arg(long)]
        credential: std::path::PathBuf,
    },
    /// Inspect a credential's subject and proof metadata without verifying the signature.
    Inspect {
        /// Path to the Verifiable Credential JSON-LD file.
        #[arg(long)]
        credential: std::path::PathBuf,
    },
}

fn main() -> Result<()> {
    // SIGPIPE: print! panics on broken pipe without this.
    reset();

    let cli = Cli::parse();

    match cli.command {
        Command::Issue { verdict, prov } => {
            let vc = credential::issue(&verdict, prov.as_deref())?;
            let json = serde_json::to_string_pretty(&vc)?;
            println!("{json}");
        }
        Command::Verify { credential } => {
            let raw = std::fs::read_to_string(&credential)
                .map_err(|e| anyhow::anyhow!("cannot read credential file: {e}"))?;
            match credential::verify(&raw) {
                Ok(key_id) => {
                    println!("✓ Signature valid. Issuer: {key_id}");
                }
                Err(e) => {
                    eprintln!("✗ Verification failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Inspect { credential } => {
            let raw = std::fs::read_to_string(&credential)
                .map_err(|e| anyhow::anyhow!("cannot read credential file: {e}"))?;
            credential::inspect(&raw)?;
        }
    }

    Ok(())
}
