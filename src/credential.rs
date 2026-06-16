//! W3C Verifiable Credential assembly, canonicalization, signing, and verification.
//!
//! # Canonicalization (v1)
//!
//! Full RDFC-1.0 (RDF Dataset Canonicalization) requires an RDF parser and
//! N-Quads canonicalization algorithm. v1 uses a documented simplification:
//! **stable, sorted-key JSON-LD serialization** — all JSON object keys are
//! sorted lexicographically at every nesting level before signing. The proof
//! records `canonicalizationAlgorithm: "json-ld-sorted-keys-v1"` so a future
//! PRD can upgrade to true RDFC-1.0 without breaking the credential shape.
//!
//! # Upgrade path
//!
//! Replace `canonical_bytes()` with an RDFC-1.0 implementation, update the
//! `canonicalizationAlgorithm` field to `"rdna-2022"`, and bump the credential
//! `@context` to include the Data Integrity vocabulary.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

use crate::signet;

// ── Types ────────────────────────────────────────────────────────────────────

/// A W3C Verifiable Credential (Data Model 2.0, JSON-LD).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiableCredential {
    /// JSON-LD context array.
    #[serde(rename = "@context")]
    pub context: Vec<String>,

    /// Credential type array — must contain "VerifiableCredential".
    #[serde(rename = "type")]
    pub vc_type: Vec<String>,

    /// Issuer URI (urn:wintermute:signet:<key-id>).
    pub issuer: String,

    /// ISO-8601 UTC timestamp of issuance.
    #[serde(rename = "validFrom")]
    pub valid_from: String,

    /// The ethical clearance claim.
    #[serde(rename = "credentialSubject")]
    pub credential_subject: CredentialSubject,

    /// Ed25519 Data Integrity proof (absent until signed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
}

/// The ethical clearance claim embedded in the credential.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSubject {
    /// Action URN (e.g. urn:wo:action:abc).
    pub action: String,

    /// Guard verdict: "allow" or "deny".
    pub verdict: String,

    /// Rules that fired to produce the verdict.
    #[serde(rename = "rulesFired")]
    pub rules_fired: Vec<String>,

    /// Embedded PROV-O provenance graph as JSON-LD.
    pub provenance: serde_json::Value,
}

/// Ed25519 Data Integrity proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proof {
    /// Proof type per W3C Data Integrity.
    #[serde(rename = "type")]
    pub proof_type: String,

    /// Cryptosuite identifier.
    pub cryptosuite: String,

    /// Canonicalization algorithm applied before signing.
    ///
    /// v1 value: `"json-ld-sorted-keys-v1"` (documented simplification;
    /// see module-level doc for upgrade path to RDFC-1.0).
    #[serde(rename = "canonicalizationAlgorithm")]
    pub canonicalization_algorithm: String,

    /// Key identifier URI matching issuer field.
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,

    /// Base64-encoded Ed25519 signature over the canonical credential bytes
    /// (with proof field set to null sentinel).
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

// ── Verdict fixture shape ────────────────────────────────────────────────────

/// Minimal shape we accept from an ousia-guard verdict JSON file.
#[derive(Debug, Deserialize)]
struct VerdictFile {
    /// Action identifier.
    #[serde(default = "default_action")]
    action: String,

    /// Verdict string.
    #[serde(default = "default_verdict")]
    verdict: String,

    /// Rules that fired.
    #[serde(default, rename = "rulesFired")]
    rules_fired: Vec<String>,
}

fn default_action() -> String {
    "urn:wo:action:unknown".to_string()
}

fn default_verdict() -> String {
    "unknown".to_string()
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Issue a signed Verifiable Credential from a verdict file.
///
/// # Errors
///
/// Returns an error if the verdict file cannot be read, the signing key is
/// unavailable, or signing fails.
pub fn issue(verdict_path: &Path, _prov_path: Option<&Path>) -> Result<VerifiableCredential> {
    // Load verdict.
    let verdict_raw = std::fs::read_to_string(verdict_path)
        .with_context(|| format!("cannot read verdict file: {}", verdict_path.display()))?;
    let verdict: VerdictFile = serde_json::from_str(&verdict_raw)
        .context("verdict file is not valid JSON matching VerdictFile shape")?;

    // Get issuer key id.
    let vk = signet::load_verifying_key()?;
    let key_id = signet::key_id_uri(&vk);

    // Build provenance object.
    let provenance = build_provenance(&verdict.verdict, &verdict.rules_fired);

    // Assemble unsigned credential.
    let mut vc = VerifiableCredential {
        context: vec![
            "https://www.w3.org/ns/credentials/v2".to_string(),
            "urn:wintermute:rosetta:v1".to_string(),
        ],
        vc_type: vec![
            "VerifiableCredential".to_string(),
            "EthicalClearanceCredential".to_string(),
        ],
        issuer: key_id.clone(),
        valid_from: utc_now(),
        credential_subject: CredentialSubject {
            action: verdict.action,
            verdict: verdict.verdict,
            rules_fired: verdict.rules_fired,
            provenance,
        },
        proof: None,
    };

    // Canonicalize and sign.
    let canonical = canonical_bytes_unsigned(&vc)?;
    let (sig_b64, _) = signet::sign(&canonical)?;

    vc.proof = Some(Proof {
        proof_type: "DataIntegrityProof".to_string(),
        cryptosuite: "eddsa-rdna-2022".to_string(),
        canonicalization_algorithm: "json-ld-sorted-keys-v1".to_string(),
        verification_method: key_id,
        proof_value: sig_b64,
    });

    Ok(vc)
}

/// Verify the signature on a credential JSON string.
///
/// Returns `Ok(key_id)` if the signature is valid.
///
/// # Errors
///
/// Returns an error if the credential is missing a proof, the proof is
/// malformed, or the signature does not verify.
pub fn verify(raw: &str) -> Result<String> {
    let vc: VerifiableCredential = serde_json::from_str(raw).context("invalid JSON-LD")?;

    let proof = vc
        .proof
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("unsigned credential: no proof field present"))?;

    // Reconstruct the canonical bytes (without proof) and verify.
    let canonical = canonical_bytes_unsigned(&vc)?;
    signet::verify(&proof.verification_method, &proof.proof_value, &canonical)?;

    Ok(proof.verification_method.clone())
}

/// Inspect a credential without verifying the signature.
///
/// Prints subject and proof metadata to stdout.
///
/// # Errors
///
/// Returns an error if the JSON is unparseable.
pub fn inspect(raw: &str) -> Result<()> {
    let vc: VerifiableCredential = serde_json::from_str(raw).context("invalid JSON-LD")?;

    println!("=== credentialSubject ===");
    println!("  action:     {}", vc.credential_subject.action);
    println!("  verdict:    {}", vc.credential_subject.verdict);
    println!("  rulesFired: {:?}", vc.credential_subject.rules_fired);
    println!(
        "  provenance: {}",
        serde_json::to_string(&vc.credential_subject.provenance)
            .unwrap_or_else(|_| "(unprintable)".to_string())
    );

    println!("\n=== proof metadata ===");
    match &vc.proof {
        Some(p) => {
            println!("  type:                    {}", p.proof_type);
            println!("  cryptosuite:             {}", p.cryptosuite);
            println!("  canonicalizationAlgorithm: {}", p.canonicalization_algorithm);
            println!("  verificationMethod:      {}", p.verification_method);
            println!("  proofValue:              {}…", &p.proof_value[..16.min(p.proof_value.len())]);
        }
        None => println!("  (no proof present)"),
    }

    Ok(())
}

// ── Canonicalization ──────────────────────────────────────────────────────────

/// Produce canonical bytes for signing: the credential serialized to JSON with
/// all object keys sorted lexicographically at every nesting level, and the
/// `proof` field set to `null` (sentinel for "not yet signed").
///
/// This is the v1 canonicalization method (`json-ld-sorted-keys-v1`).
fn canonical_bytes_unsigned(vc: &VerifiableCredential) -> Result<Vec<u8>> {
    // Serialize to Value, then sort all keys recursively, then re-serialize.
    let mut v = serde_json::to_value(vc).context("cannot serialize VC to JSON")?;

    // Null out the proof field for the signing payload.
    if let Some(obj) = v.as_object_mut() {
        obj.insert("proof".to_string(), Value::Null);
    }

    let sorted = sort_keys_recursive(v);
    serde_json::to_vec(&sorted).context("cannot re-serialize sorted VC")
}

/// Recursively sort all JSON object keys lexicographically.
fn sort_keys_recursive(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, val)| (k, sort_keys_recursive(val)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_keys_recursive).collect()),
        other => other,
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Build a minimal PROV-O provenance object as JSON-LD.
fn build_provenance(verdict: &str, rules_fired: &[String]) -> serde_json::Value {
    serde_json::json!({
        "@type": "prov:Activity",
        "@context": {
            "prov": "http://www.w3.org/ns/prov#",
            "wo": "urn:wintermute:ontology:"
        },
        "prov:wasAssociatedWith": {
            "@type": "prov:Agent",
            "@id": "urn:wintermute:ousia-guard:v1"
        },
        "wo:verdict": verdict,
        "wo:rulesFired": rules_fired,
        "wo:guardVersion": "v1"
    })
}

/// UTC timestamp in ISO-8601 format.
fn utc_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Format as ISO-8601 — manual implementation to avoid chrono dep.
    let (year, month, day, hour, min, sec) = epoch_to_parts(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Decompose a Unix timestamp (seconds) into (year, month, day, hour, min, sec).
#[allow(clippy::many_single_char_names)]
fn epoch_to_parts(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let sec = secs % 60;
    let min = (secs / 60) % 60;
    let hour = (secs / 3600) % 24;
    let days = secs / 86400;

    // Gregorian calendar calculation.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    (y, m, d, hour, min, sec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;
    use std::io::Write;

    fn write_fixture_verdict(json: &str) -> NamedTempFile {
        let mut f = NamedTempFile::new().expect("tempfile");
        f.write_all(json.as_bytes()).expect("write");
        f
    }

    #[test]
    fn sort_keys_recursive_is_deterministic() {
        let v = serde_json::json!({
            "z": 1,
            "a": { "m": 2, "b": 3 },
            "m": [{ "q": 4, "a": 5 }]
        });
        let sorted = sort_keys_recursive(v.clone());
        let s1 = serde_json::to_string(&sorted).expect("ser");
        let sorted2 = sort_keys_recursive(v);
        let s2 = serde_json::to_string(&sorted2).expect("ser");
        assert_eq!(s1, s2);
    }

    #[test]
    fn utc_now_format() {
        let ts = utc_now();
        // Must be ISO-8601: YYYY-MM-DDTHH:MM:SSZ
        assert_eq!(ts.len(), 20);
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
    }

    #[test]
    fn build_provenance_non_empty() {
        let prov = build_provenance("deny", &["dignity-floor".to_string()]);
        let obj = prov.as_object().expect("object");
        assert!(!obj.is_empty());
        assert!(prov.get("wo:verdict").is_some());
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        // Only runs if inoculate keys are present on this machine.
        if !crate::signet::signing_key_path().exists() {
            return;
        }
        let f = write_fixture_verdict(r#"{"action":"urn:wo:action:test","verdict":"allow","rulesFired":["test-rule"]}"#);
        let vc = issue(f.path(), None).expect("issue");
        let json = serde_json::to_string(&vc).expect("serialize");
        let key_id = verify(&json).expect("verify");
        assert!(key_id.starts_with("urn:wintermute:signet:"), "key_id must be urn: form");
    }

    #[test]
    fn tampered_credential_fails_verify() {
        if !crate::signet::signing_key_path().exists() {
            return;
        }
        let f = write_fixture_verdict(r#"{"action":"urn:wo:action:test","verdict":"deny","rulesFired":["dignity-floor"]}"#);
        let vc = issue(f.path(), None).expect("issue");
        let json = serde_json::to_string(&vc).expect("serialize");

        // Tamper: flip "deny" → "allow"
        let tampered = json.replace(r#""verdict":"deny""#, r#""verdict":"allow""#);
        assert_ne!(json, tampered, "tamper must change the string");

        let result = verify(&tampered);
        assert!(result.is_err(), "tampered credential must fail verify");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("mismatch") || err.contains("tamper") || err.contains("invalid"),
            "error must mention mismatch/tamper/invalid: {err}"
        );
    }

    #[test]
    fn missing_proof_fails_cleanly() {
        let vc_no_proof = serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "urn:wintermute:signet:abc123",
            "validFrom": "2026-06-15T00:00:00Z",
            "credentialSubject": {
                "action": "urn:wo:action:test",
                "verdict": "allow",
                "rulesFired": [],
                "provenance": {}
            }
        });
        let raw = serde_json::to_string(&vc_no_proof).expect("serialize");
        let result = verify(&raw);
        assert!(result.is_err(), "missing proof must fail");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("unsigned credential") || err.contains("proof"),
            "error must mention unsigned credential: {err}"
        );
    }

    #[test]
    fn inspect_exits_ok_with_no_proof() {
        let vc_no_proof = serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"],
            "issuer": "urn:wintermute:signet:abc123",
            "validFrom": "2026-06-15T00:00:00Z",
            "credentialSubject": {
                "action": "urn:wo:action:test",
                "verdict": "allow",
                "rulesFired": [],
                "provenance": {}
            }
        });
        let raw = serde_json::to_string(&vc_no_proof).expect("serialize");
        // inspect must not error on missing proof
        inspect(&raw).expect("inspect must succeed even without proof");
    }
}
