//! Verifiable Credential types, issuance, canonicalization, signing, and verification.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The W3C Verifiable Credential JSON-LD document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiableCredential {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    #[serde(rename = "type")]
    pub types: Vec<String>,
    pub issuer: String,
    #[serde(rename = "validFrom")]
    pub valid_from: String,
    #[serde(rename = "credentialSubject")]
    pub credential_subject: CredentialSubject,
    pub proof: Option<Proof>,
}

/// The credential subject containing the verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSubject {
    pub action: String,
    pub verdict: String,
    #[serde(rename = "rulesFired")]
    pub rules_fired: Vec<String>,
    pub provenance: serde_json::Value,
}

/// The Data Integrity proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proof {
    #[serde(rename = "type")]
    pub proof_type: String,
    pub cryptosuite: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    pub created: String,
    #[serde(rename = "canonicalizationMethod")]
    pub canonicalization_method: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

/// Input verdict JSON (from --verdict file)
#[derive(Debug, Clone, Deserialize)]
pub struct VerdictInput {
    pub verdict: String,
    pub action: Option<String>,
    #[serde(rename = "rulesFired")]
    pub rules_fired: Option<Vec<String>>,
}

/// Issue a signed VerifiableCredential from a verdict input.
pub fn issue_credential(
    verdict: &VerdictInput,
    signing_key: &SigningKey,
    key_id: &str,
    prov_json: Option<serde_json::Value>,
) -> Result<VerifiableCredential> {
    let now = Utc::now().to_rfc3339();
    let vk = signing_key.verifying_key();

    let action = verdict
        .action
        .clone()
        .unwrap_or_else(|| format!("urn:wintermute:action:{}", uuid_v4_like(&now)));

    let provenance = prov_json.unwrap_or_else(|| {
        serde_json::json!({
            "@type": "prov:Bundle",
            "generated": now.clone(),
            "activity": "urn:wintermute:rosetta:issue"
        })
    });

    let credential_subject = CredentialSubject {
        action,
        verdict: verdict.verdict.clone(),
        rules_fired: verdict.rules_fired.clone().unwrap_or_default(),
        provenance,
    };

    let mut vc = VerifiableCredential {
        context: vec![
            "https://www.w3.org/ns/credentials/v2".to_string(),
            "urn:wintermute:rosetta:v1".to_string(),
        ],
        types: vec![
            "VerifiableCredential".to_string(),
            "EthicalClearanceCredential".to_string(),
        ],
        issuer: key_id.to_string(),
        valid_from: now.clone(),
        credential_subject,
        proof: None,
    };

    // Validate the verifying key matches key_id
    let expected_id = crate::key::key_id_from_vk(&vk);
    if expected_id != key_id {
        anyhow::bail!("key_id mismatch: {} vs {}", expected_id, key_id);
    }

    // Canonicalize and sign
    let canonical = canonicalize_vc(&vc)?;
    let sig: Signature = signing_key.sign(canonical.as_bytes());
    let proof_value = B64.encode(sig.to_bytes());

    vc.proof = Some(Proof {
        proof_type: "DataIntegrityProof".to_string(),
        cryptosuite: "eddsa-rosetta-v1-sorted-json".to_string(),
        verification_method: key_id.to_string(),
        created: now,
        canonicalization_method: "rosetta-v1-sorted-json".to_string(),
        proof_value,
    });

    Ok(vc)
}

/// Canonicalize a VC for signing: remove proof, sort keys via BTreeMap, serialize to JSON.
pub fn canonicalize_vc(vc: &VerifiableCredential) -> Result<String> {
    let mut v: Value = serde_json::to_value(vc)
        .with_context(|| "serialize VC to value")?;

    if let Value::Object(ref mut map) = v {
        map.remove("proof");
    }

    let sorted = sort_value(v);
    serde_json::to_string(&sorted).with_context(|| "serialize canonical VC")
}

/// Recursively sort JSON object keys via BTreeMap.
fn sort_value(v: Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, sort_value(v)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_value).collect()),
        other => other,
    }
}

/// Verify a VC's proof. Returns Ok(true) if valid, Ok(false) if invalid sig.
pub fn verify_credential(vc: &VerifiableCredential) -> Result<bool> {
    let proof = vc.proof.as_ref().ok_or_else(|| {
        anyhow::anyhow!("unsigned credential: no proof field present")
    })?;

    let sig_bytes = B64.decode(&proof.proof_value)
        .with_context(|| "invalid base64 in proof.proofValue")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);

    let fp = proof
        .verification_method
        .strip_prefix("urn:wintermute:signet:")
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported verificationMethod: {}",
                proof.verification_method
            )
        })?;

    let vk = load_verifying_key_for_fp(fp)?;
    let canonical = canonicalize_vc(vc)?;

    Ok(vk.verify(canonical.as_bytes(), &sig).is_ok())
}

/// Load verifying key for a given fingerprint.
fn load_verifying_key_for_fp(fp: &str) -> Result<VerifyingKey> {
    let pub_path = crate::key::key_dir().join("signing.pub");
    if pub_path.exists() {
        let vk = crate::key::load_verifying_key_from(&pub_path)?;
        let actual_fp = crate::key::pubkey_fingerprint(&vk);
        if actual_fp == fp {
            return Ok(vk);
        }
        anyhow::bail!(
            "fingerprint mismatch: credential uses {} but local key is {}",
            fp,
            actual_fp
        );
    }

    let sk_path = crate::key::key_dir().join("signing.key");
    if sk_path.exists() {
        let sk = crate::key::load_signing_key_from(&sk_path)?;
        let vk = sk.verifying_key();
        let actual_fp = crate::key::pubkey_fingerprint(&vk);
        if actual_fp == fp {
            return Ok(vk);
        }
    }

    anyhow::bail!(
        "cannot find public key for fingerprint {}; no key files in {}",
        fp,
        crate::key::key_dir().display()
    )
}

/// Simple UUID-like string from timestamp for action URNs
fn uuid_v4_like(ts: &str) -> String {
    let hash = blake3::hash(ts.as_bytes());
    hex::encode(&hash.as_bytes()[..8])
}

/// Verify a VC using an explicit VerifyingKey (for testing)
pub fn verify_credential_with_key(vc: &VerifiableCredential, vk: &VerifyingKey) -> Result<bool> {
    let proof = vc.proof.as_ref().ok_or_else(|| {
        anyhow::anyhow!("unsigned credential: no proof field present")
    })?;

    let sig_bytes = B64.decode(&proof.proof_value)
        .with_context(|| "invalid base64 in proof.proofValue")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(&sig_arr);

    let canonical = canonicalize_vc(vc)?;
    Ok(vk.verify(canonical.as_bytes(), &sig).is_ok())
}
