//! AC5: proof.proofValue is valid base64 (standard, with padding)
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

#[test]
fn ac5_proof_value_is_valid_base64() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("allow")
    ).unwrap();

    let vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();

    let proof = vc.proof.unwrap();
    let decoded = B64.decode(&proof.proof_value).unwrap();
    // Ed25519 signature is 64 bytes
    assert_eq!(decoded.len(), 64, "proof_value must decode to 64 bytes (Ed25519 signature)");
}
