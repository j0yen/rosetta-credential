//! AC6: canonicalize produces deterministic output (idempotent)
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac6_canonicalize_is_deterministic() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("allow")
    ).unwrap();

    let vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();

    // Canonicalize twice; must be identical
    let c1 = rosetta_credential::vc::canonicalize_vc(&vc).unwrap();
    let c2 = rosetta_credential::vc::canonicalize_vc(&vc).unwrap();
    assert_eq!(c1, c2, "canonicalization must be deterministic");

    // And must not contain 'proof' key
    assert!(!c1.contains("\"proof\""), "canonical form must not contain proof field");
}
