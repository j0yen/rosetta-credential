//! AC7: unsigned credential (no proof) returns an error from verify_credential
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac7_unsigned_credential_returns_error() {
    let _dir = setup_test_key_dir();
    let sk = test_signing_key();
    let key_id = test_key_id();

    let verdict_input: rosetta_credential::vc::VerdictInput = serde_json::from_value(
        simple_verdict_json("allow")
    ).unwrap();

    let mut vc = rosetta_credential::vc::issue_credential(&verdict_input, &sk, &key_id, None).unwrap();
    vc.proof = None;

    let result = rosetta_credential::vc::verify_credential(&vc);
    assert!(result.is_err(), "verify_credential on unsigned VC should return Err");
    let err_str = format!("{:#}", result.unwrap_err());
    assert!(err_str.contains("unsigned") || err_str.contains("no proof"), "error should mention missing proof: {}", err_str);
}
