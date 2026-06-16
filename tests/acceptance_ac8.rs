//! AC8: key_dir respects ROSETTA_KEY_PATH env var
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod test_helpers;
use test_helpers::*;

#[test]
fn ac8_key_dir_respects_env_var() {
    let dir = setup_test_key_dir();
    let expected = dir.path().to_path_buf();

    let actual = rosetta_credential::key::key_dir();
    assert_eq!(actual, expected, "key_dir() should return ROSETTA_KEY_PATH");

    // Loading should succeed from the temp dir
    let sk_result = rosetta_credential::key::load_signing_key();
    assert!(sk_result.is_ok(), "load_signing_key() should succeed with valid ROSETTA_KEY_PATH");

    let vk_result = rosetta_credential::key::load_verifying_key();
    assert!(vk_result.is_ok(), "load_verifying_key() should succeed with valid ROSETTA_KEY_PATH");
}
