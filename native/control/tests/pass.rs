use invid_control::pass::{Keys, Passes, Refusal};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Fixture {
    keys: String,
    valid: String,
    another: String,
    later: String,
    invalid: Vec<String>,
}

#[test]
fn protocol_two_pass_lifecycle() {
    let output = Command::new("node").arg("tests/pass.mjs").output().unwrap();
    assert!(output.status.success());
    let f: Fixture = serde_json::from_slice(&output.stdout).unwrap();
    let keys = Keys::from_jwks(f.keys.as_bytes()).unwrap();
    let mut verifier = Passes::new("srv_test".to_owned(), 1);
    for invalid in &f.invalid {
        assert!(verifier.consume(invalid, &keys, 1_000_000).is_err());
    }
    assert!(
        verifier
            .consume(&"x".repeat(4097), &keys, 1_000_000)
            .is_err()
    );
    let user = verifier.consume(&f.valid, &keys, 1_000_000).unwrap();
    assert_eq!(user.id, 7);
    assert_eq!(user.username, "Ana");
    assert!(user.avatar.is_none());
    let keys = Keys::from_jwks(f.keys.as_bytes()).unwrap();
    assert!(matches!(
        verifier.consume(&f.another, &keys, 1_090_000),
        Err(Refusal::Busy)
    ));
    assert!(matches!(
        verifier.consume(&f.valid, &keys, 1_090_000),
        Err(Refusal::Replay)
    ));
    assert!(matches!(
        verifier.consume(&f.valid, &keys, 1_090_001),
        Err(Refusal::Expired)
    ));
    assert!(verifier.consume(&f.later, &keys, 1_091_000).is_ok());
    assert!(matches!(
        verifier.consume(&f.valid, &keys, 1_000_000),
        Err(Refusal::Expired)
    ));
}
