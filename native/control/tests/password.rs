use invid_control::password::verify;
use std::process::Command;
use zeroize::Zeroizing;

#[tokio::test]
async fn matches_legacy_server_and_panel_checks() {
    let output = Command::new("node")
        .arg("tests/password.mjs")
        .output()
        .unwrap();
    assert!(output.status.success());
    let cases: Vec<(String, String, bool)> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cases.len(), 6);
    for (password, stored, expected) in cases {
        assert_eq!(
            verify(Zeroizing::new(password), &stored).await,
            Ok(expected)
        );
    }
}
