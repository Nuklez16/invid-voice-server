use invid_control::pass::{Keys, Passes, Refusal};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Fixture {
    keys: String,
    valid: String,
    another: String,
    later: String,
    last: String,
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
    // From 2^52 up are the server's own ids; the one below is still an account.
    let last = Passes::new("srv_test".to_owned(), 1).consume(&f.last, &keys, 1_000_000);
    assert_eq!(last.unwrap().id, (1 << 52) - 1);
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

#[tokio::test]
async fn admission_preserves_ordering_and_limits() {
    use invid_control::admission::{Admission, Error, Policy};
    use serde_json::json;
    use std::collections::HashSet;
    #[derive(Deserialize)]
    struct Login {
        keys: String,
        password: String,
        logins: Vec<String>,
    }
    let output = Command::new("node").arg("tests/pass.mjs").output().unwrap();
    assert!(output.status.success());
    let f: Login = serde_json::from_slice(&output.stdout).unwrap();
    let keys = Keys::from_jwks(f.keys.as_bytes()).unwrap();
    let admission = Admission::new(Passes::new("srv_test".to_owned(), 32));
    let peer = "127.0.0.1".parse().unwrap();
    let mapped = "::ffff:127.0.0.1".parse().unwrap();
    let banned = HashSet::from([7]);
    let empty = HashSet::new();
    let policy = || Policy {
        keys: &keys,
        banned: &empty,
        password_record: Some(&f.password),
        relay_available: true,
        invites: None,
        bots: None,
    };
    let body = |index: usize, password: &str| {
        serde_json::to_vec(&json!({
            "deviceId":"AAAAAAAAAAAAAAAAAAAAAA", "pass":f.logins[index],
            "protocol":2,"password":password
        }))
        .unwrap()
    };
    let now = 1_000_000;
    let login = body(0, "sample");
    for (key, bad, expected) in [
        ("protocol", json!(1), Error::Protocol),
        ("deviceId", json!("AAAAAAAAAAAAAAAAAAAAAB"), Error::Invalid),
    ] {
        let mut bad_login: serde_json::Value = serde_json::from_slice(&login).unwrap();
        bad_login[key] = bad;
        assert_eq!(
            admission
                .check(
                    peer,
                    now,
                    policy(),
                    &serde_json::to_vec(&bad_login).unwrap()
                )
                .await
                .err(),
            Some(expected)
        );
    }
    assert_eq!(
        admission
            .check(
                peer,
                now,
                Policy {
                    relay_available: false,
                    ..policy()
                },
                &login
            )
            .await
            .err(),
        Some(Error::Unavailable)
    );
    let checked = admission.check(peer, now, policy(), &login).await.unwrap();
    assert_eq!(checked.identity().id, 7);
    assert_eq!(*checked.device(), [0; 16]);
    assert_eq!(
        admission
            .check(
                peer,
                now,
                Policy {
                    banned: &banned,
                    ..policy()
                },
                &body(1, "")
            )
            .await
            .err(),
        Some(Error::Banned)
    );
    assert_eq!(
        admission
            .check(peer, now, policy(), &body(2, ""))
            .await
            .err(),
        Some(Error::PasswordRequired)
    );
    let wrong = body(3, "incorrect");
    assert_eq!(
        admission.check(peer, now, policy(), &wrong).await.err(),
        Some(Error::WrongPassword)
    );
    for _ in 0..7 {
        assert_eq!(
            admission.check(mapped, now, policy(), &wrong).await.err(),
            Some(Error::Pass(Refusal::Replay))
        );
    }
    let other = "127.0.0.2".parse().unwrap();
    assert_eq!(
        admission
            .check(peer, now, policy(), &body(4, ""))
            .await
            .err(),
        Some(Error::SlowDown)
    );
    assert!(
        admission
            .check(
                other,
                now,
                Policy {
                    password_record: None,
                    ..policy()
                },
                &body(4, "")
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_live_invite_stands_in_for_the_password_only() {
    use invid_control::admission::{Admission, Error, Policy};
    use serde_json::json;
    use std::collections::HashSet;
    #[derive(Deserialize)]
    struct Login {
        keys: String,
        password: String,
        logins: Vec<String>,
    }
    let output = Command::new("node").arg("tests/pass.mjs").output().unwrap();
    assert!(output.status.success());
    let f: Login = serde_json::from_slice(&output.stdout).unwrap();
    let keys = Keys::from_jwks(f.keys.as_bytes()).unwrap();
    let admission = Admission::new(Passes::new("srv_test".to_owned(), 32));
    let peer = "127.0.0.1".parse().unwrap();
    let banned = HashSet::from([7]);
    let empty = HashSet::new();
    let asked = std::sync::Mutex::new(Vec::new());
    let invites = |token: String,
                   user: u64|
     -> std::pin::Pin<Box<dyn Future<Output = Result<bool, Error>> + Send>> {
        asked.lock().unwrap().push((token.clone(), user));
        Box::pin(async move {
            match token.as_str() {
                "live" => Ok(true),
                "busy" => Err(Error::Busy),
                _ => Ok(false),
            }
        })
    };
    let policy = || Policy {
        keys: &keys,
        banned: &empty,
        password_record: Some(&f.password),
        relay_available: true,
        invites: Some(&invites),
        bots: None,
    };
    let body = |index: usize, change: serde_json::Value| {
        let mut body =
            json!({"deviceId":"AAAAAAAAAAAAAAAAAAAAAA","pass":f.logins[index],"protocol":2});
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        serde_json::to_vec(&body).unwrap()
    };
    let now = 1_000_000;
    // Banned first: the invite is not even looked up.
    let refused = admission
        .check(
            peer,
            now,
            Policy {
                banned: &banned,
                ..policy()
            },
            &body(0, json!({"invite":"live"})),
        )
        .await;
    assert_eq!(refused.err(), Some(Error::Banned));
    assert!(asked.lock().unwrap().is_empty());
    // Live: no password is needed, and a wrong one beside it is not read.
    let login = body(1, json!({"invite":"live","password":"incorrect"}));
    let checked = admission.check(peer, now, policy(), &login).await.unwrap();
    assert_eq!(checked.identity().id, 7);
    assert_eq!(*asked.lock().unwrap(), [("live".to_owned(), 7)]);
    // Dead: refused, though the right password came with it.
    let login = body(2, json!({"invite":"dead","password":"sample"}));
    assert_eq!(
        admission.check(peer, now, policy(), &login).await.err(),
        Some(Error::InviteInvalid)
    );
    // A database too busy to ask says so instead.
    let login = body(3, json!({"invite":"busy"}));
    assert_eq!(
        admission.check(peer, now, policy(), &login).await.err(),
        Some(Error::Busy)
    );
    // The dead one counted towards the limit on failures, the busy one did
    // not: six more failures make seven, and the eighth is still heard.
    for _ in 0..6 {
        assert_eq!(
            admission.check(peer, now, policy(), &login).await.err(),
            Some(Error::Pass(Refusal::Replay))
        );
    }
    let last = body(4, json!({"invite":"dead"}));
    assert_eq!(
        admission.check(peer, now, policy(), &last).await.err(),
        Some(Error::InviteInvalid)
    );
    assert_eq!(
        admission.check(peer, now, policy(), &last).await.err(),
        Some(Error::SlowDown)
    );
}
