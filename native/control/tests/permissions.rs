use invid_control::permissions::{Access, InvalidPolicy, Override, Permission, Role};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
struct Case {
    key: Permission,
    roles: Vec<Role>,
    held: Vec<String>,
    overrides: Vec<Override>,
    highest: u32,
    server: bool,
    channel: bool,
}

#[test]
fn matches_legacy_access() {
    let output = Command::new("node")
        .arg("tests/oracle.mjs")
        .output()
        .expect("Node 24 for 0.5.4 fixtures");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines = String::from_utf8(output.stdout).unwrap();
    assert_eq!(lines.lines().count(), (11 * 64 + 8) * 2 * 3);
    for line in lines.lines() {
        let c: Case = serde_json::from_str(line).unwrap();
        let mut a = Access::new(
            &c.roles,
            &c.held,
            &c.overrides,
            ["base".into()].into(),
            [("child".into(), "base".into())].into(),
        )
        .unwrap();
        assert_eq!(a.highest(), c.highest);
        assert_eq!(a.server().contains(c.key), c.server, "{line}");
        for id in ["child", "base", "child"] {
            assert_eq!(a.channel(id).unwrap().contains(c.key), c.channel, "{line}");
        }
        assert!(a.channel("unknown").is_none());
    }
}

#[test]
fn malformed_grants_never_become_admin() {
    for name in ["*", "new.permission"] {
        let roles = serde_json::from_value::<Vec<Role>>(
            serde_json::json!([{"id":"everyone","position":0,"permissions":[name]}]),
        )
        .unwrap();
        assert!(matches!(
            Access::new(&roles, &[], &[], Default::default(), Default::default()),
            Err(InvalidPolicy::Permission)
        ));
    }
}

#[test]
fn legacy_names_only_in_roles() {
    let roles: Vec<Role> = serde_json::from_str(
        r#"[{"id":"everyone","position":0,"permissions":["role.grant","file.manage"]}]"#,
    )
    .unwrap();
    let a = Access::new(&roles, &[], &[], Default::default(), Default::default()).unwrap();
    assert!(a.server().contains(Permission::ManageRoles));
    assert!(a.server().contains(Permission::ManageText));
    assert!(
        serde_json::from_str::<Override>(
            r#"{"channelId":"base","target":"everyone","allow":["file.manage"],"deny":[]}"#
        )
        .is_err()
    );
    let bad: Override = serde_json::from_str(
        r#"{"channelId":"base","target":"everyone","allow":["role.manage"],"deny":[]}"#,
    )
    .unwrap();
    assert!(matches!(
        Access::new(
            &roles,
            &[],
            &[bad],
            ["base".into()].into(),
            Default::default()
        ),
        Err(InvalidPolicy::Override)
    ));
}
