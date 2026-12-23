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
    assert_eq!(lines.lines().count(), (16 * 64 + 10) * 2 * 3);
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

#[test]
fn database_snapshot_observes_revocation_and_thread_inheritance() {
    use invid_control::permissions::read_access;
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch(
        r#"
        CREATE TABLE roles(id, position, permissions);
        CREATE TABLE members(id);
        CREATE TABLE member_roles(member_id,role_id);
        CREATE TABLE channels(id,kind,parent_id);
        CREATE TABLE channel_overrides(channel_id,target,allow,deny);
        INSERT INTO members VALUES(1),(2);
        INSERT INTO roles VALUES('everyone',0,'["channel.view"]'),('speaker',1,'["voice.speak"]');
        INSERT INTO member_roles VALUES(1,'speaker');
        INSERT INTO channels VALUES('room','text',NULL),('thread','thread','room');
        INSERT INTO channel_overrides VALUES('room','everyone','[]','["channel.view"]'),
                                            ('room','speaker','["channel.view"]','[]');
    "#,
    )
    .unwrap();
    {
        let tx = db.transaction().unwrap();
        assert!(read_access(&tx, 3).is_err());
        let mut a = read_access(&tx, 1).unwrap();
        assert!(a.channel("thread").unwrap().contains(Permission::View));
        assert!(a.server().contains(Permission::Speak));
        assert!(
            !read_access(&tx, 2)
                .unwrap()
                .channel("thread")
                .unwrap()
                .contains(Permission::View)
        );
    }
    db.execute("DELETE FROM member_roles", []).unwrap();
    {
        let tx = db.transaction().unwrap();
        let mut a = read_access(&tx, 1).unwrap();
        assert!(!a.server().contains(Permission::Speak));
        assert!(!a.channel("thread").unwrap().contains(Permission::View));
    }
    db.execute("UPDATE channel_overrides SET allow='invalid'", [])
        .unwrap();
    assert!(read_access(&db.transaction().unwrap(), 1).is_err());
}
