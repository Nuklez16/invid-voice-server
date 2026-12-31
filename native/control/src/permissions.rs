//! Role and channel resolution for schema 11. These grants alone do not
//! authorise a session, device, subscription or media packet.
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, serde::Serialize, Deserialize, PartialEq, Eq)]
pub enum Permission {
    #[serde(rename = "channel.view")]
    View,
    #[serde(rename = "voice.connect")]
    Connect,
    #[serde(rename = "voice.speak")]
    Speak,
    #[serde(rename = "voice.screenshare")]
    Share,
    #[serde(rename = "text.send")]
    Send,
    #[serde(rename = "text.attach")]
    Attach,
    #[serde(rename = "text.react")]
    React,
    #[serde(rename = "text.mentionEveryone")]
    MentionEveryone,
    #[serde(rename = "text.manage")]
    ManageText,
    #[serde(rename = "text.bypassSlowmode")]
    BypassSlowmode,
    #[serde(rename = "thread.create")]
    CreateThread,
    #[serde(rename = "poll.create")]
    CreatePoll,
    #[serde(rename = "watch.start")]
    StartWatch,
    #[serde(rename = "voice.record")]
    Record,
    #[serde(rename = "voice.priority")]
    Priority,
    #[serde(rename = "voice.whisper")]
    Whisper,
    #[serde(rename = "command.use")]
    UseCommands,
    #[serde(rename = "channel.manage")]
    ManageChannels,
    #[serde(rename = "member.poke")]
    Poke,
    #[serde(rename = "member.kick")]
    Kick,
    #[serde(rename = "member.move")]
    Move,
    #[serde(rename = "member.mute")]
    Mute,
    #[serde(rename = "member.ban")]
    Ban,
    #[serde(rename = "nickname.manage")]
    ManageNicknames,
    #[serde(rename = "invite.create")]
    CreateInvites,
    #[serde(rename = "webhook.manage")]
    ManageWebhooks,
    #[serde(rename = "role.manage")]
    ManageRoles,
    #[serde(rename = "server.manage")]
    ManageServer,
}

#[derive(Default, Clone, Copy)]
pub struct Grants(u32);
impl Grants {
    /// Every permission, as an Admin or the panel holds them.
    pub fn all() -> Self {
        Grants(u32::MAX)
    }
    pub fn contains(self, key: Permission) -> bool {
        self.0 & (1 << key as u32) != 0
    }
    fn from_keys(keys: &[Permission]) -> Self {
        Self(keys.iter().fold(0, |bits, k| bits | (1 << *k as u32)))
    }
}

const CHANNEL_MASK: u32 = (1 << Permission::ManageChannels as u32) - 1;
/// How many permissions there are, and how many of them a channel can set:
/// the channel keys come first, up to `channel.manage`.
pub const PERMISSIONS: usize = Permission::ManageServer as usize + 1;
pub const CHANNEL_PERMISSIONS: usize = Permission::ManageChannels as usize;

/// What no bot can use, so that having it makes one no stronger.
const NOT_FOR_BOTS: &[Permission] = &[
    Permission::Connect,
    Permission::Speak,
    Permission::Share,
    Permission::StartWatch,
    Permission::Record,
    Permission::Priority,
    Permission::Whisper,
    Permission::UseCommands,
    Permission::ManageWebhooks,
];
/// Stand for the Admin role, and for a place in the order of roles, in `Beyond`.
const ADMIN: u32 = 1 << 31;
const RANK: u32 = 1 << 30;

/// What a bot may do that someone else may not.
#[derive(Default)]
pub(crate) struct Beyond {
    /// Whatever the channel.
    rule: u32,
    /// In a channel without permissions of its own, as each is when it's made.
    plain: u32,
    channels: HashMap<String, u32>,
}

impl Beyond {
    pub fn nothing(&self) -> bool {
        self.rule == 0 && self.channels.values().all(|more| *more == 0)
    }

    /// Whether it is anything that it was not `before`.
    pub fn grew(&self, before: &Self) -> bool {
        self.rule & !before.rule != 0
            || (self.channels.iter())
                .any(|(id, more)| more & !before.channels.get(id).unwrap_or(&before.plain) != 0)
    }
}

#[derive(Default, Clone, Copy)]
struct Changes {
    allow: Grants,
    deny: Grants,
}
impl Changes {
    fn merge(&mut self, other: Self) {
        self.allow.0 |= other.allow.0;
        self.deny.0 |= other.deny.0;
    }
    fn apply(self, base: Grants) -> Grants {
        Grants((base.0 & !self.deny.0) | self.allow.0)
    }
}

#[derive(Deserialize)]
pub struct Role {
    id: String,
    position: u32,
    permissions: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Override {
    channel_id: String,
    target: String,
    allow: Vec<Permission>,
    deny: Vec<Permission>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum InvalidPolicy {
    Role,
    Override,
    Permission,
    Parent,
}

/// A member-scoped snapshot. Drop the whole snapshot on a policy, role,
/// membership or thread change. Only known channels can populate the cache.
pub struct Access {
    highest: u32,
    server: Grants,
    admin: bool,
    everyone: HashMap<String, Changes>,
    assigned: HashMap<String, Changes>,
    parents: HashMap<String, String>,
    channels: HashSet<String>,
    cache: HashMap<String, Grants>,
}
impl Access {
    pub fn new(
        roles: &[Role],
        held: &[String],
        overrides: &[Override],
        channels: HashSet<String>,
        parents: HashMap<String, String>,
    ) -> Result<Self, InvalidPolicy> {
        if parents
            .iter()
            .any(|(child, parent)| !channels.contains(parent) || channels.contains(child))
        {
            return Err(InvalidPolicy::Parent);
        }
        let mut result = Self {
            highest: 0,
            server: Grants::default(),
            admin: false,
            everyone: HashMap::new(),
            assigned: HashMap::new(),
            parents,
            channels,
            cache: HashMap::new(),
        };
        let mut ids = HashSet::new();
        let held: HashSet<_> = held.iter().collect();
        for role in roles {
            if role.id.is_empty() || !ids.insert(role.id.as_str()) {
                return Err(InvalidPolicy::Role);
            }
            let assigned = held.contains(&role.id);
            if role.id == "admin" {
                if role.permissions != ["*"] {
                    return Err(InvalidPolicy::Role);
                }
                result.admin = assigned;
                continue;
            }
            let mut grants = Grants::default();
            for name in &role.permissions {
                let current = match name.as_str() {
                    "role.grant" => "role.manage",
                    "file.manage" | "message.moderate" => "text.manage",
                    key => key,
                };
                let key: Permission =
                    serde_json::from_value(serde_json::Value::String(current.to_owned()))
                        .map_err(|_| InvalidPolicy::Permission)?;
                grants.0 |= 1 << key as u32;
            }
            if role.id == "everyone" || assigned {
                result.server.0 |= grants.0;
                if role.id != "everyone" {
                    result.highest = result.highest.max(role.position)
                }
            }
        }
        if !ids.contains("everyone") {
            return Err(InvalidPolicy::Role);
        }
        if result.admin {
            result.server = Grants(u32::MAX);
            result.highest = u32::MAX
        }
        let mut seen = HashSet::new();
        for row in overrides {
            let change = Changes {
                allow: Grants::from_keys(&row.allow),
                deny: Grants::from_keys(&row.deny),
            };
            if (change.allow.0 | change.deny.0) & !CHANNEL_MASK != 0
                || !seen.insert((&row.channel_id, &row.target))
            {
                return Err(InvalidPolicy::Override);
            }
            if row.target == "everyone" {
                result.everyone.insert(row.channel_id.clone(), change);
            } else if ids.contains(row.target.as_str()) && held.contains(&row.target) {
                result
                    .assigned
                    .entry(row.channel_id.clone())
                    .or_default()
                    .merge(change);
            }
        }
        Ok(result)
    }
    /// Server-wide permissions by name, as the application reads them:
    /// `*` alone for an Admin.
    pub fn keys(&self) -> Vec<serde_json::Value> {
        use Permission::*;
        if self.admin {
            return vec!["*".into()];
        }
        [
            View,
            Connect,
            Speak,
            Share,
            Send,
            Attach,
            React,
            MentionEveryone,
            ManageText,
            BypassSlowmode,
            CreateThread,
            CreatePoll,
            StartWatch,
            Record,
            Priority,
            Whisper,
            UseCommands,
            ManageChannels,
            Poke,
            Kick,
            Move,
            Mute,
            Ban,
            ManageNicknames,
            CreateInvites,
            ManageWebhooks,
            ManageRoles,
            ManageServer,
        ]
        .into_iter()
        .filter(|key| self.server.contains(*key))
        .filter_map(|key| serde_json::to_value(key).ok())
        .collect()
    }
    /// Holds every permission and outranks everyone.
    pub fn admin(&self) -> bool {
        self.admin
    }
    pub fn highest(&self) -> u32 {
        self.highest
    }
    pub fn server(&self) -> Grants {
        self.server
    }
    /// What a bot with this access may do that `other` may not, if anything.
    /// Someone who manages channels can let themselves do anything in them, so
    /// they count as holding all of that already.
    pub(crate) fn beyond(&mut self, other: &mut Self) -> Beyond {
        if other.admin {
            return Beyond::default();
        }
        let used = ((1 << PERMISSIONS) - 1) & !Grants::from_keys(NOT_FOR_BOTS).0;
        let manages = other.server.contains(Permission::ManageChannels);
        // Someone who can't see a channel can do nothing in it.
        let seen = |grants: Grants| match grants.contains(Permission::View) {
            true => grants.0 & CHANNEL_MASK,
            false => 0,
        };
        let theirs = |grants: Grants| if manages { CHANNEL_MASK } else { seen(grants) };
        let held = other.server.0 | if manages { CHANNEL_MASK } else { 0 };
        let mut rule = self.server.0 & !held & used;
        if self.admin {
            rule |= ADMIN;
        }
        // The same as decides who may change whom: see `bot::below`.
        if self.highest > 0 && self.highest >= other.highest {
            rule |= RANK;
        }
        let plain = seen(self.server) & !theirs(other.server) & used;
        let ids: Vec<String> = self.channels.iter().cloned().collect();
        let mut channels = HashMap::new();
        for id in ids {
            let mine = seen(self.channel(&id).unwrap_or_default());
            let more = mine & !theirs(other.channel(&id).unwrap_or_default()) & used;
            channels.insert(id, more);
        }
        Beyond {
            rule,
            plain,
            channels,
        }
    }
    pub fn channel(&mut self, id: &str) -> Option<Grants> {
        let base = self.parents.get(id).map_or(id, String::as_str);
        if !self.channels.contains(base) {
            return None;
        }
        if let Some(found) = self.cache.get(base) {
            return Some(*found);
        }
        let mut grants = self.server;
        if !self.admin {
            for layer in [&self.everyone, &self.assigned] {
                if let Some(change) = layer.get(base) {
                    grants = change.apply(grants)
                }
            }
        }
        grants.0 &= CHANNEL_MASK;
        self.cache.insert(base.to_owned(), grants);
        Some(grants)
    }
}

/// Read one consistent set of channel and role rules from a schema 11
/// transaction. Only the database worker should call this. Session checks,
/// device revocation and subscriptions remain separate requirements.
pub fn read_access(
    tx: &rusqlite::Transaction<'_>,
    member_id: i64,
) -> Result<Access, Box<dyn std::error::Error>> {
    if !tx
        .prepare("SELECT 1 FROM members WHERE id=?1")?
        .exists([member_id])?
    {
        return Err("unknown member".into());
    }
    let held = tx
        .prepare("SELECT role_id FROM member_roles WHERE member_id=?1")?
        .query_map([member_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    read_rules(tx, &held)
}

/// Parse every rule during preflight, including rules for currently empty roles.
pub(crate) fn read_rules(
    tx: &rusqlite::Transaction<'_>,
    held: &[String],
) -> Result<Access, Box<dyn std::error::Error>> {
    Policy::load(tx)?.with(held)
}

/// Every role, override and channel, read once to work out what many
/// members may do.
pub(crate) struct Policy {
    roles: Vec<Role>,
    overrides: Vec<Override>,
    channels: HashSet<String>,
    parents: HashMap<String, String>,
    held: HashMap<i64, Vec<String>>,
}

impl Policy {
    pub fn load(tx: &rusqlite::Transaction<'_>) -> Result<Self, Box<dyn std::error::Error>> {
        Self::read(tx, "SELECT id, kind, parent_id FROM channels")
    }

    /// Without the threads, which follow their channels.
    pub fn of_channels(tx: &rusqlite::Transaction<'_>) -> Result<Self, Box<dyn std::error::Error>> {
        Self::read(
            tx,
            "SELECT id, kind, parent_id FROM channels WHERE kind!='thread'",
        )
    }

    fn read(
        tx: &rusqlite::Transaction<'_>,
        places: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut roles = Vec::new();
        let mut stmt = tx.prepare("SELECT id, position, permissions FROM roles")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            roles.push(Role {
                id: row.get(0)?,
                position: row.get(1)?,
                permissions: serde_json::from_str(row.get_ref(2)?.as_str()?)?,
            });
        }
        let mut channels = HashSet::new();
        let mut parents = HashMap::new();
        let mut stmt = tx.prepare(places)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            if id.is_empty() {
                return Err("missing channel id".into());
            }
            match row.get_ref(1)?.as_str()? {
                "voice" | "text" => {
                    channels.insert(id);
                }
                "thread" => {
                    parents.insert(id, row.get(2)?);
                }
                _ => return Err("unknown channel kind".into()),
            }
        }
        let mut overrides = Vec::new();
        let mut stmt =
            tx.prepare("SELECT channel_id, target, allow, deny FROM channel_overrides")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            overrides.push(Override {
                channel_id: row.get(0)?,
                target: row.get(1)?,
                allow: serde_json::from_str(row.get_ref(2)?.as_str()?)?,
                deny: serde_json::from_str(row.get_ref(3)?.as_str()?)?,
            });
        }
        let mut held: HashMap<i64, Vec<String>> = HashMap::new();
        let mut stmt = tx.prepare("SELECT member_id, role_id FROM member_roles")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            held.entry(row.get(0)?).or_default().push(row.get(1)?);
        }
        Ok(Self {
            roles,
            overrides,
            channels,
            parents,
            held,
        })
    }

    fn with(&self, held: &[String]) -> Result<Access, Box<dyn std::error::Error>> {
        Access::new(
            &self.roles,
            held,
            &self.overrides,
            self.channels.clone(),
            self.parents.clone(),
        )
        .map_err(|_| "invalid stored permission policy".into())
    }

    /// What `user` may do, from the roles they hold.
    pub fn access(&self, user: i64) -> Result<Access, Box<dyn std::error::Error>> {
        self.with(self.held.get(&user).map_or(&[], Vec::as_slice))
    }
}

/// Protocol 2 sidebar events for a verified member. Build the entire view
/// from the registration transaction before sending any part of it.
/// What a member may do in each voice channel they can see, and whether
/// they manage channels (which lets them into a full one).
pub(crate) fn voice(
    tx: &rusqlite::Transaction<'_>,
    user: i64,
) -> Result<(HashMap<String, crate::device::Voice>, bool), Box<dyn std::error::Error>> {
    use Permission::*;
    let mut access = read_access(tx, user)?;
    let manage = access.server().contains(ManageChannels);
    // Silencing others is a server permission, the same in every channel.
    let moderate = access.server().contains(Mute);
    let mut rights = HashMap::new();
    let afk = crate::afk::current(tx)?;
    let mut stmt = tx.prepare_cached(
        "SELECT id,bitrate,screenshare,user_limit,name,COALESCE((SELECT value FROM settings WHERE key='channelAudioMode.' || channels.id),'voice'),(SELECT value FROM settings WHERE key='channelPassword.' || channels.id AND value<>'') FROM channels WHERE kind='voice'",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let grants = access.channel(&id).ok_or("missing channel")?;
        if !grants.contains(View) {
            continue;
        }
        // In the AFK channel nobody talks, shares, records or starts watch together.
        let afk = (afk.as_ref())
            .filter(|(afk, _)| *afk == id)
            .map(|(_, minutes)| *minutes);
        let open = afk.is_none();
        rights.insert(
            id,
            crate::device::Voice {
                connect: grants.contains(Connect),
                speak: open && grants.contains(Speak),
                share: open && grants.contains(Share) && r.get::<_, bool>(2)?,
                bitrate: u32::try_from(r.get::<_, i64>(1)?)?.clamp(6000, 510_000),
                audio_mode: r.get(5)?,
                limit: u32::try_from(r.get::<_, i64>(3)?.max(0))?,
                password: r.get(6)?,
                name: r.get(4)?,
                watch: open && grants.contains(StartWatch),
                record: open && grants.contains(Record),
                priority: open && grants.contains(Priority),
                whisper: open && grants.contains(Whisper),
                moderate,
                afk,
            },
        );
    }
    Ok((rights, manage))
}

pub(crate) fn sidebar(
    tx: &rusqlite::Transaction<'_>,
    user: i64,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    use Permission::*;
    use serde_json::{Value, json};
    let mut access = read_access(tx, user)?;
    let mut channels = Vec::new();
    let mut permissions = serde_json::Map::new();
    let mut used = HashSet::new();
    let afk = crate::afk::current(tx)?;
    let mut stmt = tx.prepare_cached("SELECT id,name,kind,topic,position,parent_id,bitrate,screenshare,is_default,slowmode,category_id,description,user_limit,COALESCE((SELECT value FROM settings WHERE key='channelAudioMode.' || channels.id),'voice'),EXISTS(SELECT 1 FROM settings WHERE key='channelPassword.' || channels.id AND value<>'') FROM channels WHERE kind != 'thread' ORDER BY position,created_at")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let grants = access.channel(&id).ok_or("missing channel")?;
        if !grants.contains(View) {
            continue;
        }
        let category: Option<String> = r.get(10)?;
        if let Some(id) = &category {
            used.insert(id.clone());
        }
        let allowed: Vec<_> = [
            View,
            Connect,
            Speak,
            Share,
            Send,
            Attach,
            React,
            MentionEveryone,
            ManageText,
            BypassSlowmode,
            CreateThread,
            CreatePoll,
            StartWatch,
            Record,
            Priority,
            Whisper,
            UseCommands,
        ]
        .into_iter()
        .filter(|p| grants.contains(*p))
        // Nobody talks, shares, records or starts watch together in the AFK channel.
        .filter(|p| {
            !(afk.as_ref().is_some_and(|(afk, _)| *afk == id)
                && matches!(p, Speak | Share | StartWatch | Record | Priority | Whisper))
        })
        .collect();
        permissions.insert(id.clone(), serde_json::to_value(allowed)?);
        let mut channel = json!({
            "id":id,"name":r.get::<_,String>(1)?,"kind":r.get::<_,String>(2)?,
            "topic":r.get::<_,String>(3)?,"position":r.get::<_,i64>(4)?,
            "parentId":r.get::<_,Option<String>>(5)?,"codec":"opus","bitrate":r.get::<_,i64>(6)?,
            "screenshare":r.get::<_,bool>(7)?,"isDefault":r.get::<_,bool>(8)?,
            "slowmode":r.get::<_,i64>(9)?,"categoryId":category,
            "description":r.get::<_,String>(11)?,"userLimit":r.get::<_,i64>(12)?,"audioMode":r.get::<_,String>(13)?,
            "hasPassword":r.get::<_,bool>(14)?
        });
        crate::afk::mark(&mut channel, afk.as_ref());
        channels.push(channel);
    }
    let mut categories = Vec::new();
    let mut stmt=tx.prepare_cached("SELECT id,name,icon,position,image_file IS NOT NULL,image_version FROM categories ORDER BY position,created_at")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        if !access.server().contains(ManageChannels) && !used.contains(&id) {
            continue;
        }
        let image = if r.get::<_, bool>(4)? {
            Value::String(format!(
                "/api/category-icons/{id}?v={}",
                r.get::<_, i64>(5)?
            ))
        } else {
            Value::Null
        };
        categories.push(json!({"id":id,"name":r.get::<_,String>(1)?,"icon":r.get::<_,String>(2)?,"position":r.get::<_,i64>(3)?,"image":image}));
    }
    let events = vec![
        json!({"event":"channels","channels":channels}),
        json!({"event":"categories","categories":categories}),
        json!({"event":"permissions","permissions":permissions}),
    ];
    if serde_json::to_vec(&events)?.len() > 4 * 1024 * 1024 {
        return Err("sidebar too large".into());
    }
    Ok(events)
}

#[test]
fn sidebar_matches_store_and_rechecks_role_changes() {
    use serde_json::{Value, json};
    let fixture = std::process::Command::new("node")
        .args([
            "--input-type=module",
            "-e",
            r#"
      import { Store } from '../../src/store.ts';
      import { seedSidebar } from './tests/sidebar.mjs';
      import { mkdtempSync } from 'node:fs';
      import { tmpdir } from 'node:os';
      import { join } from 'node:path';
      const dir=mkdtempSync(join(tmpdir(),'invid-sidebar-'));
      const store=new Store(join(dir,'fixture.db'));
      store.touchMember(7,'Sam',null);
      const expected=seedSidebar(store);
      expected.channels=expected.channels.map(c => ({...c, audioMode:"voice", hasPassword:false}));
      const all=store.channels().map(c => ({...c, audioMode:"voice", hasPassword:false}));
      const categories=store.categories();
      store.close();
      console.log(JSON.stringify({dir,expected,all,categories}));
    "#,
        ])
        .output()
        .unwrap();
    assert!(
        fixture.status.success(),
        "{}",
        String::from_utf8_lossy(&fixture.stderr)
    );
    let data: Value = serde_json::from_slice(&fixture.stdout).unwrap();
    let dir = std::path::Path::new(data["dir"].as_str().unwrap());
    let mut db = rusqlite::Connection::open(dir.join("fixture.db")).unwrap();
    let tx = db.transaction().unwrap();
    let expected = &data["expected"];
    let normal = vec![
        json!({"event":"channels","channels":expected["channels"]}),
        json!({"event":"categories","categories":expected["categories"]}),
        json!({"event":"permissions","permissions":expected["channelPermissions"]}),
    ];
    assert!(sidebar(&tx, 99).is_err());
    assert_eq!(sidebar(&tx, 7).unwrap(), normal);
    tx.execute("INSERT INTO member_roles(member_id,role_id,granted_by,granted_at) VALUES(7,'admin','test',1)",[]).unwrap();
    let admin = sidebar(&tx, 7).unwrap();
    assert_eq!(admin[0]["channels"], data["all"]);
    assert_eq!(admin[1]["categories"], data["categories"]);
    assert_ne!(admin, normal);
    tx.execute("DELETE FROM member_roles WHERE member_id=7", [])
        .unwrap();
    assert_eq!(sidebar(&tx, 7).unwrap(), normal);
    tx.rollback().unwrap();
    drop(db);
    std::fs::remove_file(dir.join("fixture.db")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
