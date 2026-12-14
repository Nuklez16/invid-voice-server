//! Role and channel resolution for schema 11. These grants alone do not
//! authorise a session, device, subscription or media packet.
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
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
    #[serde(rename = "role.manage")]
    ManageRoles,
    #[serde(rename = "server.manage")]
    ManageServer,
}

#[derive(Default, Clone, Copy)]
pub struct Grants(u32);
impl Grants {
    pub fn contains(self, key: Permission) -> bool {
        self.0 & (1 << key as u32) != 0
    }
    fn from_keys(keys: &[Permission]) -> Self {
        Self(keys.iter().fold(0, |bits, k| bits | (1 << *k as u32)))
    }
}

const CHANNEL_MASK: u32 = (1 << Permission::ManageChannels as u32) - 1;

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
    pub fn highest(&self) -> u32 {
        self.highest
    }
    pub fn server(&self) -> Grants {
        self.server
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
    let mut stmt = tx.prepare("SELECT id, kind, parent_id FROM channels")?;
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
    let mut stmt = tx.prepare("SELECT channel_id, target, allow, deny FROM channel_overrides")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        overrides.push(Override {
            channel_id: row.get(0)?,
            target: row.get(1)?,
            allow: serde_json::from_str(row.get_ref(2)?.as_str()?)?,
            deny: serde_json::from_str(row.get_ref(3)?.as_str()?)?,
        });
    }
    Access::new(&roles, held, &overrides, channels, parents)
        .map_err(|_| "invalid stored permission policy".into())
}
