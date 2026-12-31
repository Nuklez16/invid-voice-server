//! Roles, channels and categories: making, changing, ordering and deleting
//! them, with the checks and limits of the 1.0.0 server. Called from
//! `admin::apply`, inside its transaction.
use crate::{
    admin::{Actor, Applied, audit, failed, known, now, overrides_of, strings},
    device::Refused,
    permissions::Permission,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};

const ROLES_MAX: i64 = 250;
const CHANNELS_MAX: i64 = 200;
const CATEGORIES_MAX: i64 = 50;
const MEMBER_REFRESH_OVER: usize = 20;
pub(super) const ICONS: [&str; 16] = [
    "folder",
    "sports_esports",
    "emoji_events",
    "campaign",
    "groups",
    "shield",
    "school",
    "videocam",
    "mic",
    "star",
    "bolt",
    "local_fire_department",
    "military_tech",
    "calendar_month",
    "coffee",
    "lock",
];

/// Extended_Pictographic of Unicode 17.0, as inclusive ranges. Generated
/// from the regular expression the 1.0.0 server uses, so both agree on
/// which joiners belong to an emoji.
#[rustfmt::skip]
const PICTOGRAPHIC: [(u32, u32); 156] = [(0xa9, 0xa9), (0xae, 0xae), (0x203c, 0x203c), (0x2049, 0x2049), (0x2122, 0x2122), (0x2139, 0x2139), (0x2194, 0x2199), (0x21a9, 0x21aa), (0x231a, 0x231b), (0x2328, 0x2328), (0x23cf, 0x23cf), (0x23e9, 0x23f3), (0x23f8, 0x23fa), (0x24c2, 0x24c2), (0x25aa, 0x25ab), (0x25b6, 0x25b6), (0x25c0, 0x25c0), (0x25fb, 0x25fe), (0x2600, 0x2604), (0x260e, 0x260e), (0x2611, 0x2611), (0x2614, 0x2615), (0x2618, 0x2618), (0x261d, 0x261d), (0x2620, 0x2620), (0x2622, 0x2623), (0x2626, 0x2626), (0x262a, 0x262a), (0x262e, 0x262f), (0x2638, 0x263a), (0x2640, 0x2640), (0x2642, 0x2642), (0x2648, 0x2653), (0x265f, 0x2660), (0x2663, 0x2663), (0x2665, 0x2666), (0x2668, 0x2668), (0x267b, 0x267b), (0x267e, 0x267f), (0x2692, 0x2697), (0x2699, 0x2699), (0x269b, 0x269c), (0x26a0, 0x26a1), (0x26a7, 0x26a7), (0x26aa, 0x26ab), (0x26b0, 0x26b1), (0x26bd, 0x26be), (0x26c4, 0x26c5), (0x26c8, 0x26c8), (0x26ce, 0x26cf), (0x26d1, 0x26d1), (0x26d3, 0x26d4), (0x26e9, 0x26ea), (0x26f0, 0x26f5), (0x26f7, 0x26fa), (0x26fd, 0x26fd), (0x2702, 0x2702), (0x2705, 0x2705), (0x2708, 0x270d), (0x270f, 0x270f), (0x2712, 0x2712), (0x2714, 0x2714), (0x2716, 0x2716), (0x271d, 0x271d), (0x2721, 0x2721), (0x2728, 0x2728), (0x2733, 0x2734), (0x2744, 0x2744), (0x2747, 0x2747), (0x274c, 0x274c), (0x274e, 0x274e), (0x2753, 0x2755), (0x2757, 0x2757), (0x2763, 0x2764), (0x2795, 0x2797), (0x27a1, 0x27a1), (0x27b0, 0x27b0), (0x27bf, 0x27bf), (0x2934, 0x2935), (0x2b05, 0x2b07), (0x2b1b, 0x2b1c), (0x2b50, 0x2b50), (0x2b55, 0x2b55), (0x3030, 0x3030), (0x303d, 0x303d), (0x3297, 0x3297), (0x3299, 0x3299), (0x1f004, 0x1f004), (0x1f02c, 0x1f02f), (0x1f094, 0x1f09f), (0x1f0af, 0x1f0b0), (0x1f0c0, 0x1f0c0), (0x1f0cf, 0x1f0d0), (0x1f0f6, 0x1f0ff), (0x1f170, 0x1f171), (0x1f17e, 0x1f17f), (0x1f18e, 0x1f18e), (0x1f191, 0x1f19a), (0x1f1ae, 0x1f1e5), (0x1f201, 0x1f20f), (0x1f21a, 0x1f21a), (0x1f22f, 0x1f22f), (0x1f232, 0x1f23a), (0x1f23c, 0x1f23f), (0x1f249, 0x1f25f), (0x1f266, 0x1f321), (0x1f324, 0x1f393), (0x1f396, 0x1f397), (0x1f399, 0x1f39b), (0x1f39e, 0x1f3f0), (0x1f3f3, 0x1f3f5), (0x1f3f7, 0x1f3fa), (0x1f400, 0x1f4fd), (0x1f4ff, 0x1f53d), (0x1f549, 0x1f54e), (0x1f550, 0x1f567), (0x1f56f, 0x1f570), (0x1f573, 0x1f57a), (0x1f587, 0x1f587), (0x1f58a, 0x1f58d), (0x1f590, 0x1f590), (0x1f595, 0x1f596), (0x1f5a4, 0x1f5a5), (0x1f5a8, 0x1f5a8), (0x1f5b1, 0x1f5b2), (0x1f5bc, 0x1f5bc), (0x1f5c2, 0x1f5c4), (0x1f5d1, 0x1f5d3), (0x1f5dc, 0x1f5de), (0x1f5e1, 0x1f5e1), (0x1f5e3, 0x1f5e3), (0x1f5e8, 0x1f5e8), (0x1f5ef, 0x1f5ef), (0x1f5f3, 0x1f5f3), (0x1f5fa, 0x1f64f), (0x1f680, 0x1f6c5), (0x1f6cb, 0x1f6d2), (0x1f6d5, 0x1f6e5), (0x1f6e9, 0x1f6e9), (0x1f6eb, 0x1f6f0), (0x1f6f3, 0x1f6ff), (0x1f7da, 0x1f7ff), (0x1f80c, 0x1f80f), (0x1f848, 0x1f84f), (0x1f85a, 0x1f85f), (0x1f888, 0x1f88f), (0x1f8ae, 0x1f8af), (0x1f8bc, 0x1f8bf), (0x1f8c2, 0x1f8cf), (0x1f8d9, 0x1f8ff), (0x1f90c, 0x1f93a), (0x1f93c, 0x1f945), (0x1f947, 0x1f9ff), (0x1fa58, 0x1fa5f), (0x1fa6e, 0x1faff), (0x1fc00, 0x1fffd)];

pub(super) fn pictographic(c: char) -> bool {
    let c = c as u32;
    PICTOGRAPHIC
        .binary_search_by(|&(from, to)| {
            if c < from {
                std::cmp::Ordering::Greater
            } else if c > to {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Without the invisible characters that let one name pass for another or
/// turn the text around it. A joiner inside an emoji sequence stays.
fn visible(text: &str) -> String {
    let all: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (at, &c) in all.iter().enumerate() {
        let keep = match c {
            '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}' | '\u{feff}' => false,
            '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' => false,
            '\u{200d}' => {
                let before = at.checked_sub(1).map(|i| all[i]);
                before.is_some_and(|p| {
                    pictographic(p) || ('\u{1f3fb}'..='\u{1f3ff}').contains(&p) || p == '\u{fe0f}'
                }) && all.get(at + 1).is_some_and(|n| pictographic(*n))
            }
            _ => true,
        };
        if keep {
            out.push(c);
        }
    }
    out
}

/// Free text: trimmed, up to `max` UTF-16 units as the applications count.
pub(super) fn text(
    value: Option<&str>,
    max: usize,
    what: &str,
    required: bool,
) -> Result<String, Refused> {
    let space = |c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}';
    let clean: String = (value.unwrap_or("").chars())
        .filter(|c| !matches!(c, '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}'))
        .collect();
    let clean = clean.trim_matches(space);
    if clean.is_empty() && required {
        return Err(("invalid", format!("{what} is needed.")));
    }
    if clean.encode_utf16().count() > max {
        return Err(("invalid", format!("{what} can be up to {max} characters.")));
    }
    Ok(clean.to_owned())
}

/// A name shown on one line: no control characters, line breaks or
/// invisible ones.
pub(super) fn name_text(value: &Value, max: usize, what: &str) -> Result<String, Refused> {
    let plain = value.as_str().map(|s| {
        let s: String = (s.chars())
            .filter(|c| !matches!(c, '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}'))
            .collect();
        visible(&s)
    });
    text(plain.as_deref(), max, what, true)
}

fn topic(value: &Value) -> Result<String, Refused> {
    text(
        value.as_str().map(visible).as_deref(),
        200,
        "A topic",
        false,
    )
}

fn description(value: &Value) -> Result<String, Refused> {
    text(value.as_str(), 2000, "A description", false)
}

/// As JavaScript reads a value in a condition.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

pub(super) fn whole(value: &Value, min: i64, max: i64, what: &str) -> Result<i64, Refused> {
    let found = value.as_i64().or_else(|| {
        (value.as_f64())
            .filter(|n| n.fract() == 0.0 && n.abs() < 9e15)
            .map(|n| n as i64)
    });
    found.filter(|n| (min..=max).contains(n)).ok_or_else(|| {
        (
            "invalid",
            format!("{what} must be a whole number from {min} to {max}."),
        )
    })
}

fn bitrate(value: &Value) -> Result<i64, Refused> {
    let number = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) if s.trim().is_empty() => Some(0.0),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::Null => Some(0.0),
        _ => None,
    };
    number
        .map(f64::round)
        .filter(|n| (16_000.0..=128_000.0).contains(n))
        .map(|n| n as i64)
        .ok_or(("invalid", "Bitrate must be between 16 and 128 kbps.".into()))
}

fn user_limit(value: &Value, kind: &str) -> Result<i64, Refused> {
    let limit = whole(value, 0, 99, "The user limit")?;
    if limit > 0 && kind != "voice" {
        return Err((
            "invalid",
            "Only a voice channel can have a user limit.".into(),
        ));
    }
    Ok(limit)
}

fn colour(value: &Value) -> Result<Option<String>, Refused> {
    match value {
        Value::Null => Ok(None),
        Value::String(s) if s.is_empty() => Ok(None),
        Value::String(s)
            if s.len() == 7
                && s.starts_with('#')
                && s[1..].bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok(Some(s.clone()))
        }
        _ => Err(("invalid", "A colour is written #rrggbb.".into())),
    }
}

pub(super) fn random_id(prefix: &str, length: usize) -> Result<String, Refused> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = vec![0u8; length];
    SystemRandom::new().fill(&mut bytes).map_err(failed)?;
    let id = bytes
        .iter()
        .map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char);
    Ok(prefix.chars().chain(id).collect())
}

fn count(tx: &Transaction<'_>, sql: &str) -> Result<i64, Refused> {
    tx.query_row(sql, [], |r| r.get(0)).map_err(failed)
}

// Roles

struct Role {
    id: String,
    name: String,
    permissions: Vec<String>,
}

/// A stored permission list under today's names.
fn keys(stored: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut found: Vec<String> = Vec::new();
    for key in serde_json::from_str::<Vec<String>>(stored)? {
        let key = match key.as_str() {
            "role.grant" => "role.manage".to_owned(),
            "message.moderate" | "file.manage" => "text.manage".to_owned(),
            _ => key,
        };
        if !found.contains(&key) {
            found.push(key);
        }
    }
    Ok(found)
}

/// Every role, bottom to top, as the applications are told of them.
pub(super) fn roles(tx: &Transaction<'_>) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut stmt = tx.prepare_cached(
        "SELECT id,name,colour,position,permissions,mentionable,hoist FROM roles ORDER BY position,id",
    )?;
    let mut rows = stmt.query([])?;
    let mut list = Vec::new();
    while let Some(r) = rows.next()? {
        list.push(
            json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
            "colour":r.get::<_,Option<String>>(2)?,"position":r.get::<_,i64>(3)?,
            "permissions":keys(&r.get::<_,String>(4)?)?,
            "mentionable":r.get::<_,bool>(5)?,"hoist":r.get::<_,bool>(6)?}),
        );
    }
    Ok(list)
}

fn role_json(tx: &Transaction<'_>, id: &str) -> Result<Value, Refused> {
    (roles(tx).map_err(failed)?.into_iter())
        .find(|role| role["id"] == id)
        .ok_or_else(|| failed(()))
}

/// The role `id`, which the person asking must outrank.
fn role(tx: &Transaction<'_>, actor: &Actor<'_>, id: &Value) -> Result<Role, Refused> {
    let gone = || ("not_found", "That role no longer exists.".to_owned());
    let found = tx
        .query_row(
            "SELECT id,name,position,permissions FROM roles WHERE id=?1",
            [id.as_str().ok_or_else(gone)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, String>(3)?)),
        )
        .optional()
        .map_err(failed)?;
    let (id, name, position, stored): (String, String, u32, String) = found.ok_or_else(gone)?;
    if position >= actor.highest {
        return Err((
            "forbidden",
            format!("{name} is as high as your highest role or higher."),
        ));
    }
    Ok(Role {
        id,
        name,
        permissions: keys(&stored).map_err(failed)?,
    })
}

/// A role's permission list: known keys only, and for anyone but an Admin,
/// only keys they hold themselves.
fn role_permissions(
    actor: &Actor<'_>,
    value: &Value,
    current: &[String],
) -> Result<Vec<String>, Refused> {
    let keys = strings(value, "Permissions", crate::permissions::PERMISSIONS)?;
    for key in &keys {
        let Ok(permission) = serde_json::from_value::<Permission>(json!(key)) else {
            return Err(("invalid", format!("{key} is not a permission.")));
        };
        if !actor.admin && !current.contains(key) && !actor.server.contains(permission) {
            return Err((
                "forbidden",
                format!("You can only give permissions you hold yourself ({key})."),
            ));
        }
    }
    Ok(keys)
}

/// Keeps everyone at 0, the other roles at 1, 2, … in their order, and
/// Admin at the top.
fn normalize(tx: &Transaction<'_>) -> Result<(), Refused> {
    let middle = tx
        .prepare("SELECT id FROM roles WHERE id NOT IN ('everyone','admin') ORDER BY position,id")
        .and_then(|mut s| {
            s.query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()
        })
        .map_err(failed)?;
    tx.execute("UPDATE roles SET position=0 WHERE id='everyone'", [])
        .map_err(failed)?;
    for (index, id) in middle.iter().enumerate() {
        tx.execute(
            "UPDATE roles SET position=?1 WHERE id=?2",
            params![index as i64 + 1, id],
        )
        .map_err(failed)?;
    }
    tx.execute(
        "UPDATE roles SET position=?1 WHERE id='admin'",
        [middle.len() as i64 + 1],
    )
    .map_err(failed)?;
    Ok(())
}

fn role_op(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    op: &str,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageRoles)?;
    match op {
        "role.create" => {
            if count(tx, "SELECT count(*) FROM roles")? >= ROLES_MAX {
                return Err((
                    "full",
                    format!("A server can have up to {ROLES_MAX} roles."),
                ));
            }
            // A new role goes in just above everyone, so it is below anyone who holds a role.
            if actor.highest < 1 {
                return Err((
                    "forbidden",
                    "You need a role of your own to make roles.".into(),
                ));
            }
            let name = name_text(&record["name"], 32, "A role name")?;
            let colour = record.get("colour").map(colour).transpose()?.flatten();
            let permissions = match record.get("permissions") {
                Some(value) => role_permissions(actor, value, &[])?,
                None => Vec::new(),
            };
            let id = random_id("role_", 10)?;
            tx.execute(
                "INSERT INTO roles (id,name,permissions,colour,position,mentionable,hoist) VALUES (?1,?2,?3,?4,0,?5,?6)",
                params![id, name, json!(permissions).to_string(), colour,
                    truthy(&record["mentionable"]), truthy(&record["hoist"])],
            )
            .map_err(failed)?;
            normalize(tx)?;
            audit(tx, actor, "role.create", &name)?;
            out.reply.insert("role".into(), role_json(tx, &id)?);
        }
        "role.update" => {
            let current = role(tx, actor, &record["roleId"])?;
            let renamed = record.get("name").filter(|_| current.id != "everyone");
            if current.id == "everyone"
                && record
                    .get("name")
                    .is_some_and(|n| *n != json!(current.name))
            {
                return Err(("invalid", "The everyone role can't be renamed.".into()));
            }
            if current.id == "admin" && record.get("permissions").is_some() {
                return Err(("invalid", "Admin always has every permission.".into()));
            }
            if let Some(name) = renamed {
                let name = name_text(name, 32, "A role name")?;
                tx.execute(
                    "UPDATE roles SET name=?1 WHERE id=?2",
                    params![name, current.id],
                )
                .map_err(failed)?;
            }
            if let Some(value) = record.get("colour") {
                tx.execute(
                    "UPDATE roles SET colour=?1 WHERE id=?2",
                    params![colour(value)?, current.id],
                )
                .map_err(failed)?;
            }
            if let Some(value) = record.get("permissions") {
                let keys = role_permissions(actor, value, &current.permissions)?;
                tx.execute(
                    "UPDATE roles SET permissions=?1 WHERE id=?2",
                    params![json!(keys).to_string(), current.id],
                )
                .map_err(failed)?;
            }
            for (field, column) in [("mentionable", "mentionable"), ("hoist", "hoist")] {
                if let Some(value) = record.get(field) {
                    tx.execute(
                        &format!("UPDATE roles SET {column}=?1 WHERE id=?2"),
                        params![truthy(value), current.id],
                    )
                    .map_err(failed)?;
                }
            }
            let role = role_json(tx, &current.id)?;
            audit(
                tx,
                actor,
                "role.update",
                role["name"].as_str().unwrap_or(""),
            )?;
            out.reply.insert("role".into(), role);
        }
        "role.delete" => {
            let role = role(tx, actor, &record["roleId"])?;
            if role.id == "everyone" || role.id == "admin" {
                return Err((
                    "invalid",
                    format!("The {} role can't be deleted.", role.name),
                ));
            }
            let touched = tx
                .prepare("SELECT DISTINCT channel_id FROM channel_overrides WHERE target=?1")
                .and_then(|mut s| {
                    s.query_map([&role.id], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<String>>>()
                })
                .map_err(failed)?;
            let holders = tx
                .prepare("SELECT member_id FROM member_roles WHERE role_id=?1")
                .and_then(|mut s| {
                    s.query_map([&role.id], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<i64>>>()
                })
                .map_err(failed)?;
            // Who held it and the keys that gave it go with it.
            for sql in [
                "DELETE FROM channel_overrides WHERE target=?1",
                "DELETE FROM member_roles WHERE role_id=?1",
                "DELETE FROM roles WHERE id=?1",
            ] {
                tx.execute(sql, [&role.id]).map_err(failed)?;
            }
            normalize(tx)?;
            audit(tx, actor, "role.delete", &role.name)?;
            for channel in &touched {
                out.viewers
                    .push((channel.to_owned(), overrides_of(tx, channel)?));
            }
            // A role many people held: one record asking for the list again.
            if holders.len() > MEMBER_REFRESH_OVER {
                out.everyone.push(json!({"event":"member.refresh"}));
            } else {
                for id in holders {
                    out.everyone.extend(known(tx, id)?);
                }
            }
        }
        // Every role but everyone and Admin, bottom to top.
        _ => {
            let ids: Vec<String> = (strings(&record["roleIds"], "Roles", 1000)?.into_iter())
                .filter(|id| id != "admin")
                .collect();
            let current = tx
                .prepare("SELECT id,name,position FROM roles WHERE id NOT IN ('everyone','admin') ORDER BY position,id")
                .and_then(|mut s| {
                    s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                        .collect::<rusqlite::Result<Vec<(String, String, u32)>>>()
                })
                .map_err(failed)?;
            if ids.len() != current.len() || current.iter().any(|(id, ..)| !ids.contains(id)) {
                return Err((
                    "invalid",
                    "List every role except everyone and Admin, bottom to top.".into(),
                ));
            }
            // Someone who is not an Admin moves only roles below their highest.
            for (id, name, position) in &current {
                let place = ids
                    .iter()
                    .position(|listed| listed == id)
                    .map(|at| at as u32 + 1);
                if *position >= actor.highest && place != Some(*position) {
                    return Err((
                        "forbidden",
                        format!("{name} is as high as your highest role or higher."),
                    ));
                }
            }
            for (index, id) in ids.iter().enumerate() {
                tx.execute(
                    "UPDATE roles SET position=?1 WHERE id=?2",
                    params![index as i64 + 1, id],
                )
                .map_err(failed)?;
            }
            normalize(tx)?;
            audit(tx, actor, "role.reorder", &ids.join(", "))?;
        }
    }
    Ok(())
}

// Channels and categories

fn channel_json(tx: &Transaction<'_>, id: &str) -> Result<Value, Refused> {
    let afk = crate::afk::current(tx).map_err(failed)?;
    let mut channel = tx.query_row(
        "SELECT name,kind,topic,position,parent_id,bitrate,screenshare,is_default,slowmode,category_id,description,user_limit,COALESCE((SELECT value FROM settings WHERE key='channelAudioMode.' || channels.id),'voice'),EXISTS(SELECT 1 FROM settings WHERE key='channelPassword.' || channels.id AND value<>'') FROM channels WHERE id=?1",
        [id],
        |r| {
            Ok(json!({"id":id,"name":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,
                "topic":r.get::<_,String>(2)?,"position":r.get::<_,i64>(3)?,
                "parentId":r.get::<_,Option<String>>(4)?,"codec":"opus","bitrate":r.get::<_,i64>(5)?,
                "screenshare":r.get::<_,bool>(6)?,"isDefault":r.get::<_,bool>(7)?,
                "slowmode":r.get::<_,i64>(8)?,"categoryId":r.get::<_,Option<String>>(9)?,
                "description":r.get::<_,String>(10)?,"userLimit":r.get::<_,i64>(11)?,"audioMode":r.get::<_,String>(12)?,"hasPassword":r.get::<_,bool>(13)?}))
        },
    )
    .map_err(failed)?;
    crate::afk::mark(&mut channel, afk.as_ref());
    Ok(channel)
}

/// Store the optional setting outside the shared legacy schema so the older
/// server can still open an upgraded database. Absence means ordinary voice.
fn set_audio_mode(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    value: &Value,
) -> Result<(), Refused> {
    let mode = value
        .as_str()
        .filter(|v| *v == "voice" || *v == "music")
        .ok_or(("invalid", "Choose Voice or Music for channel audio.".into()))?;
    if kind != "voice" {
        return Err(("invalid", "Only voice channels have an audio mode.".into()));
    }
    let key = format!("channelAudioMode.{id}");
    if mode == "voice" {
        tx.execute("DELETE FROM settings WHERE key=?1", [key])
            .map_err(failed)?;
    } else {
        tx.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, mode]).map_err(failed)?;
    }
    Ok(())
}

/// The most a channel password may be, in UTF-16 units as apps count it.
const PASSWORD_MAX: usize = 128;

/// Set or clear a channel's password, kept as a scrypt record beside the
/// shared legacy schema like the audio mode. `null` or "" clears it.
/// Returns whether the channel has a password afterwards.
fn set_password(
    tx: &Transaction<'_>,
    id: &str,
    kind: &str,
    default: bool,
    value: &Value,
) -> Result<bool, Refused> {
    let password = match value {
        Value::Null => "",
        Value::String(text) => text.as_str(),
        _ => return Err(("invalid", "A channel password is text.".into())),
    };
    let key = format!("channelPassword.{id}");
    if password.is_empty() {
        tx.execute("DELETE FROM settings WHERE key=?1", [key])
            .map_err(failed)?;
        return Ok(false);
    }
    if kind != "voice" {
        return Err(("invalid", "Text channels can't have a password.".into()));
    }
    if password.encode_utf16().count() > PASSWORD_MAX {
        return Err((
            "invalid",
            format!("A channel password can be up to {PASSWORD_MAX} characters."),
        ));
    }
    if default {
        return Err((
            "invalid",
            "The default channel can't have a password; everyone lands there when they connect."
                .into(),
        ));
    }
    let record = crate::password::hash(password, false)
        .map_err(|_| ("unavailable", "The password could not be saved.".to_owned()))?;
    tx.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, record]).map_err(failed)?;
    Ok(true)
}

fn has_password(tx: &Transaction<'_>, id: &str) -> Result<bool, Refused> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE key=?1 AND value<>'')",
        [format!("channelPassword.{id}")],
        |r| r.get(0),
    )
    .map_err(failed)
}

pub(super) fn category_json(tx: &Transaction<'_>, id: &str) -> Result<Value, Refused> {
    tx.query_row(
        "SELECT name,icon,position,image_file IS NOT NULL,image_version FROM categories WHERE id=?1",
        [id],
        |r| {
            let image = if r.get::<_, bool>(3)? {
                json!(format!("/api/category-icons/{id}?v={}", r.get::<_, i64>(4)?))
            } else {
                Value::Null
            };
            Ok(json!({"id":id,"name":r.get::<_,String>(0)?,"icon":r.get::<_,String>(1)?,
                "position":r.get::<_,i64>(2)?,"image":image}))
        },
    )
    .map_err(failed)
}

/// A channel's category: an existing one, or none.
fn category_ref(tx: &Transaction<'_>, value: &Value) -> Result<Option<String>, Refused> {
    match value {
        Value::Null => Ok(None),
        Value::String(id) => category(tx, value).map(|_| Some(id.clone())),
        _ => Err((
            "invalid",
            "A category is named by its id, or null for none.".into(),
        )),
    }
}

/// The name of the category `id`.
fn category(tx: &Transaction<'_>, id: &Value) -> Result<String, Refused> {
    let gone = || ("not_found", "That category no longer exists.".to_owned());
    tx.query_row(
        "SELECT name FROM categories WHERE id=?1",
        [id.as_str().ok_or_else(gone)?],
        |r| r.get(0),
    )
    .optional()
    .map_err(failed)?
    .ok_or_else(gone)
}

fn icon(value: &Value) -> Result<&str, Refused> {
    (value.as_str())
        .filter(|icon| ICONS.contains(icon))
        .ok_or(("invalid", "That icon isn't one a category can have.".into()))
}

struct Channel {
    id: String,
    name: String,
    kind: String,
    default: bool,
    limit: i64,
}

fn channel(tx: &Transaction<'_>, id: &Value) -> Result<Channel, Refused> {
    let gone = || ("not_found", "That channel no longer exists.".to_owned());
    tx.query_row(
        "SELECT id,name,kind,is_default,user_limit FROM channels WHERE id=?1",
        [id.as_str().ok_or_else(gone)?],
        |r| {
            Ok(Channel {
                id: r.get(0)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                default: r.get(3)?,
                limit: r.get(4)?,
            })
        },
    )
    .optional()
    .map_err(failed)?
    .ok_or_else(gone)
}

fn set(
    tx: &Transaction<'_>,
    column: &str,
    value: &dyn rusqlite::ToSql,
    id: &str,
) -> Result<(), Refused> {
    tx.execute(
        &format!("UPDATE channels SET {column}=?1 WHERE id=?2"),
        params![value, id],
    )
    .map_err(failed)?;
    Ok(())
}

fn channel_op(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    op: &str,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    actor.require(Permission::ManageChannels)?;
    match op {
        "channel.create" => {
            if count(tx, "SELECT count(*) FROM channels WHERE kind!='thread'")? >= CHANNELS_MAX {
                return Err((
                    "invalid",
                    "This server has as many channels as it can hold.".into(),
                ));
            }
            let kind = match record.get("kind") {
                None => "voice",
                Some(Value::String(kind)) if kind == "voice" || kind == "text" => kind,
                Some(_) => return Err(("invalid", "A channel is either voice or text.".into())),
            };
            let limit = record
                .get("userLimit")
                .map_or(Ok(0), |v| user_limit(v, kind))?;
            // The first voice channel on a server without a default becomes it.
            let first = kind == "voice"
                && count(tx, "SELECT count(*) FROM channels WHERE is_default=1")? == 0;
            if limit > 0 && first {
                return Err(("invalid", "This channel would be the default, and the default channel can't have a user limit.".into()));
            }
            let name = name_text(&record["name"], 40, "A channel name")?;
            let topic = topic(&record["topic"])?;
            let rate = record.get("bitrate").map_or(Ok(64_000), bitrate)?;
            let share = record.get("screenshare").is_none_or(truthy);
            let category = record
                .get("categoryId")
                .map_or(Ok(None), |v| category_ref(tx, v))?;
            let description = description(&record["description"])?;
            let slowmode =
                (record.get("slowmode")).map_or(Ok(0), |v| whole(v, 0, 21_600, "Slow mode"))?;
            let id = random_id("ch_", 12)?;
            tx.execute(
                "INSERT INTO channels (id,name,kind,topic,position,bitrate,screenshare,is_default,created_at,category_id,description,user_limit,slowmode)
                VALUES (?1,?2,?3,?4,(SELECT COALESCE(MAX(position),-1)+1 FROM channels WHERE kind!='thread'),?5,?6,?7,?8,?9,?10,?11,?12)",
                params![id, name, kind, topic, rate, share, first, now(), category, description, limit, slowmode],
            )
            .map_err(failed)?;
            if let Some(mode) = record.get("audioMode") {
                set_audio_mode(tx, &id, kind, mode)?;
            }
            if let Some(password) = record.get("password") {
                set_password(tx, &id, kind, first, password)?;
            }
            audit(tx, actor, "channel.create", &name)?;
            out.reply.insert("channel".into(), channel_json(tx, &id)?);
        }
        "channel.update" => {
            let current = channel(tx, &record["channelId"])?;
            if current.kind == "thread" {
                return Err(("invalid", "Change a thread with thread.update.".into()));
            }
            // Voice rooms, presence and history all assume a channel keeps its kind.
            if record
                .get("kind")
                .is_some_and(|kind| *kind != json!(current.kind))
            {
                return Err((
                    "invalid",
                    "A channel's kind can't be changed. Make a new channel instead.".into(),
                ));
            }
            let default = record["isDefault"] == true;
            // The AFK channel: this one, as it was and as asked.
            let afk = crate::afk::current(tx).map_err(failed)?;
            let was_afk = afk.as_ref().is_some_and(|(afk, _)| *afk == current.id);
            let make_afk = match record.get("isAfk") {
                None => None,
                Some(Value::Bool(on)) => Some(*on),
                Some(_) => return Err(("invalid", "isAfk is true or false.".into())),
            };
            let afk_after = make_afk.unwrap_or(was_afk);
            if make_afk == Some(true) && current.kind != "voice" {
                return Err(("invalid", crate::afk::NOT_VOICE.into()));
            }
            let afk_minutes = match record.get("afkMinutes") {
                None => None,
                Some(value) => Some(whole(
                    value,
                    crate::afk::MIN_MINUTES,
                    crate::afk::MAX_MINUTES,
                    "The AFK timeout",
                )?),
            };
            if afk_minutes.is_some() && !afk_after {
                return Err(("invalid", "Only the AFK channel has an AFK timeout.".into()));
            }
            if default && current.kind == "text" {
                return Err((
                    "invalid",
                    "Only a voice channel can be the default; people land there when they connect."
                        .into(),
                ));
            }
            // Everyone lands in the default channel, so it must always have room.
            let limit = (record.get("userLimit"))
                .map_or(Ok(current.limit), |v| user_limit(v, &current.kind))?;
            if limit > 0 && current.default {
                return Err((
                    "invalid",
                    "The default channel can't have a user limit.".into(),
                ));
            }
            if limit > 0 && default {
                return Err((
                    "invalid",
                    "A channel with a user limit can't be the default. Remove its limit first."
                        .into(),
                ));
            }
            let id = current.id.as_str();
            if let Some(value) = record.get("name") {
                set(tx, "name", &name_text(value, 40, "A channel name")?, id)?;
            }
            if let Some(value) = record.get("topic") {
                set(tx, "topic", &topic(value)?, id)?;
            }
            if let Some(value) = record.get("categoryId") {
                set(tx, "category_id", &category_ref(tx, value)?, id)?;
            }
            if let Some(value) = record.get("description") {
                set(tx, "description", &description(value)?, id)?;
            }
            if record.get("userLimit").is_some() {
                set(tx, "user_limit", &limit, id)?;
            }
            if let Some(value) = record.get("bitrate") {
                set(tx, "bitrate", &bitrate(value)?, id)?;
            }
            if let Some(value) = record.get("audioMode") {
                set_audio_mode(tx, id, &current.kind, value)?;
            }
            // People already inside stay when a password is added or changed.
            let had_password = has_password(tx, id)?;
            let locked = match record.get("password") {
                Some(value) => set_password(tx, id, &current.kind, current.default, value)?,
                None => had_password,
            };
            if locked && default {
                return Err((
                    "invalid",
                    "A channel with a password can't be the default. Remove its password first."
                        .into(),
                ));
            }
            if afk_after && (current.default || default) {
                return Err(match make_afk {
                    Some(true) => ("invalid", crate::afk::NOT_DEFAULT.into()),
                    _ => (
                        "invalid",
                        "The AFK channel can't be the default. Stop using it as the AFK channel first."
                            .into(),
                    ),
                });
            }
            if afk_after && locked {
                return Err(match (make_afk, record.get("password").is_some()) {
                    (Some(true), false) => ("invalid", crate::afk::NO_PASSWORD.into()),
                    _ => ("invalid", "The AFK channel can't have a password.".into()),
                });
            }
            let store = |key: &str, value: &str| {
                tx.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, value])
                    .map_err(failed)
            };
            match make_afk {
                Some(true) => store("afkChannel", id)?,
                Some(false) if was_afk => store("afkChannel", "")?,
                _ => 0,
            };
            if let Some(minutes) = afk_minutes {
                store("afkMinutes", &minutes.to_string())?;
            }
            if let Some(value) = record.get("screenshare") {
                set(tx, "screenshare", &truthy(value), id)?;
            }
            if let Some(value) = record.get("slowmode") {
                set(tx, "slowmode", &whole(value, 0, 21_600, "Slow mode")?, id)?;
            }
            if default {
                tx.execute("UPDATE channels SET is_default=(id=?1)", [id])
                    .map_err(failed)?;
            }
            let channel = channel_json(tx, id)?;
            let name = channel["name"].as_str().unwrap_or("");
            // Says the password changed, never what it is.
            let mut parts = Vec::new();
            match (record.get("password").is_some(), had_password, locked) {
                (true, _, true) => parts.push("password set".to_owned()),
                (true, true, false) => parts.push("password removed".to_owned()),
                _ => {}
            }
            match (was_afk, afk_after) {
                (false, true) => parts.push("AFK channel".to_owned()),
                (true, false) => parts.push("no longer the AFK channel".to_owned()),
                _ => {}
            }
            if let Some(minutes) = afk_minutes {
                parts.push(format!("AFK after {minutes} min"));
            }
            let detail = match parts.is_empty() {
                true => name.to_owned(),
                false => format!("{name}: {}", parts.join(", ")),
            };
            audit(tx, actor, "channel.update", &detail)?;
            out.reply.insert("channel".into(), channel);
        }
        "channel.delete" => {
            let gone = channel(tx, &record["channelId"])?;
            if gone.default {
                return Err((
                    "invalid",
                    "The default channel can't be deleted. Make another channel the default first."
                        .into(),
                ));
            }
            // What it and its threads kept on disk goes once this is saved.
            for table in ["files", "attachments"] {
                let sql = format!(
                    "SELECT id FROM {table} WHERE channel_id=?1 OR channel_id IN (SELECT id FROM channels WHERE parent_id=?1)"
                );
                let stored = tx
                    .prepare(&sql)
                    .and_then(|mut s| {
                        s.query_map([&gone.id], |r| r.get(0))?
                            .collect::<rusqlite::Result<Vec<String>>>()
                    })
                    .map_err(failed)?;
                out.remove.extend(stored);
                let sql = format!(
                    "DELETE FROM {table} WHERE channel_id=?1 OR channel_id IN (SELECT id FROM channels WHERE parent_id=?1)"
                );
                tx.execute(&sql, [&gone.id]).map_err(failed)?;
            }
            tx.execute(
                "DELETE FROM channels WHERE id=?1 AND is_default=0",
                [&gone.id],
            )
            .map_err(failed)?;
            tx.execute(
                "DELETE FROM settings WHERE key=?1",
                [format!("channelAudioMode.{}", gone.id)],
            )
            .map_err(failed)?;
            tx.execute(
                "DELETE FROM settings WHERE key=?1",
                [format!("channelPassword.{}", gone.id)],
            )
            .map_err(failed)?;
            // No AFK channel once it is gone.
            tx.execute(
                "UPDATE settings SET value='' WHERE key='afkChannel' AND value=?1",
                [&gone.id],
            )
            .map_err(failed)?;
            crate::webhook::channel_deleted(tx, &gone.id)?;
            audit(tx, actor, "channel.delete", &gone.name)?;
            out.deleted = Some(gone.id);
        }
        "channel.reorder" => {
            let invalid = || ("invalid", "A list of channels is needed.".to_owned());
            let ids: Vec<&str> = (record["ids"].as_array().ok_or_else(invalid)?.iter())
                .map(|id| id.as_str().ok_or_else(invalid))
                .collect::<Result<_, _>>()?;
            let known = tx
                .prepare(
                    "SELECT id FROM channels WHERE kind!='thread' ORDER BY position,created_at",
                )
                .and_then(|mut s| {
                    s.query_map([], |r| r.get(0))?
                        .collect::<rusqlite::Result<Vec<String>>>()
                })
                .map_err(failed)?;
            // Those named first, in the order given; the rest keep theirs after.
            let named = ids
                .iter()
                .filter(|id| known.iter().any(|k| k == *id))
                .copied();
            let rest = known
                .iter()
                .map(String::as_str)
                .filter(|id| !ids.contains(id));
            for (position, id) in named.clone().chain(rest).enumerate() {
                tx.execute(
                    "UPDATE channels SET position=?1 WHERE id=?2",
                    params![position as i64, id],
                )
                .map_err(failed)?;
            }
            let mut names = Vec::new();
            for id in named {
                names.push(channel(tx, &Value::from(id))?.name);
            }
            audit(tx, actor, "channel.reorder", &names.join(", "))?;
        }
        "category.create" => {
            if count(tx, "SELECT count(*) FROM categories")? >= CATEGORIES_MAX {
                return Err((
                    "full",
                    format!("A server can have up to {CATEGORIES_MAX} categories."),
                ));
            }
            let name = name_text(&record["name"], 40, "A category name")?;
            let id = random_id("ca_", 12)?;
            tx.execute(
                "INSERT INTO categories (id,name,icon,position,created_at) VALUES (?1,?2,?3,(SELECT COALESCE(MAX(position),-1)+1 FROM categories),?4)",
                params![id, name, icon(&record["icon"])?, now()],
            )
            .map_err(failed)?;
            audit(tx, actor, "category.create", &name)?;
            out.reply.insert("category".into(), category_json(tx, &id)?);
        }
        "category.update" => {
            category(tx, &record["categoryId"])?;
            let id = record["categoryId"].as_str().unwrap_or("");
            if let Some(value) = record.get("name") {
                tx.execute(
                    "UPDATE categories SET name=?1 WHERE id=?2",
                    params![name_text(value, 40, "A category name")?, id],
                )
                .map_err(failed)?;
            }
            if let Some(value) = record.get("icon") {
                tx.execute(
                    "UPDATE categories SET icon=?1 WHERE id=?2",
                    params![icon(value)?, id],
                )
                .map_err(failed)?;
            }
            let category = category_json(tx, id)?;
            audit(
                tx,
                actor,
                "category.update",
                category["name"].as_str().unwrap_or(""),
            )?;
            out.reply.insert("category".into(), category);
        }
        // Its channels stay, with no category.
        _ => {
            let name = category(tx, &record["categoryId"])?;
            let id = record["categoryId"].as_str().unwrap_or("");
            let image: Option<String> = tx
                .query_row("SELECT image_file FROM categories WHERE id=?1", [id], |r| {
                    r.get(0)
                })
                .map_err(failed)?;
            out.remove.extend(image);
            tx.execute(
                "UPDATE channels SET category_id=NULL WHERE category_id=?1",
                [id],
            )
            .map_err(failed)?;
            tx.execute("DELETE FROM categories WHERE id=?1", [id])
                .map_err(failed)?;
            audit(tx, actor, "category.delete", &name)?;
        }
    }
    Ok(())
}

pub(super) fn handles(op: &str) -> bool {
    matches!(
        op,
        "role.create"
            | "role.update"
            | "role.delete"
            | "role.reorder"
            | "channel.create"
            | "channel.update"
            | "channel.delete"
            | "channel.reorder"
            | "category.create"
            | "category.update"
            | "category.delete"
    )
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    op: &str,
    record: &Value,
    out: &mut Applied,
) -> Result<(), Refused> {
    if op.starts_with("role.") {
        role_op(tx, actor, op, record, out)
    } else {
        channel_op(tx, actor, op, record, out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn names_lose_what_cannot_be_seen_and_keep_emoji_joiners() {
        let name = |text: &str| name_text(&json!(text), 40, "A name");
        assert_eq!(name("  Lob\u{200b}by\u{202e}\n ").unwrap(), "Lobby");
        // A family emoji keeps its joiners; a joiner between letters goes.
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(name(family).unwrap(), family);
        assert_eq!(
            name("\u{2764}\u{fe0f}\u{200d}\u{1f525}").unwrap(),
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}"
        );
        assert_eq!(name("a\u{200d}b").unwrap(), "ab");
        assert_eq!(name("\u{1f468}\u{200d}b").unwrap(), "\u{1f468}b");
        assert_eq!(name("\u{200b}").unwrap_err().0, "invalid");
        // Length is counted as the applications count it.
        assert!(name(&"\u{1f600}".repeat(20)).is_ok());
        assert!(name(&"\u{1f600}".repeat(21)).is_err());
    }

    /// Every permission key, checked against the enum so none is missed.
    pub(crate) fn every_permission() -> Vec<String> {
        let keys: Vec<String> = [
            "channel.view",
            "voice.connect",
            "voice.speak",
            "voice.screenshare",
            "text.send",
            "text.attach",
            "text.react",
            "text.mentionEveryone",
            "text.manage",
            "text.bypassSlowmode",
            "thread.create",
            "poll.create",
            "watch.start",
            "voice.record",
            "voice.priority",
            "voice.whisper",
            "command.use",
            "channel.manage",
            "member.poke",
            "member.kick",
            "member.move",
            "member.mute",
            "member.ban",
            "nickname.manage",
            "invite.create",
            "webhook.manage",
            "role.manage",
            "server.manage",
        ]
        .map(String::from)
        .into();
        let parsed: Vec<Permission> = (keys.iter())
            .map(|key| serde_json::from_value(json!(key)).unwrap())
            .collect();
        assert_eq!(parsed.len(), crate::permissions::PERMISSIONS);
        for (n, permission) in parsed.iter().enumerate() {
            assert_eq!(*permission as usize, n, "{}", keys[n]);
        }
        keys
    }

    #[test]
    fn a_role_can_hold_every_permission() {
        let actor = Actor {
            name: "ana",
            admin: true,
            highest: u32::MAX,
            server: crate::permissions::Grants::all(),
        };
        let every = every_permission();
        assert_eq!(role_permissions(&actor, &json!(every), &[]).unwrap(), every);
        let mut more = every.clone();
        more.push("text.send".into());
        let refused = role_permissions(&actor, &json!(more), &[]).unwrap_err();
        assert_eq!(
            refused,
            (
                "invalid",
                format!("Permissions can name at most {}.", every.len())
            )
        );
        assert_eq!(
            role_permissions(&actor, &json!("text.send"), &[])
                .unwrap_err()
                .1,
            "Permissions must be a list."
        );
    }

    #[test]
    fn numbers_and_colours_are_read_as_the_first_server_reads_them() {
        assert_eq!(bitrate(&json!(64000.4)).unwrap(), 64_000);
        assert_eq!(bitrate(&json!("96000")).unwrap(), 96_000);
        assert!(bitrate(&json!(8000)).is_err() && bitrate(&json!([64000])).is_err());
        assert_eq!(whole(&json!(5.0), 0, 99, "It").unwrap(), 5);
        assert!(
            whole(&json!(5.5), 0, 99, "It").is_err() && whole(&json!("5"), 0, 99, "It").is_err()
        );
        assert_eq!(user_limit(&json!(3), "text").unwrap_err().0, "invalid");
        assert_eq!(
            colour(&json!("#a1B2c3")).unwrap().as_deref(),
            Some("#a1B2c3")
        );
        assert_eq!(colour(&json!("")).unwrap(), None);
        assert!(colour(&json!("#12345")).is_err() && colour(&json!("#12345g")).is_err());
        assert!(truthy(&json!("no")) && !truthy(&json!(0)) && !truthy(&json!("")));
    }

    #[test]
    fn channel_passwords_are_kept_hashed_and_only_on_voice_channels() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .unwrap();
        let tx = db.transaction().unwrap();
        let stored = |tx: &Transaction<'_>| -> Option<String> {
            tx.query_row(
                "SELECT value FROM settings WHERE key='channelPassword.ch_1'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
        };
        let refused = |kind, default, value: Value| {
            set_password(&tx, "ch_1", kind, default, &value).unwrap_err()
        };
        assert_eq!(
            refused("text", false, json!("secret")).1,
            "Text channels can't have a password."
        );
        assert_eq!(refused("voice", true, json!("secret")).0, "invalid");
        assert_eq!(refused("voice", false, json!(5)).0, "invalid");
        assert_eq!(refused("voice", false, json!("x".repeat(129))).0, "invalid");
        // Counted as the applications count: 64 emoji are 128 units.
        assert!(set_password(&tx, "ch_1", "voice", false, &json!("\u{1f600}".repeat(64))).unwrap());
        assert_eq!(
            refused("voice", false, json!("\u{1f600}".repeat(65))).0,
            "invalid"
        );
        assert!(set_password(&tx, "ch_1", "voice", false, &json!("open sesame")).unwrap());
        let record = stored(&tx).unwrap();
        assert!(record.starts_with("scrypt$") && !record.contains("open sesame"));
        assert!(has_password(&tx, "ch_1").unwrap());
        // Clearing is allowed anywhere, the default and text channels included.
        assert!(!set_password(&tx, "ch_1", "text", true, &json!("")).unwrap());
        assert_eq!(stored(&tx), None);
        assert!(set_password(&tx, "ch_1", "voice", false, &json!("again")).unwrap());
        assert!(!set_password(&tx, "ch_1", "voice", false, &Value::Null).unwrap());
        assert!(!has_password(&tx, "ch_1").unwrap());
    }
}
