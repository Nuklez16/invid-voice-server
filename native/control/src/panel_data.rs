//! What the web panel lists, in the shapes the 1.0.0 panel was sent.
use rusqlite::Connection;
use serde_json::{Value, json};

type Read = Result<Vec<Value>, Box<dyn std::error::Error>>;

pub(super) const CHANNEL_KEYS: [&str; 17] = [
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
];

pub(super) const SERVER_KEYS: [&str; 11] = [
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
];

/// Every channel that is not a thread, in order.
pub(super) fn channels(db: &Connection) -> Read {
    let mut rows = db.prepare(
        "SELECT id,name,kind,topic,position,parent_id,bitrate,screenshare,is_default,slowmode,category_id,description,user_limit,COALESCE((SELECT value FROM settings WHERE key='channelAudioMode.' || channels.id),'voice'),
            EXISTS(SELECT 1 FROM settings WHERE key='channelPassword.' || channels.id AND value<>'')
        FROM channels WHERE kind!='thread' ORDER BY position,created_at",
    )?;
    let afk = crate::afk::current(db)?;
    let list = rows.query_map([], |r| {
        let kind: String = r.get(2)?;
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
            "kind":if kind == "text" { "text" } else { "voice" },
            "topic":r.get::<_,String>(3)?,"position":r.get::<_,i64>(4)?,"parentId":r.get::<_,Option<String>>(5)?,
            "codec":"opus","bitrate":r.get::<_,i64>(6)?,"screenshare":r.get::<_,bool>(7)?,"isDefault":r.get::<_,bool>(8)?,
            "slowmode":r.get::<_,i64>(9)?,"categoryId":r.get::<_,Option<String>>(10)?,
            "description":r.get::<_,Option<String>>(11)?.unwrap_or_default(),"userLimit":r.get::<_,Option<i64>>(12)?.unwrap_or(0),"audioMode":r.get::<_,String>(13)?,"hasPassword":r.get::<_,bool>(14)?}))
    })?;
    let mut list: Vec<Value> = list.collect::<rusqlite::Result<_>>()?;
    for channel in &mut list {
        crate::afk::mark(channel, afk.as_ref());
    }
    Ok(list)
}

/// What a channel allows and denies each role or person, beyond their roles.
pub(super) fn overrides(db: &Connection, channel: &str) -> Read {
    let mut rows = db.prepare("SELECT channel_id,target,allow,deny FROM channel_overrides WHERE channel_id=?1 ORDER BY target")?;
    let mut list = Vec::new();
    let mut found = rows.query([channel])?;
    while let Some(r) = found.next()? {
        let keys = |column| -> Result<Value, Box<dyn std::error::Error>> {
            Ok(serde_json::from_str(&r.get::<_, String>(column)?)?)
        };
        list.push(json!({"channelId":r.get::<_,String>(0)?,"target":r.get::<_,String>(1)?,"allow":keys(2)?,"deny":keys(3)?}));
    }
    Ok(list)
}

pub(super) fn categories(db: &Connection) -> Read {
    let mut rows = db.prepare(
        "SELECT id,name,icon,position,image_file IS NOT NULL,image_version FROM categories ORDER BY position,created_at",
    )?;
    let list = rows.query_map([], |r| {
        let id: String = r.get(0)?;
        let image = match r.get::<_, bool>(4)? {
            true => Value::String(format!("/api/category-icons/{id}?v={}", r.get::<_, i64>(5)?)),
            false => Value::Null,
        };
        Ok(json!({"id":id,"name":r.get::<_,String>(1)?,"icon":r.get::<_,String>(2)?,"position":r.get::<_,i64>(3)?,"image":image}))
    })?;
    Ok(list.collect::<rusqlite::Result<_>>()?)
}

/// Every role, bottom to top.
pub(super) fn roles(db: &Connection) -> Read {
    let tx = db.unchecked_transaction()?;
    crate::structure::roles(&tx)
}

/// Everyone the server knows who has not left it, most recently seen first,
/// with whether they are connected now (`online` is the presence list).
pub(super) fn members(db: &Connection, online: &[Value]) -> Read {
    let mut held = db.prepare("SELECT role_id FROM member_roles WHERE member_id=?1")?;
    let mut rows = db.prepare(
        "SELECT m.id,m.username,m.avatar,m.first_seen,m.last_seen,m.server_muted,m.timeout_until,
        EXISTS (SELECT 1 FROM member_roles r WHERE r.member_id=m.id AND r.role_id='admin')
        FROM members m WHERE m.left_server_at IS NULL AND m.kind!='webhook' ORDER BY m.last_seen DESC",
    )?;
    let mut list = Vec::new();
    let mut found = rows.query([])?;
    while let Some(r) = found.next()? {
        let id: i64 = r.get(0)?;
        let here = online.iter().find(|entry| entry["id"].as_i64() == Some(id));
        let roles: Vec<String> = held
            .query_map([id], |role| role.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut member = json!({"id":id,"username":r.get::<_,String>(1)?,"avatar":r.get::<_,Option<String>>(2)?,
            "firstSeen":r.get::<_,i64>(3)?,"lastSeen":r.get::<_,i64>(4)?,"serverMuted":r.get::<_,bool>(5)?,
            "admin":r.get::<_,bool>(7)?,"timeoutUntil":r.get::<_,Option<i64>>(6)?,
            "online":here.is_some(),"channelId":here.map_or(Value::Null, |entry| entry["channelId"].clone()),
            "roles":roles,"devices":here.map_or(json!(0), |entry| entry["devices"].clone())});
        if let Some(nickname) = crate::nickname::of(db, id)? {
            member["nickname"] = nickname.into();
        }
        if crate::bot::is(id as u64) {
            member["kind"] = "bot".into();
        }
        list.push(member);
    }
    Ok(list)
}

pub(super) fn emojis(db: &Connection) -> Read {
    let mut rows = db.prepare("SELECT id,name,type,size FROM emojis ORDER BY name")?;
    let list = rows.query_map([], |r| {
        Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,"type":r.get::<_,String>(2)?,"size":r.get::<_,i64>(3)?}))
    })?;
    Ok(list.collect::<rusqlite::Result<_>>()?)
}

pub(super) fn bans(db: &Connection) -> Read {
    let mut rows = db.prepare(
        "SELECT member_id,username,reason,banned_by,created_at FROM bans ORDER BY created_at DESC",
    )?;
    let list = rows.query_map([], |r| {
        Ok(json!({"memberId":r.get::<_,i64>(0)?,"username":r.get::<_,String>(1)?,"reason":r.get::<_,String>(2)?,
            "bannedBy":r.get::<_,String>(3)?,"createdAt":r.get::<_,i64>(4)?}))
    })?;
    Ok(list.collect::<rusqlite::Result<_>>()?)
}
