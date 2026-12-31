//! Channel files, chat attachments and server images: the records the
//! database keeps of them. The bytes travel over HTTPS (`transfer.rs`) and
//! are ciphertext the server cannot read, except emoji, category icons and
//! the server's icon, which are the server's own.
use crate::{
    admin::{Applied, Request, failed, now},
    device::Refused,
    keys::{b64, integer},
    permissions::{Access, Permission, read_access},
    structure::random_id,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Map, Value, json};

const FILE_NAME_MAX: usize = 120;
/// The sealed record of a file's real name: its ciphertext, in bytes.
const META_MAX: usize = 1536;
/// How long an attachment may wait for the message that carries it.
const UNSENT: i64 = 60 * 60_000;
const THREAD_IDLE: i64 = 7 * 24 * 60 * 60_000;
const MB: f64 = 1024.0 * 1024.0;

/// The largest emoji, category icon or server icon, in bytes.
pub(super) const IMAGE_MAX: usize = 256 * 1024;

/// The type a picture's first bytes prove, if it is one apps show.
pub(super) fn picture_type(data: &[u8]) -> Option<&'static str> {
    match data {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        _ if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP") => Some("image/webp"),
        _ => None,
    }
}

/// Checks an uploaded picture (an emoji, a category icon or the server's
/// icon) and keeps it in `dir` under a new name: the name, the type its
/// bytes prove, whatever it was called, and its size. `what` begins the
/// refusals.
pub(super) fn keep_image(
    dir: &std::path::Path,
    data: &[u8],
    what: &str,
) -> Result<(String, &'static str, usize), Refused> {
    if data.is_empty() {
        return Err(("invalid", "Choose an image.".into()));
    }
    if data.len() > IMAGE_MAX {
        return Err((
            "too_large",
            format!("{what} can be up to {} KB.", IMAGE_MAX / 1024),
        ));
    }
    let kind = picture_type(data).ok_or_else(|| {
        let message = format!("{what} is a PNG, GIF, WebP or JPEG image.");
        ("invalid", message)
    })?;
    let file = random_id("", 16)?;
    crate::certificate::write_private(&dir.join(&file), data).map_err(|problem| {
        crate::log::error("files", format!("An image could not be kept: {problem}"));
        failed(problem)
    })?;
    Ok((file, kind, data.len()))
}

/// Requests an application sends.
pub(super) fn handles(op: &str) -> bool {
    matches!(op, "files.list" | "file.delete")
}

/// Steps the HTTPS side asks for; never taken from an application.
pub(super) fn internal(op: &str) -> bool {
    matches!(op, "upload.begin" | "upload.end" | "download" | "sweep")
}

fn megabytes(tx: &Transaction<'_>, key: &str, default: f64) -> Result<f64, Refused> {
    let stored: Option<String> = tx
        .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(failed)?;
    let value = stored.map_or(default, |text| match text.trim() {
        "" => 0.0,
        text => text.parse::<f64>().unwrap_or(f64::NAN),
    });
    Ok(value * MB)
}

/// How many bytes still fit in the server's file storage; less than none when
/// the operator has lowered the limit since.
pub(super) fn spare(tx: &Transaction<'_>) -> Result<f64, Refused> {
    let held: i64 = tx
        .query_row(
            "SELECT (SELECT COALESCE(SUM(size),0) FROM files)+(SELECT COALESCE(SUM(size),0) FROM attachments)
            +(SELECT COALESCE(SUM(size),0) FROM emojis)+(SELECT COALESCE(SUM(image_size),0) FROM categories)",
            [],
            |r| r.get(0),
        )
        .map_err(failed)?;
    let icon = crate::icon::stored(tx).map_err(failed)?;
    let held = held + icon.map_or(0, |(_, size, _)| size);
    Ok(megabytes(tx, "filesQuotaMb", 2048.0)? - held as f64)
}

/// The largest picture people may attach, in bytes; 0 when they may not.
pub(super) fn largest_picture(tx: &Transaction<'_>) -> Result<f64, Refused> {
    let most = megabytes(tx, "maxImageMb", 10.0)?;
    Ok(if most.is_finite() { most } else { 0.0 })
}

/// A file's name as stored: no path, control characters or characters a
/// file system refuses, and no longer than fits, keeping a short extension.
fn file_name(value: &Value) -> Result<String, Refused> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    let kept: String = (text.chars())
        .filter(|c| {
            !matches!(
                c,
                '\0'..='\u{1f}' | '\u{7f}' | '"' | '<' | '>' | '|' | '*' | '?' | ':'
            )
        })
        .collect();
    let base = kept
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('.');
    if base.is_empty() {
        return Err(("invalid", "The file needs a name.".into()));
    }
    let points: Vec<char> = base.chars().collect();
    if points.len() <= FILE_NAME_MAX {
        return Ok(base.to_owned());
    }
    let extension = match points.iter().rposition(|c| *c == '.') {
        Some(dot) if dot > 0 && points.len() - dot <= 12 => &points[dot..],
        _ => &[],
    };
    Ok((points[..FILE_NAME_MAX - extension.len()].iter())
        .chain(extension)
        .collect())
}

fn file_json(tx: &Transaction<'_>, filter: &str, value: &str) -> Result<Vec<Value>, Refused> {
    let sql = format!(
        "SELECT id,channel_id,name,meta,size,uploader_id,uploader_name,created_at FROM files WHERE {filter}"
    );
    let rows: Vec<(Value, Option<String>)> = tx
        .prepare_cached(&sql)
        .and_then(|mut s| {
            s.query_map([value], |r| {
                Ok((
                    json!({"id":r.get::<_,String>(0)?,"channelId":r.get::<_,String>(1)?,
                        "name":r.get::<_,String>(2)?,"meta":null,"size":r.get::<_,i64>(4)?,
                        "uploader":{"id":r.get::<_,i64>(5)?,"username":r.get::<_,String>(6)?},
                        "createdAt":r.get::<_,i64>(7)?}),
                    r.get(3)?,
                ))
            })?
            .collect()
        })
        .map_err(failed)?;
    let mut list = Vec::new();
    for (mut file, meta) in rows {
        if let Some(meta) = meta.filter(|meta| !meta.is_empty()) {
            file["meta"] = serde_json::from_str(&meta).map_err(failed)?;
        }
        list.push(file);
    }
    Ok(list)
}

struct Me {
    id: i64,
    access: Access,
}

impl Me {
    fn can(&mut self, channel: &str, permission: Permission) -> bool {
        (self.access.channel(channel)).is_some_and(|grants| grants.contains(permission))
    }

    /// The name of channel or thread `id`, when this person can see it.
    fn visible(&mut self, tx: &Transaction<'_>, id: &Value) -> Result<(String, String), Refused> {
        let gone = || ("not_found", "That channel no longer exists.".to_owned());
        let id = id
            .as_str()
            .filter(|id| self.can(id, Permission::View))
            .ok_or_else(gone)?;
        let name: Option<String> = tx
            .query_row("SELECT name FROM channels WHERE id=?1", [id], |r| r.get(0))
            .optional()
            .map_err(failed)?;
        Ok((id.to_owned(), name.ok_or_else(gone)?))
    }
}

/// A refusal with fields beside its message, as a reply.
fn refuse(out: &mut Applied, code: &'static str, message: String, extra: Value) {
    *out = Applied {
        refusal: Some((
            code,
            message,
            extra.as_object().cloned().unwrap_or_else(Map::new),
        )),
        ..Applied::default()
    };
}

/// The first checks of an upload, before any byte is taken.
fn begin(
    tx: &Transaction<'_>,
    me: &mut Me,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let attachment = record["kind"] == "attachment";
    let size = record["size"].as_f64().filter(|n| n.fract() == 0.0);
    let limit = megabytes(tx, "maxFileMb", 100.0)?;
    if !attachment && !(request.storage && limit > 0.0) {
        return Err((
            "files_off",
            "File transfer is switched off on this server.".into(),
        ));
    }
    let (channel, name) = me.visible(tx, &record["channelId"])?;
    if !me.can(&channel, Permission::Attach) {
        let verb = if attachment { "attach" } else { "add" };
        return Err(("forbidden", format!("You can't {verb} files in {name}.")));
    }
    let at = now();
    let until: Option<i64> = tx
        .query_row(
            "SELECT timeout_until FROM members WHERE id=?1",
            [me.id],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if let Some(until) = until.filter(|until| *until > at) {
        let extra = json!({"timeoutUntil":until,"retryAfter":until - at});
        refuse(
            out,
            "timed_out",
            "You are timed out and can't post for now.".into(),
            extra,
        );
        return Ok(());
    }
    let mut reply = Map::new();
    let limit = if attachment {
        let (key, default, plural, noun) = match record["media"].as_str() {
            Some("image") => ("maxImageMb", 10.0, "Images", "image"),
            Some("video") => ("maxVideoMb", 50.0, "Videos", "video"),
            Some("audio") => ("maxAudioMb", 20.0, "Sounds", "sound"),
            _ => {
                let message = "Say whether the attachment is an image, video or audio.";
                return Err(("invalid", message.into()));
            }
        };
        let limit = if request.storage {
            megabytes(tx, key, default)?
        } else {
            0.0
        };
        if limit.is_nan() || limit == 0.0 {
            return Err((
                "files_off",
                format!("This server does not take {noun} uploads."),
            ));
        }
        reply.insert("plural".into(), plural.into());
        limit
    } else {
        match &record["meta"] {
            Value::Null => {
                reply.insert("name".into(), file_name(&record["name"])?.into());
            }
            meta => {
                if !meta.is_object() {
                    return Err(("invalid", "The file record is missing.".into()));
                }
                let epoch = integer(&meta["epoch"], 1, "The file record's epoch")?;
                let device = b64(&meta["device"], 16, 16, "The file record's device")?;
                let iv = b64(&meta["iv"], 12, 12, "The file record's IV")?;
                let ct = b64(&meta["ct"], 16, META_MAX, "The file record's ciphertext")?;
                let owner: Option<i64> = tx
                    .query_row(
                        "SELECT user_id FROM devices WHERE device_id=?1",
                        [&device],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(failed)?;
                if owner != Some(me.id) {
                    let message = "The sealing device is not one of your registered devices.";
                    return Err(("invalid", message.into()));
                }
                let known = tx
                    .prepare_cached("SELECT 1 FROM text_epochs WHERE channel_id=?1 AND epoch=?2")
                    .and_then(|mut s| s.exists(params![channel, epoch as i64]))
                    .map_err(failed)?;
                if !known {
                    let message = "That message was sealed with a key this channel does not have.";
                    return Err(("invalid", message.into()));
                }
                reply.insert("name".into(), "file".into());
                reply.insert(
                    "meta".into(),
                    json!({"epoch":epoch,"device":device,"iv":iv,"ct":ct}),
                );
            }
        }
        limit
    };
    let Some(size) = size.filter(|size| *size > 0.0) else {
        return Err(("invalid", "The file is empty.".into()));
    };
    if size > limit {
        let what = reply
            .remove("plural")
            .and_then(|v| v.as_str().map(str::to_owned));
        let what = what.unwrap_or_else(|| "Files".into());
        let most = (limit / MB).floor();
        return Err((
            "too_large",
            format!("{what} can be up to {most} MB on this server."),
        ));
    }
    reply.remove("plural");
    // What is arriving now counts too, this upload included.
    let incoming = record["incoming"].as_f64().unwrap_or(size);
    if incoming > spare(tx)? {
        let message = "This server's file storage is full. Ask an admin to remove some files.";
        return Err(("full", message.into()));
    }
    reply.insert("id".into(), random_id("", 20)?.into());
    reply.insert("channelId".into(), channel.into());
    out.reply = reply;
    Ok(())
}

/// The bytes arrived: the record is kept, unless the channel went meanwhile.
fn end(tx: &Transaction<'_>, me: &Me, request: &Request, out: &mut Applied) -> Result<(), Refused> {
    let record = &request.record;
    let text = |field: &str| record[field].as_str().unwrap_or("").to_owned();
    let (id, channel) = (text("id"), text("channelId"));
    let size = record["size"].as_i64().unwrap_or(0);
    let exists = tx
        .prepare_cached("SELECT 1 FROM channels WHERE id=?1")
        .and_then(|mut s| s.exists([&channel]))
        .map_err(failed)?;
    if !exists {
        refuse(
            out,
            "not_found",
            "That channel no longer exists.".into(),
            json!({}),
        );
        out.remove.push(id);
        return Ok(());
    }
    let at = now();
    if record["kind"] == "attachment" {
        let media = text("media");
        tx.execute(
            "INSERT INTO attachments (id,channel_id,message_id,uploader_id,kind,type,name,size,created_at)
            VALUES (?1,?2,NULL,?3,?4,'application/octet-stream','attachment',?5,?6)",
            params![id, channel, me.id, media, size, at],
        )
        .map_err(failed)?;
        let attachment = json!({"id":id,"kind":media,"type":"application/octet-stream","name":"attachment","size":size});
        out.reply.insert("attachment".into(), attachment);
        return Ok(());
    }
    let meta = match &record["meta"] {
        Value::Null => None,
        meta => Some(meta.to_string()),
    };
    tx.execute(
        "INSERT INTO files (id,channel_id,name,meta,size,uploader_id,uploader_name,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, channel, text("name"), meta, size, me.id, request.actor_name, at],
    )
    .map_err(failed)?;
    let file = file_json(tx, "id=?1", &id)?
        .into_iter()
        .next()
        .ok_or_else(|| failed(()))?;
    out.viewers.push((
        channel.clone(),
        json!({"event":"files","channelId":channel}),
    ));
    out.reply.insert("file".into(), file);
    Ok(())
}

/// What is stored under an id, for someone allowed to fetch it.
fn download(
    tx: &Transaction<'_>,
    me: &mut Me,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let id = record["id"].as_str().unwrap_or("");
    let kind = record["kind"].as_str().unwrap_or("");
    let gone = |what: &str| ("not_found", format!("That {what} no longer exists."));
    let found: Option<(String, i64, String, String)> = match kind {
        _ if !request.storage => None,
        "files" | "attachments" => {
            let what = if kind == "files" {
                "file"
            } else {
                "attachment"
            };
            let sql = format!(
                "SELECT id,size,'application/octet-stream',name,channel_id FROM {kind} WHERE id=?1"
            );
            let row: Option<(String, i64, String, String, String)> = tx
                .query_row(&sql, [id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()
                .map_err(failed)?;
            match row {
                Some((id, size, kind, name, channel)) if me.can(&channel, Permission::View) => {
                    Some((id, size, kind, name))
                }
                _ => return Err(gone(what)),
            }
        }
        "emojis" => tx
            .query_row(
                "SELECT id,size,type,name FROM emojis WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(failed)?,
        // Only of a category this person is told of.
        "category-icons" => {
            let channels: Vec<String> = tx
                .prepare_cached("SELECT id FROM channels WHERE category_id=?1 AND kind!='thread'")
                .and_then(|mut s| s.query_map([id], |r| r.get(0))?.collect())
                .map_err(failed)?;
            let told = me.access.server().contains(Permission::ManageChannels)
                || channels
                    .iter()
                    .any(|channel| me.can(channel, Permission::View));
            let image = tx
                .query_row(
                    "SELECT image_file,image_size,image_type,'' FROM categories WHERE id=?1 AND image_file IS NOT NULL",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()
                .map_err(failed)?;
            match image.filter(|_| told) {
                Some(image) => Some(image),
                None => return Err(("not_found", "That category has no icon.".into())),
            }
        }
        // Everyone who connects may see the server's own icon.
        "server-icon" => {
            let image = crate::icon::stored(tx).map_err(failed)?;
            let (file, size, kind) =
                image.ok_or_else(|| ("not_found", crate::icon::NONE.to_owned()))?;
            Some((file, size, kind, String::new()))
        }
        _ => None,
    };
    let (file, size, kind_, name) = found.ok_or_else(|| {
        gone(match kind {
            "files" => "file",
            "attachments" => "attachment",
            _ => "emoji",
        })
    })?;
    out.reply.insert("file".into(), file.into());
    out.reply.insert("size".into(), size.into());
    out.reply.insert("type".into(), kind_.into());
    out.reply.insert("name".into(), name.into());
    Ok(())
}

/// What a client may send, as the 1.0.0 `hello` carried it: sizes in bytes,
/// zero where a kind of upload is turned off.
pub(crate) fn limits(tx: &Transaction<'_>) -> Result<Value, Refused> {
    let size = |key: &str, default: f64| {
        megabytes(tx, key, default).map(|bytes| {
            if bytes.is_finite() {
                bytes.max(0.0)
            } else {
                0.0
            }
        })
    };
    let file = size("maxFileMb", 100.0)?;
    let stored: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE key='spamMentions'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(failed)?;
    let mentions = stored.map_or(Some(10.0), |text| match text.trim() {
        "" => Some(0.0),
        text => text.parse::<f64>().ok(),
    });
    let mentions = mentions
        .filter(|n| n.is_finite() && *n >= 0.0)
        .unwrap_or(0.0);
    Ok(json!({
        "message": 2000,
        "bitrate": {"min": 16_000, "default": 64_000, "max": 128_000},
        "file": {"maxBytes": file, "enabled": file > 0.0},
        "attachments": {"image": size("maxImageMb", 10.0)?, "video": size("maxVideoMb", 50.0)?, "audio": size("maxAudioMb", 20.0)?},
        "mentions": {"users": 20, "roles": 5, "total": mentions},
        "pins": 50,
        "devices": 5,
    }))
}

/// A device unseen for this long is removed; one connected now counts as seen.
const DEVICE_EXPIRY: i64 = 90 * 24 * 60 * 60_000;

/// Housekeeping: attachments nobody sent, threads gone quiet, and devices
/// nobody has used for 90 days.
fn sweep(
    tx: &Transaction<'_>,
    connected: &[(String, u64)],
    out: &mut Applied,
) -> Result<(), Refused> {
    let at = now();
    for (device, _) in connected {
        tx.prepare_cached("UPDATE devices SET last_seen=?1 WHERE device_id=?2")
            .and_then(|mut s| s.execute(params![at, device]))
            .map_err(failed)?;
    }
    let stale: Vec<String> = tx
        .prepare_cached("DELETE FROM devices WHERE last_seen<?1 RETURNING device_id")
        .and_then(|mut s| s.query_map([at - DEVICE_EXPIRY], |r| r.get(0))?.collect())
        .map_err(failed)?;
    if !stale.is_empty() {
        for device in &stale {
            tx.execute("DELETE FROM epoch_wraps WHERE device_id=?1", [device])
                .map_err(failed)?;
        }
        let devices = crate::device::bundles(tx).map_err(failed)?;
        out.everyone
            .push(json!({"event":"devices","devices":devices}));
        // Every channel with text keys gets an epoch they cannot read.
        out.rekey = Some(None);
        crate::log::info(
            "e2ee",
            format!("Removed {} device(s) unseen for 90 days", stale.len()),
        );
    }
    let unsent: Vec<String> = tx
        .prepare_cached(
            "DELETE FROM attachments WHERE message_id IS NULL AND created_at<?1 RETURNING id",
        )
        .and_then(|mut s| s.query_map([at - UNSENT], |r| r.get(0))?.collect())
        .map_err(failed)?;
    out.remove.extend(unsent);
    let idle: Vec<String> = tx
        .prepare_cached("UPDATE channels SET archived=1 WHERE kind='thread' AND archived=0 AND COALESCE(active_at,created_at)<?1 RETURNING id")
        .and_then(|mut s| s.query_map([at - THREAD_IDLE], |r| r.get(0))?.collect())
        .map_err(failed)?;
    for id in idle {
        crate::messages::thread_changed(tx, &id, out)?;
    }
    Ok(())
}

pub(super) fn apply(
    tx: &Transaction<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    let record = &request.record;
    let op = record["op"].as_str().unwrap_or("");
    if op == "sweep" {
        return sweep(tx, &request.devices, out);
    }
    let id = i64::try_from(request.actor).map_err(failed)?;
    let mut me = Me {
        id,
        access: read_access(tx, id).map_err(failed)?,
    };
    match op {
        "upload.begin" => begin(tx, &mut me, request, out),
        "upload.end" => end(tx, &me, request, out),
        "download" => download(tx, &mut me, request, out),
        "files.list" => {
            let (channel, _) = me.visible(tx, &record["channelId"])?;
            let files = file_json(tx, "channel_id=?1 ORDER BY created_at DESC, id", &channel)?;
            let most = megabytes(tx, "maxFileMb", 100.0)?;
            let limit = json!({"maxBytes":most,"enabled":request.storage && most > 0.0});
            out.reply.insert("files".into(), files.into());
            out.reply.insert("limit".into(), limit);
            Ok(())
        }
        _ => {
            let gone = || ("not_found", "That file no longer exists.".to_owned());
            let file = match record["fileId"].as_str() {
                Some(id) => file_json(tx, "id=?1", id)?.into_iter().next(),
                None => None,
            };
            let file = file.ok_or_else(gone)?;
            let channel = file["channelId"].as_str().unwrap_or("").to_owned();
            if !me.can(&channel, Permission::View) {
                return Err(gone());
            }
            if file["uploader"]["id"].as_i64() != Some(me.id) {
                if !me.can(&channel, Permission::ManageText) {
                    return Err(("forbidden", "You can only delete your own files.".into()));
                }
                let detail = format!(
                    "{} from {}",
                    file["name"].as_str().unwrap_or(""),
                    file["uploader"]["username"].as_str().unwrap_or("")
                );
                tx.execute(
                    "INSERT INTO audit_log (at,actor,action,detail) VALUES (?1,?2,'file.delete',?3)",
                    params![now(), request.actor_name, detail],
                )
                .map_err(failed)?;
            }
            let id = file["id"].as_str().unwrap_or("").to_owned();
            tx.execute("DELETE FROM files WHERE id=?1", [&id])
                .map_err(failed)?;
            out.remove.push(id);
            out.viewers.push((
                channel.clone(),
                json!({"event":"files","channelId":channel}),
            ));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_loses_its_path_and_what_a_file_system_refuses() {
        let name = |text: &str| file_name(&json!(text)).ok();
        assert_eq!(
            name("C:\\Users\\ana\\notes?.txt").as_deref(),
            Some("notes.txt")
        );
        assert_eq!(name("../../etc/passwd").as_deref(), Some("passwd"));
        assert_eq!(name("  ..hidden\u{7}  ").as_deref(), Some("hidden"));
        assert_eq!(name("..."), None);
        assert_eq!(name("a/"), None);
        // Too long: cut by character, keeping a short extension.
        let long = format!("{}.tar.gz", "\u{1f600}".repeat(200));
        let cut: Vec<char> = name(&long).unwrap().chars().collect();
        assert_eq!(cut.len(), 120);
        assert_eq!(cut[117..].iter().collect::<String>(), ".gz");
        assert_eq!(name(&"x".repeat(130)).unwrap().len(), 120);
    }
}
