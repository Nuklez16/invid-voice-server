//! Slash commands (feature `command`): what each bot says it can be asked to
//! do, and the message that asks it. Such a message is sealed like any other;
//! beside it the sender names the bot and the command, which this server
//! checks and tells everyone who gets it.
use crate::{
    admin::{Actor, Applied, Request, audit, failed},
    device::Refused,
    permissions::{Permission, read_access},
    structure::name_text,
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Commands one bot may have, and options one command may have.
const MOST: usize = 50;
const OPTIONS: usize = 10;
/// The longest description, in UTF-16 units.
const DESCRIPTION: usize = 100;
/// The longest list, in bytes as it is stored: every application gets them all.
const LIST_MAX: usize = 32 * 1024;
/// The longest lists of all bots together.
const TOTAL_MAX: usize = 256 * 1024;
const TYPES: [&str; 6] = ["string", "integer", "boolean", "user", "channel", "role"];

/// Every bot's commands, as the applications are told of them. Each reading is
/// numbered, since what was read first may arrive last.
#[derive(Clone)]
pub(super) struct Listed {
    pub order: u64,
    pub record: Arc<Value>,
}

impl Default for Listed {
    fn default() -> Self {
        Self {
            order: 0,
            record: Arc::new(record(Vec::new())),
        }
    }
}

impl Listed {
    /// Takes the place of an older reading. Says whether it tells of anything
    /// else than that did.
    pub fn follow(&mut self, newer: Self) -> bool {
        if newer.order <= self.order {
            return false;
        }
        let changed = newer.record != self.record;
        *self = newer;
        changed
    }
}

fn record(bots: Vec<Value>) -> Value {
    json!({"event":"commands","bots":bots})
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Refused> {
    Err(("invalid", message.into()))
}

/// The name of a command or an option: what someone types.
fn name(value: &Value, what: &str) -> Result<String, Refused> {
    let plain = |b: u8| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-');
    match value.as_str() {
        Some(name) if (1..=32).contains(&name.len()) && name.bytes().all(plain) => {
            Ok(name.to_owned())
        }
        _ => invalid(format!(
            "{what} is 1 to 32 characters: a to z, 0 to 9, _ and -."
        )),
    }
}

fn option(value: &Value) -> Result<Value, Refused> {
    let name = name(&value["name"], "An option's name")?;
    let description = name_text(
        &value["description"],
        DESCRIPTION,
        "An option's description",
    )?;
    let Some(kind) = value["type"].as_str().filter(|kind| TYPES.contains(kind)) else {
        return invalid(format!("An option's type is one of {}.", TYPES.join(", ")));
    };
    let required = match &value["required"] {
        Value::Null => false,
        Value::Bool(required) => *required,
        _ => return invalid("An option is required or not: true or false."),
    };
    Ok(json!({"name":name,"description":description,"type":kind,"required":required}))
}

fn command(value: &Value) -> Result<Value, Refused> {
    let name = name(&value["name"], "A command's name")?;
    let description = name_text(
        &value["description"],
        DESCRIPTION,
        "A command's description",
    )?;
    let none = Vec::new();
    let given = match &value["options"] {
        Value::Null => &none,
        Value::Array(options) if options.len() <= OPTIONS => options,
        _ => return invalid(format!("A command can have up to {OPTIONS} options.")),
    };
    let options = given.iter().map(option).collect::<Result<Vec<_>, _>>()?;
    if !distinct(&options) {
        return invalid(format!("Two options of {name} have the same name."));
    }
    Ok(json!({"name":name,"description":description,"options":options}))
}

fn distinct(named: &[Value]) -> bool {
    let names: HashSet<_> = named.iter().map(|each| each["name"].as_str()).collect();
    names.len() == named.len()
}

/// `command.set`: a bot's whole list, in place of the one it had.
pub(super) fn set(
    tx: &Transaction<'_>,
    actor: &Actor<'_>,
    request: &Request,
    out: &mut Applied,
) -> Result<(), Refused> {
    if request.panel || !crate::bot::is(request.actor) {
        return Err(("forbidden", "Only a bot sets its commands.".into()));
    }
    let id = i64::try_from(request.actor).map_err(failed)?;
    let list = match &request.record["commands"] {
        Value::Array(list) if list.len() <= MOST => {
            list.iter().map(command).collect::<Result<Vec<_>, _>>()?
        }
        _ => return invalid(format!("A bot can have up to {MOST} commands, in a list.")),
    };
    if !distinct(&list) {
        return invalid("Two commands have the same name.");
    }
    let count = list.len();
    let list = Value::from(list);
    let stored = list.to_string();
    if stored.len() > LIST_MAX {
        return Err((
            "too_large",
            "A bot's commands can be up to 32 KB together.".into(),
        ));
    }
    let others: i64 = tx
        .query_row(
            "SELECT COALESCE(SUM(length(CAST(commands AS BLOB))),0) FROM bots WHERE deleted_at IS NULL AND id!=?1",
            [id],
            |r| r.get(0),
        )
        .map_err(failed)?;
    if stored.len() as i64 + others > TOTAL_MAX as i64 {
        return Err((
            "too_large",
            "The commands of this server's bots can be up to 256 KB together.".into(),
        ));
    }
    let changed = tx
        .execute(
            "UPDATE bots SET commands=?1 WHERE id=?2 AND deleted_at IS NULL AND commands!=?1",
            params![stored, id],
        )
        .map_err(failed)?;
    if changed > 0 {
        let plural = if count == 1 { "" } else { "s" };
        audit(
            tx,
            actor,
            "command.set",
            &format!("{count} command{plural}"),
        )?;
        out.commands = Some(all(tx)?);
    }
    out.reply.insert("commands".into(), list);
    Ok(())
}

/// Every bot that has commands, oldest first. Only the database's own thread
/// asks, so the numbers go up in the order in which things were changed.
pub(super) fn all(tx: &Transaction<'_>) -> Result<Listed, Refused> {
    static ORDER: AtomicU64 = AtomicU64::new(1);
    let rows: Vec<(i64, String, String)> = tx
        .prepare_cached(
            "SELECT id,name,commands FROM bots WHERE deleted_at IS NULL AND commands!='[]' ORDER BY id",
        )
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect()
        })
        .map_err(failed)?;
    let bots = (rows.into_iter())
        .map(|(id, name, commands)| {
            let commands: Value = serde_json::from_str(&commands).map_err(failed)?;
            Ok(json!({"id":id,"name":name,"commands":commands}))
        })
        .collect::<Result<_, Refused>>()?;
    Ok(Listed {
        order: ORDER.fetch_add(1, Ordering::Relaxed),
        record: Arc::new(record(bots)),
    })
}

/// The command a message is sent with, as it is stored and told: a bot that is
/// there, has that command and can see the channel.
pub(super) fn asked(tx: &Transaction<'_>, wanted: &Value, channel: &str) -> Result<Value, Refused> {
    let (Some(bot), Some(name)) = (wanted["bot"].as_i64(), wanted["name"].as_str()) else {
        return invalid("A command names a bot and one of its commands.");
    };
    let found: Option<(String, String)> = tx
        .prepare_cached("SELECT name,commands FROM bots WHERE id=?1 AND deleted_at IS NULL")
        .and_then(|mut s| {
            s.query_row([bot], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()
        })
        .map_err(failed)?;
    let Some((title, commands)) = found else {
        return Err(("not_found", "That bot no longer exists.".into()));
    };
    let commands: Vec<Value> = serde_json::from_str(&commands).map_err(failed)?;
    if commands.iter().all(|command| command["name"] != name) {
        return Err(("not_found", format!("{title} no longer has that command.")));
    }
    let mut access = read_access(tx, bot).map_err(failed)?;
    if !(access.channel(channel)).is_some_and(|grants| grants.contains(Permission::View)) {
        return Err(("not_found", format!("{title} can't see this channel.")));
    }
    Ok(json!({"bot":bot,"name":name}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        admin::tests::{Done, ask, audited, server},
        messages::State,
    };
    use rusqlite::Connection;

    const BOT: i64 = 1 << 52;

    fn did(db: &mut Connection, actor: i64, record: Value) -> Result<Done, Refused> {
        ask(db, &mut State::default(), actor, record)
    }

    fn set(db: &mut Connection, commands: Value) -> Result<Done, Refused> {
        did(db, BOT, json!({"op":"command.set","commands":commands}))
    }

    #[test]
    fn a_bot_sets_its_commands_and_nobody_else_does() {
        let (dir, mut db) = server();
        did(&mut db, 1, json!({"op":"bot.create","name":"Helper"})).unwrap();
        let roll = json!({"name":"roll","description":" Roll\n dice ","secret":1,
            "options":[{"name":"sides","description":"How many","type":"integer","required":true},
                {"name":"for","description":"Who","type":"user"}]});
        let kept = json!([{"name":"roll","description":"Roll dice",
            "options":[{"name":"sides","description":"How many","type":"integer","required":true},
                {"name":"for","description":"Who","type":"user","required":false}]}]);
        let by_admin = json!({"op":"command.set","commands":[roll]});
        assert_eq!(did(&mut db, 1, by_admin).unwrap_err().0, "forbidden");
        for _ in 0..2 {
            assert_eq!(set(&mut db, json!([roll])).unwrap().reply["commands"], kept);
        }
        let ping = json!({"name":"ping","description":"p"});
        let option = |name: &str, kind: &str| json!({"name":name,"description":"d","type":kind});
        let with = |options: Vec<Value>| json!([{"name":"x","description":"d","options":options}]);
        for wrong in [
            Value::Null,
            json!({"name":"roll"}),
            vec![ping.clone(); 2].into(),
            (0..51)
                .map(|n| json!({"name":n.to_string(),"description":"d"}))
                .collect(),
            json!([{"name":"Roll","description":"d"}]),
            json!([{"name":"","description":"d"}]),
            json!([{"name":"x".repeat(33),"description":"d"}]),
            json!([{"name":"x","description":""}]),
            json!([{"name":"x","description":"d".repeat(101)}]),
            json!([{"name":"x"}]),
            with(vec![option("a", "float")]),
            with(vec![option("a b", "string")]),
            with(vec![option("a", "string"); 2]),
            with((0..11).map(|n| option(&n.to_string(), "string")).collect()),
            with(vec![
                json!({"name":"a","description":"d","type":"string","required":1}),
            ]),
        ] {
            assert_eq!(
                set(&mut db, wrong.clone()).unwrap_err().0,
                "invalid",
                "{wrong}"
            );
        }
        let large: Value = (0..50)
            .map(|n| {
                let options: Vec<Value> = (0..10)
                    .map(|o| json!({"name":o.to_string(),"description":"d".repeat(100),"type":"string"}))
                    .collect();
                json!({"name":n.to_string(),"description":"d","options":options})
            })
            .collect();
        assert_eq!(set(&mut db, large).unwrap_err().0, "too_large");
        let tx = db.transaction().unwrap();
        assert_eq!(
            all(&tx).unwrap().record["bots"],
            json!([{"id":BOT,"name":"Helper","commands":kept}])
        );
        drop(tx);
        set(&mut db, json!([])).unwrap();
        let tx = db.transaction().unwrap();
        assert_eq!(all(&tx).unwrap().record, Listed::default().record);
        drop(tx);
        assert_eq!(
            audited(&db)[1..],
            [
                "Helper (bot)|command.set|1 command".to_owned(),
                "Helper (bot)|command.set|0 commands".to_owned()
            ]
        );
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A list of about 26 KB, which `mark` tells from another.
    fn long(mark: &str) -> Value {
        (0..25)
            .map(|n| {
                let options: Vec<Value> = (0..6)
                    .map(|o| json!({"name":o.to_string(),"description":"d".repeat(100),"type":"string"}))
                    .collect();
                json!({"name":format!("{mark}{n}"),"description":"d","options":options})
            })
            .collect()
    }

    #[test]
    fn all_bots_together_have_only_so_many_commands() {
        let (dir, mut db) = server();
        let mut refused = None;
        for n in 0..20 {
            let name = format!("Bot {n}");
            did(&mut db, 1, json!({"op":"bot.create","name":name})).unwrap();
            let record = json!({"op":"command.set","commands":long("a")});
            if let Err((code, _)) = did(&mut db, BOT + n, record) {
                refused = Some((n, code));
                break;
            }
        }
        let (at, code) = refused.unwrap();
        assert_eq!(code, "too_large");
        assert!((8..12).contains(&at), "{at}");
        // One that has a list may change it, and one deleted makes room.
        set(&mut db, long("b")).unwrap();
        did(&mut db, 1, json!({"op":"bot.delete","botId":BOT})).unwrap();
        let record = json!({"op":"command.set","commands":long("a")});
        did(&mut db, BOT + at, record).unwrap();
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_list_that_was_read_before_another_does_not_replace_it() {
        let (dir, mut db) = server();
        did(&mut db, 1, json!({"op":"bot.create","name":"Helper"})).unwrap();
        let mut read = |name: &str| {
            set(&mut db, json!([{"name":name,"description":"d"}])).unwrap();
            all(&db.transaction().unwrap()).unwrap()
        };
        let (first, second) = (read("one"), read("two"));
        let mut kept = Listed::default();
        assert!(kept.follow(second.clone()));
        assert!(!kept.follow(first));
        assert_eq!(kept.record, second.record);
        // The same again is no news.
        assert!(!kept.follow(read("two")));
        assert!(kept.follow(read("three")));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
