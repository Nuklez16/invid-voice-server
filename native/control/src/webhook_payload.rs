//! What a program outside posts to a webhook: Discord's Execute Webhook JSON,
//! held to Discord's limits. Every embed, and every part of one, is built
//! anew from the members named here and nothing is copied whole. So what is
//! sealed never has a member that only the server may set (`picture` and
//! `icon_picture`), nor one that can't be signed.
use serde_json::{Map, Value, json};

/// Lengths are in characters (code points), except the name's, which is held
/// to the same rule as a webhook's own.
const CONTENT: usize = 2000;
const NAME: usize = 80;
const EMBEDS: usize = 10;
const FIELDS: usize = 25;
const TITLE: usize = 256;
const DESCRIPTION: usize = 4096;
const FIELD_NAME: usize = 256;
const FIELD_VALUE: usize = 1024;
const FOOTER: usize = 2048;
const AUTHOR: usize = 256;
/// All the text of all embeds together.
const TOGETHER: usize = 6000;
const URL: usize = 2048;

/// Why a payload is refused: Discord's error code, and what is wrong with it.
pub(super) type Wrong = (u32, String);

/// Discord's codes for what can be wrong.
const FORM: u32 = 50035;
const EMPTY: u32 = 50006;
const NOT_JSON: u32 = 50109;

/// Where a picture the payload names is shown; embeds are counted from 0.
#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum Spot {
    /// The message's avatar (`avatar_url`).
    Avatar,
    Image(usize),
    Thumbnail(usize),
    AuthorIcon(usize),
    FooterIcon(usize),
}

/// A picture the payload names by its address, http or https.
#[derive(Debug, PartialEq)]
pub(super) struct Wanted {
    pub url: String,
    pub spot: Spot,
}

/// A payload that can be posted.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Payload {
    pub body: String,
    pub name: Option<String>,
    /// Rebuilt from the members known here; addresses of pictures stay in them.
    pub embeds: Vec<Value>,
    /// The pictures named, in the order they are met: the avatar first.
    pub pictures: Vec<Wanted>,
}

fn wrong<T>(message: String) -> Result<T, Wrong> {
    Err((FORM, message))
}

/// An optional text: absent, null and blank are the same.
fn text(value: &Value, at: &str, most: usize) -> Result<Option<String>, Wrong> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) if text.chars().count() > most => {
            wrong(format!("{at} must be {most} or fewer in length."))
        }
        Value::String(text) => Ok(Some(text.clone()).filter(|text| !text.trim().is_empty())),
        _ => wrong(format!("{at} must be a string.")),
    }
}

fn required(value: &Value, at: &str, most: usize) -> Result<String, Wrong> {
    text(value, at, most)?.map_or_else(|| wrong(format!("{at} is required.")), Ok)
}

/// Characters that show as nothing or turn the text around them, so that an
/// address could read as another one. Unicode's Default_Ignorable_Code_Point,
/// with the interlinear marks and the blank Braille pattern.
fn unseen(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
        | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// An optional web address, as it was written. One with a name or password
/// before its host is refused: `https://good.example@evil.example` is evil's.
fn url(value: &Value, at: &str) -> Result<Option<String>, Wrong> {
    let Some(url) = text(value, at, URL)? else {
        return Ok(None);
    };
    let rest = url.split_once("://").and_then(|(scheme, rest)| {
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            .then_some(rest)
    });
    let host = rest.is_some_and(|rest| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        !authority.is_empty() && !authority.starts_with(':') && !authority.contains('@')
    });
    let odd = |c: char| c.is_whitespace() || c.is_control() || c == '\\' || unseen(c);
    if !host || url.contains(odd) {
        return wrong(format!(
            "{at} must be an http or https URL, without a user name or invisible characters."
        ));
    }
    Ok(Some(url))
}

/// An optional object, null being none.
fn object<'a>(value: &'a Value, at: &str) -> Result<Option<&'a Value>, Wrong> {
    match value {
        Value::Null => Ok(None),
        Value::Object(_) => Ok(Some(value)),
        _ => wrong(format!("{at} must be an object.")),
    }
}

/// Up to `most` items, null being none.
fn list<'a>(value: &'a Value, at: &str, most: usize) -> Result<&'a [Value], Wrong> {
    match value {
        Value::Null => Ok(&[]),
        Value::Array(items) if items.len() > most => {
            wrong(format!("{at} must be {most} or fewer in length."))
        }
        Value::Array(items) => Ok(items),
        _ => wrong(format!("{at} must be an array.")),
    }
}

/// An ISO 8601 date and time, which is UTC if it names no offset, written the
/// one way applications are given: `2026-12-31T23:59:59.000Z`.
fn timestamp(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let digits = |from: usize, to: usize| -> Option<u16> {
        let part = bytes.get(from..to)?;
        (part.iter().all(u8::is_ascii_digit))
            .then(|| (part.iter()).fold(0, |n, d| n * 10 + u16::from(d - b'0')))
    };
    let small = |from: usize| digits(from, from + 2).map(|n| n as u8);
    let is = |at: usize, wanted: &[u8]| bytes.get(at).is_some_and(|b| wanted.contains(b));
    let year = digits(0, 4)?;
    if !is(4, b"-") || !is(7, b"-") {
        return None;
    }
    let month = time::Month::try_from(small(5)?).ok()?;
    let date = time::Date::from_calendar_date(year.into(), month, small(8)?).ok()?;
    let (mut clock, mut offset) = (time::Time::MIDNIGHT, 0);
    if bytes.len() > 10 {
        if !is(10, b"Tt ") || !is(13, b":") {
            return None;
        }
        let (hour, minute, mut at) = (small(11)?, small(14)?, 16);
        let (mut second, mut milli) = (0, 0);
        if is(at, b":") {
            second = small(at + 1)?;
            at += 3;
            if is(at, b".,") {
                let part = &bytes[at + 1..];
                let length = part.iter().take_while(|b| b.is_ascii_digit()).count();
                if !(1..=9).contains(&length) {
                    return None;
                }
                for place in 0..3 {
                    let digit = part[..length].get(place).map_or(0, |d| d - b'0');
                    milli = milli * 10 + u16::from(digit);
                }
                at += 1 + length;
            }
        }
        clock = time::Time::from_hms_milli(hour, minute, second, milli).ok()?;
        if is(at, b"Zz") {
            at += 1;
        } else if is(at, b"+-") {
            let (sign, hours) = (if bytes[at] == b'-' { -1 } else { 1 }, small(at + 1)?);
            at += 3;
            let mut minutes = 0;
            if at < bytes.len() {
                at += usize::from(is(at, b":"));
                minutes = small(at)?;
                at += 2;
            }
            if hours > 23 || minutes > 59 {
                return None;
            }
            offset = sign * (i64::from(hours) * 60 + i64::from(minutes));
        }
        if at != bytes.len() {
            return None;
        }
    }
    let at = time::PrimitiveDateTime::new(date, clock)
        .assume_utc()
        .checked_sub(time::Duration::minutes(offset))
        .filter(|at| (0..=9999).contains(&at.year()))?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.millisecond()
    ))
}

/// One embed, rebuilt from what is known of it. Its text is added to
/// `length`, and the pictures it names to `pictures`.
fn embed(
    given: &Value,
    index: usize,
    length: &mut usize,
    pictures: &mut Vec<Wanted>,
) -> Result<Value, Wrong> {
    let at = |field: &str| format!("embeds[{index}].{field}");
    let Some(given) = object(given, &format!("embeds[{index}]"))? else {
        return wrong(format!("embeds[{index}] must be an object."));
    };
    let mut out = Map::new();
    let mut count = |text: &str| *length += text.chars().count();
    for (field, most) in [("title", TITLE), ("description", DESCRIPTION)] {
        if let Some(text) = text(&given[field], &at(field), most)? {
            count(&text);
            out.insert(field.into(), text.into());
        }
    }
    // The author and the footer: a text, and a small picture beside it.
    for (field, name, most, spot) in [
        ("author", "name", AUTHOR, Spot::AuthorIcon(index)),
        ("footer", "text", FOOTER, Spot::FooterIcon(index)),
    ] {
        let Some(given) = object(&given[field], &at(field))? else {
            continue;
        };
        let text = required(&given[name], &at(&format!("{field}.{name}")), most)?;
        count(&text);
        let mut part = Map::from_iter([(name.to_owned(), text.into())]);
        if field == "author"
            && let Some(url) = url(&given["url"], &at("author.url"))?
        {
            part.insert("url".into(), url.into());
        }
        if let Some(icon) = url(&given["icon_url"], &at(&format!("{field}.icon_url")))? {
            part.insert("icon_url".into(), icon.clone().into());
            pictures.push(Wanted { url: icon, spot });
        }
        out.insert(field.into(), part.into());
    }
    let mut fields = Vec::new();
    for (n, field) in (list(&given["fields"], &at("fields"), FIELDS)?.iter()).enumerate() {
        let at = |part: &str| at(&format!("fields[{n}].{part}"));
        let name = required(&field["name"], &at("name"), FIELD_NAME)?;
        let value = required(&field["value"], &at("value"), FIELD_VALUE)?;
        let inline = match &field["inline"] {
            Value::Null => false,
            Value::Bool(inline) => *inline,
            _ => return wrong(format!("{} must be true or false.", at("inline"))),
        };
        count(&name);
        count(&value);
        fields.push(json!({"name":name,"value":value,"inline":inline}));
    }
    if !fields.is_empty() {
        out.insert("fields".into(), fields.into());
    }
    for (field, spot) in [
        ("image", Spot::Image(index)),
        ("thumbnail", Spot::Thumbnail(index)),
    ] {
        if let Some(given) = object(&given[field], &at(field))?
            && let Some(url) = url(&given["url"], &at(&format!("{field}.url")))?
        {
            out.insert(field.into(), json!({"url":url}));
            pictures.push(Wanted { url, spot });
        }
    }
    if out.is_empty() {
        return wrong(format!("embeds[{index}] has nothing to show."));
    }
    // What says nothing by itself.
    if let Some(url) = url(&given["url"], &at("url"))? {
        out.insert("url".into(), url.into());
    }
    match &given["color"] {
        Value::Null => {}
        // Some programs write a whole number as 255.0; no fraction is kept.
        colour => {
            let whole =
                (colour.as_f64()).filter(|n| n.fract() == 0.0 && (0.0..=16_777_215.0).contains(n));
            let Some(colour) = whole else {
                let at = at("color");
                return wrong(format!("{at} must be a whole number from 0 to 16777215."));
            };
            out.insert("color".into(), (colour as u32).into());
        }
    }
    if let Some(given) = text(&given["timestamp"], &at("timestamp"), 64)? {
        let Some(time) = timestamp(given.trim()) else {
            return wrong(format!(
                "{} must be an ISO 8601 date and time.",
                at("timestamp")
            ));
        };
        out.insert("timestamp".into(), time.into());
    }
    Ok(out.into())
}

/// Reads a payload, or says what is wrong with it. Members this server does
/// nothing with (`allowed_mentions`, `tts`, `flags`, `components`,
/// `attachments` and any other) are passed over.
pub(super) fn read(body: &[u8]) -> Result<Payload, Wrong> {
    let given = match serde_json::from_slice::<Value>(body) {
        Ok(given @ Value::Object(_)) => given,
        _ => {
            let message = "The request body contains invalid JSON.";
            return Err((NOT_JSON, message.into()));
        }
    };
    // Posted in the channel instead, it would be read by the wrong people.
    if text(&given["thread_name"], "thread_name", usize::MAX)?.is_some() {
        let message =
            "This server doesn't post in threads. Leave thread_name out to post in the channel.";
        return Err((0, message.into()));
    }
    // Apps clean what they show. Only NUL, which nothing shows, is taken out.
    let content = match &given["content"] {
        Value::String(content) => content.replace('\0', "").into(),
        other => other.clone(),
    };
    let mut payload = Payload {
        body: text(&content, "content", CONTENT)?.unwrap_or_default(),
        ..Payload::default()
    };
    if text(&given["username"], "username", usize::MAX)?.is_some() {
        let name = crate::structure::name_text(&given["username"], NAME, "username");
        payload.name = Some(name.map_err(|(_, message)| (FORM, message))?);
    }
    if let Some(url) = url(&given["avatar_url"], "avatar_url")? {
        payload.pictures.push(Wanted {
            url,
            spot: Spot::Avatar,
        });
    }
    let mut length = 0;
    for (index, given) in (list(&given["embeds"], "embeds", EMBEDS)?.iter()).enumerate() {
        let embed = embed(given, index, &mut length, &mut payload.pictures)?;
        payload.embeds.push(embed);
    }
    if length > TOGETHER {
        return wrong(format!(
            "The text of all embeds together must be {TOGETHER} or fewer in length."
        ));
    }
    if payload.body.is_empty() && payload.embeds.is_empty() {
        let message = "Cannot send an empty message: it needs content or embeds.";
        return Err((EMPTY, message.into()));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(payload: Value) -> Result<Payload, Wrong> {
        read(payload.to_string().as_bytes())
    }

    #[test]
    fn a_payload_made_for_discord_is_taken() {
        let payload = given(json!({
            "content":"Deployed \u{1f680}","username":" Git\u{202e}Hub\n","avatar_url":"https://example.org/a.png",
            "tts":true,"flags":4,"thread_name":"","allowed_mentions":{"parse":[]},"components":[1],"attachments":[],
            "embeds":[{
                "type":"rich","title":"Build 42","description":"Passed","url":"HTTPS://example.org/42?a=b#c",
                "color":3066993.0,"timestamp":"2026-12-31T23:59:59+01:00","picture":"mine","odd-name":0.5,
                "footer":{"text":"CI","icon_url":"http://example.org/f.png","icon_picture":"mine","proxy_icon_url":"x"},
                "author":{"name":"ana","url":"https://example.org/ana","icon_url":"https://example.org/i.png","icon_picture":"mine"},
                "image":{"url":"https://example.org/i.gif","picture":"mine","width":1.5},
                "thumbnail":{"url":"https://example.org/t.png"},
                "video":{"url":"x"},"provider":{"name":"x"},
                "fields":[{"name":"Took","value":"3 min","inline":true},{"name":"By","value":"ana","more":1}],
            },{"image":{"url":"https://example.org/only.png"}}],
        }))
        .unwrap();
        assert_eq!(payload.body, "Deployed \u{1f680}");
        assert_eq!(payload.name.as_deref(), Some("GitHub"));
        // Nothing unknown is kept, nor what only the server may say.
        assert_eq!(
            payload.embeds,
            [
                json!({
                    "title":"Build 42","description":"Passed","url":"HTTPS://example.org/42?a=b#c",
                    "color":3066993,"timestamp":"2026-12-31T22:59:59.000Z",
                    "footer":{"text":"CI","icon_url":"http://example.org/f.png"},
                    "author":{"name":"ana","url":"https://example.org/ana","icon_url":"https://example.org/i.png"},
                    "image":{"url":"https://example.org/i.gif"},"thumbnail":{"url":"https://example.org/t.png"},
                    "fields":[{"name":"Took","value":"3 min","inline":true},{"name":"By","value":"ana","inline":false}],
                }),
                json!({"image":{"url":"https://example.org/only.png"}}),
            ]
        );
        assert!(payload.embeds[0]["color"].is_u64());
        let wanted: Vec<(&str, Spot)> = (payload.pictures.iter())
            .map(|p| (p.url.rsplit('/').next().unwrap(), p.spot))
            .collect();
        assert_eq!(
            wanted,
            [
                ("a.png", Spot::Avatar),
                ("i.png", Spot::AuthorIcon(0)),
                ("f.png", Spot::FooterIcon(0)),
                ("i.gif", Spot::Image(0)),
                ("t.png", Spot::Thumbnail(0)),
                ("only.png", Spot::Image(1)),
            ]
        );
        // What programs leave empty is the same as left out.
        let blank = given(json!({"content":"hi","username":"","avatar_url":"","embeds":null}));
        let plain = Payload {
            body: "hi".into(),
            ..Payload::default()
        };
        assert_eq!(blank, Ok(plain));
    }

    #[test]
    fn only_members_that_are_known_are_kept_at_every_level() {
        let with = |mut part: Value| {
            for extra in ["picture", "icon_picture", "10", "9", "proxy_url", "a b"] {
                part[extra] = "mine".into();
            }
            part
        };
        let (at, text) = ("https://example.org/a", "x");
        let payload = given(json!({"embeds":[with(json!({
            "title":text,"description":text,"url":at,"color":1,"timestamp":"2026-01-02",
            "author":with(json!({"name":text,"url":at,"icon_url":at})),
            "footer":with(json!({"text":text,"icon_url":at})),
            "image":with(json!({"url":at})),
            "thumbnail":with(json!({"url":at})),
            "fields":[with(json!({"name":text,"value":text,"inline":true}))],
        }))]}))
        .unwrap();
        let embed = &payload.embeds[0];
        for (part, wanted) in [
            (
                embed,
                &[
                    "author",
                    "color",
                    "description",
                    "fields",
                    "footer",
                    "image",
                    "thumbnail",
                    "timestamp",
                    "title",
                    "url",
                ][..],
            ),
            (&embed["author"], &["icon_url", "name", "url"]),
            (&embed["footer"], &["icon_url", "text"]),
            (&embed["image"], &["url"]),
            (&embed["thumbnail"], &["url"]),
            (&embed["fields"][0], &["inline", "name", "value"]),
        ] {
            let mut kept: Vec<&String> = part.as_object().unwrap().keys().collect();
            kept.sort();
            assert_eq!(kept, wanted);
        }
    }

    #[test]
    fn an_address_that_reads_as_another_is_refused() {
        for bad in [
            "https://good.example@evil.example",
            "https://user:pass@example.org/a",
            "https://@example.org",
            "https://example.org/\u{202e}gpj.exe",
            "https://exam\u{200b}ple.org",
            "https://example.org/\u{2066}a",
            "https://example.org/\u{61c}",
            "https://example.org/\u{ad}",
            "https://example.org/\u{feff}a",
            "https://example.org/\u{e0041}",
            "https://example.org/a\0",
        ] {
            for (payload, at) in [
                (json!({"content":"x","avatar_url":bad}), "avatar_url"),
                (json!({"embeds":[{"title":"x","url":bad}]}), "embeds[0].url"),
                (
                    json!({"embeds":[{"author":{"name":"x","url":bad}}]}),
                    "embeds[0].author.url",
                ),
                (
                    json!({"embeds":[{"image":{"url":bad}}]}),
                    "embeds[0].image.url",
                ),
            ] {
                let (code, message) = given(payload).unwrap_err();
                assert!(
                    code == FORM && message.starts_with(at),
                    "{bad:?}: {message}"
                );
            }
        }
        for good in [
            "https://example.org/@ana",
            "https://example.org?to=a@b",
            "https://b\u{fc}cher.example/\u{1f680}",
            "http://[2001:db8::1]:8080/",
        ] {
            assert!(
                given(json!({"content":"x","avatar_url":good})).is_ok(),
                "{good}"
            );
        }
    }

    #[test]
    fn content_is_left_as_it_is_but_for_nul() {
        let body = |content: &str| given(json!({ "content": content })).map(|p| p.body);
        assert_eq!(
            body("a\0b\u{202e}c\u{200b}\n"),
            Ok("ab\u{202e}c\u{200b}\n".into())
        );
        assert_eq!(body(" \0\0").unwrap_err().0, EMPTY);
    }

    #[test]
    fn limits_are_discords() {
        let long = |n: usize| "\u{1f680}".repeat(n);
        let embed = |embed: Value| json!({ "embeds": [embed] });
        let field = |name: usize, value: usize| {
            embed(json!({"fields":[{"name":long(name),"value":long(value)}]}))
        };
        let fields = |n: usize| embed(json!({"fields":vec![json!({"name":"a","value":"b"}); n]}));
        let whole = |last: usize| json!({"embeds":[{"description":long(4096)},{"footer":{"text":long(last)}}]});
        for (most, more) in [
            (json!({"content":long(2000)}), json!({"content":long(2001)})),
            (
                json!({"content":"x","username":"n".repeat(80)}),
                json!({"content":"x","username":"n".repeat(81)}),
            ),
            (
                embed(json!({"title":long(256)})),
                embed(json!({"title":long(257)})),
            ),
            (
                embed(json!({"description":long(4096)})),
                embed(json!({"description":long(4097)})),
            ),
            (
                embed(json!({"footer":{"text":long(2048)}})),
                embed(json!({"footer":{"text":long(2049)}})),
            ),
            (
                embed(json!({"author":{"name":long(256)}})),
                embed(json!({"author":{"name":long(257)}})),
            ),
            (field(256, 1024), field(257, 1024)),
            (field(256, 1024), field(256, 1025)),
            (fields(25), fields(26)),
            (whole(1904), whole(1905)),
            (
                json!({"embeds":vec![json!({"title":"x"}); 10]}),
                json!({"embeds":vec![json!({"title":"x"}); 11]}),
            ),
            (
                embed(json!({"title":"x","color":16777215})),
                embed(json!({"title":"x","color":16777216})),
            ),
        ] {
            assert!(given(most).is_ok());
            assert_eq!(given(more).unwrap_err().0, FORM);
        }
    }

    #[test]
    fn what_can_not_be_posted_says_why() {
        for (payload, code, about) in [
            (json!([]), NOT_JSON, "JSON"),
            (json!({}), EMPTY, "empty"),
            (json!({"content":" \n","embeds":[]}), EMPTY, "empty"),
            (
                json!({"username":"CI","avatar_url":"https://example.org/a"}),
                EMPTY,
                "empty",
            ),
            (json!({"content":5}), FORM, "content"),
            (json!({"content":"x","thread_name":"y"}), 0, "thread_name"),
            (json!({"content":"x","thread_name":5}), FORM, "thread_name"),
            (
                json!({"content":"x","username":"\u{200b}"}),
                FORM,
                "username",
            ),
            (
                json!({"content":"x","avatar_url":"file:///etc/passwd"}),
                FORM,
                "avatar_url",
            ),
            (json!({"content":"x","embeds":{}}), FORM, "embeds"),
            (json!({"embeds":[null]}), FORM, "embeds[0]"),
            (
                json!({"embeds":[{"title":"x"},{"color":1}]}),
                FORM,
                "embeds[1]",
            ),
            (
                json!({"embeds":[{"title":"x","color":1.5}]}),
                FORM,
                "embeds[0].color",
            ),
            (
                json!({"embeds":[{"title":"x","color":-1}]}),
                FORM,
                "embeds[0].color",
            ),
            (
                json!({"embeds":[{"title":"x","color":"red"}]}),
                FORM,
                "embeds[0].color",
            ),
            (
                json!({"embeds":[{"title":"x","timestamp":"today"}]}),
                FORM,
                "embeds[0].timestamp",
            ),
            (
                json!({"embeds":[{"footer":{}}]}),
                FORM,
                "embeds[0].footer.text",
            ),
            (
                json!({"embeds":[{"author":{"url":"https://a"}}]}),
                FORM,
                "embeds[0].author.name",
            ),
            (
                json!({"embeds":[{"fields":[{"name":"a"}]}]}),
                FORM,
                "embeds[0].fields[0].value",
            ),
            (
                json!({"embeds":[{"fields":[7]}]}),
                FORM,
                "embeds[0].fields[0].name",
            ),
            (
                json!({"embeds":[{"fields":[{"name":"a","value":"b","inline":1}]}]}),
                FORM,
                "embeds[0].fields[0].inline",
            ),
        ] {
            let (found, message) = given(payload.clone()).unwrap_err();
            assert!(
                found == code && message.contains(about),
                "{payload}: {message}"
            );
        }
        assert_eq!(read(b"{\"content\":").unwrap_err().0, NOT_JSON);
        for bad in [
            "javascript:alert(1)",
            "attachment://a.png",
            "//example.org",
            "https://",
            "https:///path",
            "https://:80/",
            "https://a b",
            "https://a\\@b",
            "https://a/\u{7}",
        ] {
            let refused = given(json!({"embeds":[{"title":"x","url":bad}]}));
            assert_eq!(refused.unwrap_err().0, FORM, "{bad}");
        }
    }

    #[test]
    fn times_are_written_one_way() {
        for (text, wanted) in [
            ("2026-01-02T03:04:05Z", "2026-01-02T03:04:05.000Z"),
            ("2026-01-02T03:04:05.123456789Z", "2026-01-02T03:04:05.123Z"),
            ("2026-01-02 03:04:05.5", "2026-01-02T03:04:05.500Z"),
            ("2026-01-02T03:04-0530", "2026-01-02T08:34:00.000Z"),
            ("2026-01-01T00:30:00+01", "2025-12-31T23:30:00.000Z"),
            ("2024-02-29", "2024-02-29T00:00:00.000Z"),
        ] {
            assert_eq!(timestamp(text).as_deref(), Some(wanted), "{text}");
        }
        for bad in [
            "",
            "2026",
            "2026-02-29",
            "2026-13-01",
            "2026-01-02T",
            "2026-01-02T24:00:00Z",
            "2026-01-02T03:04:05.Z",
            "2026-01-02T03:04:05Zx",
            "2026-01-02T03:04:05+1",
            "2026-01-02T03:04:05+25:00",
            "0000-01-01T00:00:00+01:00",
            "2026-01-0\u{e9}T00:00",
        ] {
            assert_eq!(timestamp(bad), None, "{bad}");
        }
    }
}
