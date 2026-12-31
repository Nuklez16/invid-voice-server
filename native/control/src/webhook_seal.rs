//! What a webhook's message looks like on the wire (docs/e2ee.md, "Webhook
//! messages"): sealed with the channel's own text key and signed by the
//! webhook device. Applications open these bytes, so nothing here may change
//! without a new version; tests/webhook-v3.json holds one message in full.
use crate::history::{Keys, hkdf384, seal};
use aws_lc_rs::digest::{SHA256, digest};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};

/// The most bytes of ciphertext, its 16-byte tag included, as for any message.
const CT_MAX: usize = 12_288;
/// Deeper than any embed goes.
const DEPTH: usize = 8;

/// Where a message is and whose, which its ciphertext and signature are bound to.
pub(super) struct Place<'a> {
    pub channel: &'a str,
    pub epoch: u64,
    /// The webhook's id.
    pub author: i64,
}

pub(super) struct Content<'a> {
    /// 16 random bytes in base64url.
    pub uid: &'a str,
    pub body: &'a str,
    pub sent_at: i64,
    /// The name this one message goes under, if not the webhook's own.
    pub name: Option<&'a str>,
    /// The id of the one of `pictures` shown as its avatar.
    pub avatar: Option<&'a str>,
    pub embeds: &'a [Value],
    /// Each `{ id, key, iv, type, size }`.
    pub pictures: &'a [Value],
}

#[derive(Debug, PartialEq)]
pub(super) enum Unsealed {
    TooLarge,
    /// An embed or a picture is not in a form that can be signed.
    Shape,
    Failed,
}

/// JSON that reads the same however it was built: no spaces, members sorted by
/// name, and only whole numbers that are exact in every application. A picture
/// it names must be one of `pictures`, by id.
fn canonical(
    value: &Value,
    pictures: &[&str],
    depth: usize,
    out: &mut String,
) -> Result<(), Unsealed> {
    if depth > DEPTH {
        return Err(Unsealed::Shape);
    }
    match value {
        Value::Number(number) => {
            let exact = number
                .as_i64()
                .filter(|n| n.unsigned_abs() < 1 << 53)
                .ok_or(Unsealed::Shape)?;
            out.push_str(&exact.to_string());
        }
        Value::Array(list) => {
            out.push('[');
            for (at, item) in list.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                canonical(item, pictures, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(fields) => {
            let mut fields: Vec<(&String, &Value)> = fields.iter().collect();
            fields.sort_by_key(|(name, _)| *name);
            out.push('{');
            for (at, (name, item)) in fields.into_iter().enumerate() {
                // Plain names sort the same by bytes, code points and UTF-16,
                // but JavaScript puts those that are numbers first, by value.
                let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
                if name.bytes().all(|b| b.is_ascii_digit()) || !name.bytes().all(plain) {
                    return Err(Unsealed::Shape);
                }
                let names_one = matches!(name.as_str(), "picture" | "icon_picture");
                if names_one && !item.is_null() && !listed(pictures, item.as_str()) {
                    return Err(Unsealed::Shape);
                }
                if at > 0 {
                    out.push(',');
                }
                out.push_str(&format!("\"{name}\":"));
                canonical(item, pictures, depth + 1, out)?;
            }
            out.push('}');
        }
        // Text, true, false and null are written one way only.
        plain => out.push_str(&plain.to_string()),
    }
    Ok(())
}

/// Whether `id` is that of one of the message's pictures.
fn listed(pictures: &[&str], id: Option<&str>) -> bool {
    id.is_some_and(|id| pictures.contains(&id))
}

/// The embeds and pictures as they are signed.
struct Parts {
    embeds: String,
    pictures: Vec<Value>,
}

impl Parts {
    fn of(content: &Content<'_>) -> Result<Self, Unsealed> {
        let ids: Vec<&str> = (content.pictures.iter())
            .filter_map(|picture| picture["id"].as_str())
            .collect();
        if content.avatar.is_some() && !listed(&ids, content.avatar) {
            return Err(Unsealed::Shape);
        }
        let mut embeds = String::new();
        canonical(&content.embeds.into(), &ids, 0, &mut embeds)?;
        let mut pictures = Vec::new();
        for picture in content.pictures {
            let text = |field: &str| picture[field].as_str().ok_or(Unsealed::Shape);
            let size = (picture["size"].as_u64())
                .filter(|size| *size < 1 << 53)
                .ok_or(Unsealed::Shape)?;
            pictures.push(json!([
                text("id")?,
                text("key")?,
                text("iv")?,
                text("type")?,
                size
            ]));
        }
        Ok(Self { embeds, pictures })
    }
}

/// What the webhook device signs.
fn signed(place: &Place<'_>, content: &Content<'_>, parts: &Parts) -> Vec<u8> {
    let fields = format!(
        "[3,{},{},[{},{}],{},{}]",
        json!(content.body),
        content.sent_at,
        json!(content.name),
        json!(content.avatar),
        parts.embeds,
        json!(parts.pictures)
    );
    let mut bytes = format!(
        "invid-webhook-sig-v1\0{}\0{}\0{}\0{}\0",
        place.channel, place.epoch, place.author, content.uid
    )
    .into_bytes();
    bytes.extend(digest(&SHA256, fields.as_bytes()).as_ref());
    bytes
}

/// What the ciphertext is bound to.
fn outside(place: &Place<'_>, device: &str) -> Vec<u8> {
    json!([
        "invid-webhook-v1",
        place.channel,
        place.epoch,
        place.author,
        device
    ])
    .to_string()
    .into_bytes()
}

/// The channel's text key for an epoch, from its secret.
pub(super) fn text_key(place: &Place<'_>, secret: &[u8; 32]) -> zeroize::Zeroizing<[u8; 32]> {
    let info = format!("invid-e2ee-v1 text\0{}\0{}", place.channel, place.epoch);
    hkdf384(secret, info.as_bytes())
}

fn plaintext(keys: &Keys, place: &Place<'_>, content: &Content<'_>) -> Result<String, Unsealed> {
    let parts = Parts::of(content)?;
    let sig = keys
        .sign(&signed(place, content, &parts))
        .map_err(|_| Unsealed::Failed)?;
    let pictures: Vec<String> = (parts.pictures.iter())
        .map(|p| {
            format!(
                "{{\"id\":{},\"key\":{},\"iv\":{},\"type\":{},\"size\":{}}}",
                p[0], p[1], p[2], p[3], p[4]
            )
        })
        .collect();
    Ok(format!(
        "{{\"v\":3,\"uid\":{},\"body\":{},\"sentAt\":{},\"webhook\":{{\"name\":{},\"avatar\":{}}},\"embeds\":{},\"pictures\":[{}],\"sig\":{}}}",
        json!(content.uid),
        json!(content.body),
        content.sent_at,
        json!(content.name),
        json!(content.avatar),
        parts.embeds,
        pictures.join(","),
        json!(sig)
    ))
}

/// The `sealed` of a message, version 3. `iv` must be new for every message.
pub(super) fn message(
    keys: &Keys,
    secret: &[u8; 32],
    place: &Place<'_>,
    content: &Content<'_>,
    iv: [u8; 12],
) -> Result<Value, Unsealed> {
    let plain = plaintext(keys, place, content)?;
    if plain.len() + 16 > CT_MAX {
        return Err(Unsealed::TooLarge);
    }
    let ct = seal(
        &text_key(place, secret),
        iv,
        &outside(place, &keys.device),
        plain.as_bytes(),
    )
    .map_err(|_| Unsealed::Failed)?;
    Ok(
        json!({"v":3,"epoch":place.epoch,"device":keys.device,"iv":B64.encode(iv),"ct":B64.encode(ct)}),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

    /// Opens a message as an application does, with only what it is given:
    /// the epoch's secret, the device's bundle and the message's outside.
    pub(crate) fn opened(
        bundle: &Value,
        secret: &[u8; 32],
        place: &Place<'_>,
        sealed: &Value,
    ) -> Option<Value> {
        let bytes = |value: &Value| B64.decode(value.as_str()?).ok();
        if sealed["v"] != 3
            || sealed["epoch"] != place.epoch
            || sealed["device"] != bundle["deviceId"]
        {
            return None;
        }
        let plain = crate::history::open(
            &text_key(place, secret),
            bytes(&sealed["iv"])?.try_into().ok()?,
            &outside(place, sealed["device"].as_str()?),
            &bytes(&sealed["ct"])?,
        )
        .ok()?;
        let plain: Value = serde_json::from_slice(&plain).ok()?;
        let content = Content {
            uid: plain["uid"].as_str()?,
            body: plain["body"].as_str()?,
            sent_at: plain["sentAt"].as_i64()?,
            name: plain["webhook"]["name"].as_str(),
            avatar: plain["webhook"]["avatar"].as_str(),
            embeds: plain["embeds"].as_array()?,
            pictures: plain["pictures"].as_array()?,
        };
        let parts = Parts::of(&content).ok()?;
        UnparsedPublicKey::new(&ED25519, bytes(&bundle["ed25519"])?)
            .verify(&signed(place, &content, &parts), &bytes(&plain["sig"])?)
            .ok()?;
        (plain["v"] == 3).then_some(plain)
    }

    /// Made by a separate implementation (Node's crypto), not by this code.
    #[test]
    fn the_checked_in_message_is_sealed_and_opened_byte_for_byte() {
        let vector: Value = serde_json::from_str(include_str!("../tests/webhook-v3.json")).unwrap();
        let keys = Keys::parse(&vector["device"].to_string()).unwrap();
        let bytes = |name: &str| B64.decode(vector[name].as_str().unwrap()).unwrap();
        let secret: [u8; 32] = bytes("epochSecret").try_into().unwrap();
        let input = &vector["content"];
        let content = Content {
            uid: input["uid"].as_str().unwrap(),
            body: input["body"].as_str().unwrap(),
            sent_at: input["sentAt"].as_i64().unwrap(),
            name: input["webhook"]["name"].as_str(),
            avatar: input["webhook"]["avatar"].as_str(),
            embeds: input["embeds"].as_array().unwrap(),
            pictures: input["pictures"].as_array().unwrap(),
        };
        let place = Place {
            channel: vector["channelId"].as_str().unwrap(),
            epoch: vector["epoch"].as_u64().unwrap(),
            author: vector["authorId"].as_i64().unwrap(),
        };
        assert_eq!(text_key(&place, &secret).to_vec(), bytes("textKey"));
        assert_eq!(
            String::from_utf8(outside(&place, &keys.device)).unwrap(),
            vector["aad"]
        );
        let parts = Parts::of(&content).unwrap();
        assert_eq!(signed(&place, &content, &parts), bytes("signed"));
        assert_eq!(
            plaintext(&keys, &place, &content).unwrap(),
            vector["plaintext"]
        );
        let iv = bytes("iv").try_into().unwrap();
        let sealed = message(&keys, &secret, &place, &content, iv).unwrap();
        assert_eq!(sealed, vector["sealed"]);

        let open = |place: &Place<'_>, sealed: &Value| {
            opened(&vector["device"]["bundle"], &secret, place, sealed)
        };
        let plain = open(&place, &vector["sealed"]).unwrap();
        assert_eq!(plain["sig"], vector["sig"]);
        // Bound to its place, and to every field.
        for other in [
            Place {
                channel: "ch_other",
                ..place
            },
            Place { epoch: 8, ..place },
            Place {
                author: place.author + 1,
                ..place
            },
        ] {
            assert!(open(&other, &sealed).is_none());
        }
        for change in [
            json!({"body":"x"}),
            json!({"sentAt":1}),
            json!({"uid":"AAAAAAAAAAAAAAAAAAAAAA"}),
            json!({"webhook":{"name":"x","avatar":plain["webhook"]["avatar"]}}),
            json!({"webhook":{"name":plain["webhook"]["name"],"avatar":null}}),
            json!({"embeds":[]}),
            json!({"pictures":[]}),
        ] {
            let mut forged = plain.clone();
            for (field, value) in change.as_object().unwrap() {
                forged[field] = value.clone();
            }
            let ct = seal(
                &text_key(&place, &secret),
                iv,
                &outside(&place, &keys.device),
                forged.to_string().as_bytes(),
            )
            .unwrap();
            let mut sealed = sealed.clone();
            sealed["ct"] = B64.encode(ct).into();
            assert!(open(&place, &sealed).is_none(), "{change}");
        }
    }

    #[test]
    fn a_picture_is_named_only_if_it_is_listed() {
        let made = |avatar: Option<&str>, embed: Value, size: u64| {
            let pictures = [json!({"id":"one","key":"k","iv":"i","type":"image/png","size":size})];
            Parts::of(&Content {
                uid: "AAAAAAAAAAAAAAAAAAAAAA",
                body: "",
                sent_at: 1,
                name: None,
                avatar,
                embeds: &[embed],
                pictures: &pictures,
            })
            .map(|_| ())
        };
        let (none, last) = (json!({}), (1 << 53) - 1);
        assert_eq!(made(Some("one"), none.clone(), last), Ok(()));
        assert_eq!(made(Some("two"), none.clone(), 1), Err(Unsealed::Shape));
        assert_eq!(made(None, none, last + 1), Err(Unsealed::Shape));
        for name in ["picture", "icon_picture"] {
            for (value, wanted) in [
                (json!("one"), Ok(())),
                (json!(null), Ok(())),
                (json!("two"), Err(Unsealed::Shape)),
                (json!(["one"]), Err(Unsealed::Shape)),
                (json!(1), Err(Unsealed::Shape)),
            ] {
                // At any depth.
                let inside = json!({"footer":{name:value.clone()}});
                assert_eq!(made(None, json!({name:value}), 1), wanted, "{name}");
                assert_eq!(made(None, inside, 1), wanted, "{name}");
            }
        }
    }

    #[test]
    fn a_message_is_held_to_its_size_in_bytes_and_to_what_can_be_signed() {
        let (keys, _) = Keys::create((1 << 53) - 1, 1).unwrap();
        let place = Place {
            channel: "ch_a",
            epoch: 1,
            author: 1 << 52,
        };
        let made = |body: &str, embeds: &[Value]| {
            let content = Content {
                uid: "AAAAAAAAAAAAAAAAAAAAAA",
                body,
                sent_at: 1,
                name: None,
                avatar: None,
                embeds,
                pictures: &[],
            };
            message(&keys, &[1; 32], &place, &content, [0; 12])
        };
        let size = |sealed: &Value| B64.decode(sealed["ct"].as_str().unwrap()).unwrap().len();
        let room = CT_MAX - size(&made("", &[]).unwrap());
        assert_eq!(size(&made(&"a".repeat(room), &[]).unwrap()), CT_MAX);
        assert_eq!(made(&"a".repeat(room + 1), &[]), Err(Unsealed::TooLarge));
        // Two bytes each, so half as many.
        assert!(made(&"\u{e9}".repeat(room / 2), &[]).is_ok());
        assert_eq!(
            made(&"\u{e9}".repeat(room / 2 + 1), &[]),
            Err(Unsealed::TooLarge)
        );
        let mut deep = json!(1);
        for _ in 0..DEPTH {
            deep = json!([deep]);
        }
        for bad in [
            json!({"color":1.5}),
            json!({"color":1e3}),
            json!({"color":9_007_199_254_740_992u64}),
            json!({"na me":1}),
            json!({"":1}),
            json!({"10":1,"9":1}),
            json!({"a":{"0":1}}),
            deep,
        ] {
            assert_eq!(
                made("", std::slice::from_ref(&bad)),
                Err(Unsealed::Shape),
                "{bad}"
            );
        }
    }
}
