//! Text keys as an application handles them (docs/e2ee.md), for tests: it
//! makes and shares epochs, the webhook device included where a webhook
//! posts, writes messages, and opens and checks them. Written from the document
//! and apart from the server's own code, so that each checks the other.
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, PrivateKey, UnparsedPublicKey, X25519},
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, ED25519, Ed25519KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use libcrux_ml_kem::mlkem768;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The `userId` of the webhook device's bundle.
const WEBHOOK_USER: u64 = 9_007_199_254_740_991;

fn bytes<const N: usize>(value: &Value) -> Option<[u8; N]> {
    B64.decode(value.as_str()?).ok()?.try_into().ok()
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    SystemRandom::new().fill(&mut out).unwrap();
    out
}

fn hkdf(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let extracted = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA384, &[0; 48]), ikm);
    let key = hmac::Key::new(hmac::HMAC_SHA384, extracted.as_ref());
    let block = hmac::sign(&key, &[info, &[1]].concat());
    block.as_ref()[..32].try_into().unwrap()
}

fn cipher(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap())
}

fn open(key: &[u8; 32], iv: [u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let mut data = ct.to_vec();
    let nonce = Nonce::assume_unique_for_key(iv);
    let plain = cipher(key).open_in_place(nonce, Aad::from(aad), &mut data);
    plain.ok().map(|plain| plain.to_vec())
}

fn verified(bundle: &Value, message: &[u8], sig: &Value) -> bool {
    let (Some(key), Some(sig)) = (bytes::<32>(&bundle["ed25519"]), bytes::<64>(sig)) else {
        return false;
    };
    signature::UnparsedPublicKey::new(&ED25519, key)
        .verify(message, &sig)
        .is_ok()
}

fn agree(own: &PrivateKey, other: &[u8; 32]) -> Option<Vec<u8>> {
    let other = UnparsedPublicKey::new(&X25519, other);
    agreement::agree(own, other, (), |shared| Ok(shared.to_vec())).ok()
}

/// What a wrap is bound to.
fn context(commit: (&str, u64, &str), to: &str, eph: &[u8], kem: &[u8]) -> Vec<u8> {
    let (channel, epoch, sender) = commit;
    let named = json!(["text", channel, epoch, sender, to]).to_string();
    [b"invid-e2ee-wrap-v1\0", named.as_bytes(), eph, kem].concat()
}

/// Members sorted by name at every level, whatever order the parser keeps.
fn canonical(value: &Value) -> String {
    match value {
        Value::Array(list) => {
            let list: Vec<String> = list.iter().map(canonical).collect();
            format!("[{}]", list.join(","))
        }
        Value::Object(fields) => {
            let sorted: BTreeMap<&String, &Value> = fields.iter().collect();
            let list: Vec<String> = (sorted.into_iter())
                .map(|(name, value)| format!("{}:{}", json!(name), canonical(value)))
                .collect();
            format!("{{{}}}", list.join(","))
        }
        plain => plain.to_string(),
    }
}

/// What a member's message is bound to, `sealed` being all but its ciphertext.
fn written(channel: &str, author: u64, sealed: &Value) -> Vec<u8> {
    let part = |name: &str| sealed[name].clone();
    json!([
        "invid-archive-v2",
        channel,
        part("epoch"),
        author,
        part("device"),
        part("generation"),
        part("mls")
    ])
    .to_string()
    .into_bytes()
}

/// What the device that wrote a member's message signs.
fn signed(channel: &str, epoch: u64, author: u64, plain: &Value) -> Option<Vec<u8>> {
    let uid = plain["uid"].as_str()?;
    let fields = json!([plain["body"], plain["attachments"], plain["sentAt"]]).to_string();
    let mut out =
        format!("invid-e2ee-msg-sig-v1\0{channel}\0{epoch}\0{author}\0{uid}\0").into_bytes();
    out.extend(digest(&SHA256, fields.as_bytes()).as_ref());
    Some(out)
}

pub struct Keeper {
    bundle: Value,
    device: String,
    x25519: [u8; 32],
    mlkem: [u8; 64],
    ed25519: Ed25519KeyPair,
    /// Whether it knows of webhooks. An app that doesn't ignores their device.
    webhooks: bool,
    /// Whether it leaves requests for a key unanswered.
    silent: bool,
    webhook: Value,
    channels: HashSet<String>,
    /// Everyone's devices, by id.
    devices: HashMap<String, Value>,
    secrets: HashMap<(String, u64), [u8; 32]>,
}

impl Keeper {
    /// `device` is `{ bundle, x25519, mlkem, ed25519 }`, the private keys in
    /// PKCS#8, whose last bytes are the raw key or seed.
    pub fn new(device: &Value, webhooks: bool, silent: bool) -> Option<Self> {
        fn raw<const N: usize>(value: &Value) -> Option<[u8; N]> {
            let der = B64.decode(value.as_str()?).ok()?;
            der[der.len().checked_sub(N)?..].try_into().ok()
        }
        Some(Self {
            bundle: device["bundle"].clone(),
            device: device["bundle"]["deviceId"].as_str()?.to_owned(),
            x25519: raw(&device["x25519"])?,
            mlkem: raw(&device["mlkem"])?,
            ed25519: Ed25519KeyPair::from_seed_unchecked(&raw::<32>(&device["ed25519"])?).ok()?,
            webhooks,
            silent,
            webhook: Value::Null,
            channels: HashSet::new(),
            devices: HashMap::new(),
            secrets: HashMap::new(),
        })
    }

    fn wrap(&self, secret: &[u8; 32], to: &Value, channel: &str, epoch: u64) -> Option<Value> {
        let device = to["deviceId"].as_str()?;
        let own = PrivateKey::generate(&X25519).ok()?;
        let eph = own.compute_public_key().ok()?;
        let theirs = mlkem768::MlKem768PublicKey::from(bytes::<1184>(&to["mlkem"])?);
        let (kem, second) = mlkem768::encapsulate(&theirs, random());
        let shared = [agree(&own, &bytes(&to["x25519"])?)?, second.to_vec()].concat();
        let commit = (channel, epoch, self.device.as_str());
        let info = context(commit, device, eph.as_ref(), kem.as_ref());
        let iv = random::<12>();
        let mut ct = secret.to_vec();
        cipher(&hkdf(&shared, &info))
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(&info), &mut ct)
            .ok()?;
        Some(
            json!({"device":device,"eph":B64.encode(eph.as_ref()),"kem":B64.encode(kem.as_ref()),
            "iv":B64.encode(iv),"ct":B64.encode(ct)}),
        )
    }

    fn unwrap(&self, commit: &Value) -> Option<[u8; 32]> {
        let wrap = (commit["wraps"].as_array()?.iter()).find(|w| w["device"] == self.device)?;
        let (eph, kem) = (bytes::<32>(&wrap["eph"])?, bytes::<1088>(&wrap["kem"])?);
        let own = PrivateKey::from_private_key(&X25519, &self.x25519).ok()?;
        let pair = mlkem768::generate_key_pair(self.mlkem);
        let second =
            mlkem768::decapsulate(pair.private_key(), &mlkem768::MlKem768Ciphertext::from(kem));
        let shared = [agree(&own, &eph)?, second.to_vec()].concat();
        let from = (
            commit["channelId"].as_str()?,
            commit["epoch"].as_u64()?,
            commit["sender"].as_str()?,
        );
        let info = context(from, &self.device, &eph, &kem);
        let ct = B64.decode(wrap["ct"].as_str()?).ok()?;
        open(&hkdf(&shared, &info), bytes(&wrap["iv"])?, &info, &ct)?
            .try_into()
            .ok()
    }

    fn commit(&self, channel: &str, epoch: u64, secret: &[u8; 32], to: &[Value]) -> Option<Value> {
        let mut wraps = Vec::new();
        for bundle in to {
            wraps.push(self.wrap(secret, bundle, channel, epoch)?);
        }
        let mut pairs = Vec::new();
        for wrap in &wraps {
            let mut all = Vec::new();
            for part in ["eph", "kem", "iv", "ct"] {
                all.extend(B64.decode(wrap[part].as_str()?).ok()?);
            }
            pairs.push((
                wrap["device"].as_str()?.to_owned(),
                B64.encode(digest(&SHA256, &all)),
            ));
        }
        pairs.sort();
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_millis() as u64;
        let signed = format!(
            "invid-e2ee-commit-v1\n{}",
            json!(["text", channel, epoch, self.device, at, pairs])
        );
        Some(
            json!({"scope":"text","channelId":channel,"epoch":epoch,"sender":self.device,"createdAt":at,
            "pairs":pairs,"wraps":wraps,"sig":B64.encode(self.ed25519.sign(signed.as_bytes()))}),
        )
    }

    /// `{ "epoch": n, "channelId", "to": [bundle], "id", "omit"? }`: a new
    /// text epoch for these devices and itself, and for the webhook device
    /// where a webhook posts, unless it is to be left out.
    pub fn start(&mut self, order: &Value) -> Option<Value> {
        let (channel, epoch) = (order["channelId"].as_str()?, order["epoch"].as_u64()?);
        let secret = random::<32>();
        let mut to = order["to"].as_array().cloned().unwrap_or_default();
        to.push(self.bundle.clone());
        if self.webhooks && self.channels.contains(channel) && order["omit"] != true {
            to.push(self.webhook.clone());
        }
        let commit = self.commit(channel, epoch, &secret, &to)?;
        self.secrets.insert((channel.to_owned(), epoch), secret);
        Some(json!({"id":order["id"],"op":"e2ee.commit","commit":commit}))
    }

    /// `{ "id", "channelId", "epoch", "generation", "body" }`: a message whose
    /// archive is sealed as an app seals it. This has no text group to seal
    /// the live copy with, so random bytes stand in for that.
    pub fn seal(&self, order: &Value) -> Option<Value> {
        let (channel, epoch) = (order["channelId"].as_str()?, order["epoch"].as_u64()?);
        let author = self.bundle["userId"].as_u64()?;
        let mut plain = json!({"v":1,"uid":B64.encode(random::<16>()),"body":order["body"],
            "sentAt":1_765_500_000_000_u64,"attachments":[]});
        let signed = signed(channel, epoch, author, &plain)?;
        plain["sig"] = B64.encode(self.ed25519.sign(&signed)).into();
        let iv = random::<12>();
        let mut sealed = json!({"v":2,"epoch":epoch,"device":self.device,"iv":B64.encode(iv),
            "generation":order["generation"],"mls":B64.encode(random::<64>())});
        let mut ct = plain.to_string().into_bytes();
        cipher(&self.key(channel, epoch)?)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::from(written(channel, author, &sealed)),
                &mut ct,
            )
            .ok()?;
        sealed["ct"] = B64.encode(ct).into();
        let mut send =
            json!({"id":order["id"],"op":"text.send","channelId":channel,"sealed":sealed});
        for field in ["op", "messageId", "command"] {
            if !order[field].is_null() {
                send[field] = order[field].clone();
            }
        }
        Some(send)
    }

    /// The key of a channel's messages.
    fn key(&self, channel: &str, epoch: u64) -> Option<[u8; 32]> {
        let secret = self.secrets.get(&(channel.to_owned(), epoch))?;
        let info = format!("invid-e2ee-v1 text\0{channel}\0{epoch}");
        Some(hkdf(secret, info.as_bytes()))
    }

    /// Takes in what the server sent, adding `opened` to each message in it
    /// that a webhook posted or that it can open, and gives the requests an application would answer it with.
    pub fn receive(&mut self, record: &mut Value) -> Vec<Value> {
        let mut answers = Vec::new();
        match record["event"].as_str() {
            Some("webhooks") if self.webhooks => {
                let device = &record["device"];
                let signed = json!([
                    device["v"],
                    device["userId"],
                    device["deviceId"],
                    device["x25519"],
                    device["mlkem"],
                    device["ed25519"],
                    device["createdAt"]
                ]);
                let signed = format!("invid-e2ee-device-v1\n{signed}");
                let good = device["userId"] == WEBHOOK_USER
                    && verified(device, signed.as_bytes(), &device["sig"]);
                record["verified"] = good.into();
                if good {
                    self.webhook = record["device"].clone();
                }
                self.channels = (record["channels"].as_array().into_iter().flatten())
                    .filter_map(|id| id.as_str().map(str::to_owned))
                    .collect();
            }
            Some("e2ee.commit") => self.learn(&record["commit"]),
            Some("devices") => {
                self.devices = (record["devices"].as_array().into_iter().flatten())
                    .filter_map(|d| Some((d["deviceId"].as_str()?.to_owned(), d.clone())))
                    .collect();
            }
            Some("e2ee.need") if !self.silent => {
                let channel = record["channelId"].as_str().unwrap_or("");
                let device = record["device"].as_str().unwrap_or("");
                let webhook = self.channels.contains(channel) && self.webhook["deviceId"] == device;
                // An app that knows neither the device nor webhooks says nothing.
                let to = match webhook {
                    true => Some(&self.webhook),
                    false => self.devices.get(device),
                };
                for epoch in record["epochs"].as_array().into_iter().flatten() {
                    let epoch = epoch.as_u64().unwrap_or(0);
                    if let Some(to) = to
                        && let Some(secret) = self.secrets.get(&(channel.to_owned(), epoch))
                        && let Some(mut commit) =
                            self.commit(channel, epoch, secret, std::slice::from_ref(to))
                    {
                        commit["share"] = true.into();
                        answers.push(
                            json!({"id":format!("share {channel} {epoch}"),"op":"e2ee.commit","commit":commit}),
                        );
                    }
                }
            }
            _ => {}
        }
        // The reply to `e2ee.keys`; `e2ee.need` has numbers there instead.
        for commit in record["epochs"].as_array().into_iter().flatten() {
            self.learn(commit);
        }
        self.read(&mut record["message"]);
        for message in record["messages"].as_array_mut().into_iter().flatten() {
            self.read(message);
        }
        answers
    }

    fn learn(&mut self, commit: &Value) {
        if let (Some(secret), Some(channel), Some(epoch)) = (
            self.unwrap(commit),
            commit["channelId"].as_str(),
            commit["epoch"].as_u64(),
        ) {
            self.secrets.insert((channel.to_owned(), epoch), secret);
        }
    }

    fn read(&self, message: &mut Value) {
        if message["sealed"]["v"] == 3 {
            let opened = self.opened(message).unwrap_or(Value::Null);
            message["opened"] = opened;
        } else if let Some(opened) = self.member(message) {
            message["opened"] = opened;
        }
    }

    /// What a member's message says, if it was sealed as `seal` does.
    fn member(&self, message: &Value) -> Option<Value> {
        let sealed = &message["sealed"];
        let (channel, epoch) = (message["channelId"].as_str()?, sealed["epoch"].as_u64()?);
        let (author, device) = (
            message["author"]["id"].as_u64()?,
            sealed["device"].as_str()?,
        );
        let ct = B64.decode(sealed["ct"].as_str()?).ok()?;
        let aad = written(channel, author, sealed);
        let key = self.key(channel, epoch)?;
        let plain = open(&key, bytes(&sealed["iv"])?, &aad, &ct)?;
        let plain: Value = serde_json::from_slice(&plain).ok()?;
        let bundle = self.devices.get(device)?;
        let good = bundle["userId"] == author
            && verified(
                bundle,
                &signed(channel, epoch, author, &plain)?,
                &plain["sig"],
            );
        good.then_some(plain)
    }

    /// What a webhook message says, if every check of the document holds.
    fn opened(&self, message: &Value) -> Option<Value> {
        let sealed = &message["sealed"];
        if message["author"]["kind"] != "webhook"
            || sealed["device"] != self.webhook["deviceId"]
            || !self.webhook.is_object()
        {
            return None;
        }
        let channel = message["channelId"].as_str()?;
        let (epoch, author) = (sealed["epoch"].as_u64()?, message["author"]["id"].as_u64()?);
        let key = self.key(channel, epoch)?;
        let aad = json!(["invid-webhook-v1", channel, epoch, author, sealed["device"]]);
        let ct = B64.decode(sealed["ct"].as_str()?).ok()?;
        let plain = open(&key, bytes(&sealed["iv"])?, aad.to_string().as_bytes(), &ct)?;
        let plain: Value = serde_json::from_slice(&plain).ok()?;
        let pictures: Vec<Value> = (plain["pictures"].as_array()?.iter())
            .map(|p| json!([p["id"], p["key"], p["iv"], p["type"], p["size"]]))
            .collect();
        let shown = json!([plain["webhook"]["name"], plain["webhook"]["avatar"]]);
        let fields = format!(
            "[3,{},{},{shown},{},{}]",
            plain["body"],
            plain["sentAt"],
            canonical(&plain["embeds"]),
            json!(pictures)
        );
        let uid = plain["uid"].as_str()?;
        let mut signed =
            format!("invid-webhook-sig-v1\0{channel}\0{epoch}\0{author}\0{uid}\0").into_bytes();
        signed.extend(digest(&SHA256, fields.as_bytes()).as_ref());
        (plain["v"] == 3 && verified(&self.webhook, &signed, &plain["sig"])).then_some(plain)
    }
}
