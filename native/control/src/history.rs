//! The history device (docs/e2ee.md, "History for newcomers"). When the
//! operator turns it on, the server holds one device of its own, `userId` 0,
//! that apps wrap every text epoch for. When someone lacks older epochs the
//! server opens them with this device and shares them, signed by it. This is
//! the one place the server holds keys that can read text history, and only
//! while the operator has chosen it.
//!
//! The keys are stored as the 1.0.0 server wrote them (`secret.historyDevice`:
//! the bundle and PKCS#8 private keys, base64url), so a history device made
//! before the upgrade keeps working after it. The webhook device
//! (webhook_device.rs) is the server's other one, made and kept the same way.
use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, PrivateKey, UnparsedPublicKey, X25519},
    digest::{SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use libcrux_ml_kem::mlkem768;
use serde_json::{Value, json};
use zeroize::Zeroizing;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// PKCS#8 headers in front of the raw private keys, as Node writes them.
const X25519_HEAD: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];
const ED25519_HEAD: &[u8] = &[
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// ML-KEM-768 in its seed form: the 64-byte d‖z FIPS 203 key generation takes.
const MLKEM_HEAD: &[u8] = &[
    0x30, 0x54, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x04, 0x02, 0x04, 0x42, 0x80, 0x40,
];

/// A device the server holds: its public bundle and its private keys.
pub struct Keys {
    pub bundle: Value,
    pub device: String,
    x25519: Zeroizing<[u8; 32]>,
    mlkem: Zeroizing<[u8; 64]>,
    ed25519: Zeroizing<[u8; 32]>,
}

fn pkcs8(head: &[u8], raw: &[u8]) -> String {
    B64.encode([head, raw].concat())
}

fn private<const N: usize>(head: &[u8], text: &Value) -> Result<Zeroizing<[u8; N]>, Failure> {
    let der = Zeroizing::new(B64.decode(text.as_str().ok_or("a device key is missing")?)?);
    let raw = der.strip_prefix(head).filter(|raw| raw.len() == N);
    let mut key = Zeroizing::new([0u8; N]);
    key.copy_from_slice(raw.ok_or("a device key is not in the expected form")?);
    Ok(key)
}

fn fixed<const N: usize>(value: &Value, what: &str) -> Result<[u8; N], Failure> {
    let bytes = B64.decode(value.as_str().unwrap_or(""))?;
    bytes
        .try_into()
        .map_err(|_| format!("{what} has the wrong length").into())
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], Failure> {
    let mut bytes = [0u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "no randomness")?;
    Ok(bytes)
}

/// HKDF-SHA-384 (RFC 5869) with an empty salt, 32 bytes out, from HMAC as
/// the 1.0.0 server and the apps compute it.
pub(super) fn hkdf384(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA384, &[0u8; 48]), ikm);
    let block = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA384, prk.as_ref()),
        &[info, &[1]].concat(),
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&block.as_ref()[..32]);
    key
}

/// AES-256-GCM, with the tag after the ciphertext.
pub(super) fn seal(
    key: &[u8; 32],
    iv: [u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, Failure> {
    let sealer = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| "no AES key")?);
    let mut ct = plain.to_vec();
    sealer
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut ct)
        .map_err(|_| "it could not be sealed")?;
    Ok(ct)
}

/// The reverse of `seal`; fails when anything was altered.
pub(super) fn open(
    key: &[u8; 32],
    iv: [u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let opener = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).map_err(|_| "no AES key")?);
    let mut plain = Zeroizing::new(ct.to_vec());
    let length = opener
        .open_in_place(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut plain)
        .map_err(|_| "it does not open")?
        .len();
    plain.truncate(length);
    Ok(plain)
}

/// What a wrap's key and its AAD are bound to.
fn wrap_info(
    channel: &str,
    epoch: u64,
    sender: &str,
    recipient: &str,
    eph: &[u8],
    kem: &[u8],
) -> Vec<u8> {
    let mut info = b"invid-e2ee-wrap-v1\0".to_vec();
    info.extend(
        serde_json::to_vec(&("text", channel, epoch, sender, recipient)).unwrap_or_default(),
    );
    info.extend(eph);
    info.extend(kem);
    info
}

fn agree(own: &PrivateKey, other: &[u8]) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let shared = agreement::agree(
        own,
        UnparsedPublicKey::new(&X25519, other),
        aws_lc_rs::error::Unspecified,
        |key| Ok(Zeroizing::new(key.to_vec())),
    )
    .map_err(|_| "the X25519 key agreement failed")?;
    Ok(shared)
}

/// The signed bytes of a device bundle.
fn bundle_signed(bundle: &Value) -> Vec<u8> {
    let mut bytes = b"invid-e2ee-device-v1\n".to_vec();
    let fields = (
        &bundle["v"],
        &bundle["userId"],
        &bundle["deviceId"],
        &bundle["x25519"],
        &bundle["mlkem"],
        &bundle["ed25519"],
        &bundle["createdAt"],
    );
    bytes.extend(serde_json::to_vec(&fields).unwrap_or_default());
    bytes
}

impl Keys {
    /// The keys as stored.
    pub fn parse(stored: &str) -> Result<Self, Failure> {
        let data: Value = serde_json::from_str(stored)?;
        let bundle = data["bundle"].clone();
        let device = bundle["deviceId"]
            .as_str()
            .ok_or("the device has no id")?
            .to_owned();
        let keys = Self {
            device,
            x25519: private(X25519_HEAD, &data["x25519"])?,
            mlkem: private(MLKEM_HEAD, &data["mlkem"])?,
            ed25519: private(ED25519_HEAD, &data["ed25519"])?,
            bundle,
        };
        // The private keys must be the bundle's.
        if keys.public()? != keys.bundle_public() {
            return Err("the device's keys do not match its bundle".into());
        }
        Ok(keys)
    }

    fn bundle_public(&self) -> (Value, Value, Value) {
        (
            self.bundle["x25519"].clone(),
            self.bundle["mlkem"].clone(),
            self.bundle["ed25519"].clone(),
        )
    }

    /// The public keys of the private ones.
    fn public(&self) -> Result<(Value, Value, Value), Failure> {
        let invalid = |_| "the device's X25519 key is not valid";
        let x = PrivateKey::from_private_key(&X25519, &*self.x25519)
            .map_err(|_| "the device's X25519 key is not valid")?;
        let x = x.compute_public_key().map_err(invalid)?;
        let kem = mlkem768::generate_key_pair(*self.mlkem);
        let ed = Ed25519KeyPair::from_seed_unchecked(&*self.ed25519)
            .map_err(|_| "the device's Ed25519 key is not valid")?;
        Ok((
            json!(B64.encode(x.as_ref())),
            json!(B64.encode(kem.pk())),
            json!(B64.encode(ed.public_key().as_ref())),
        ))
    }

    /// A new device under the id `user`, and what to store for it.
    pub fn create(user: u64, created_at: i64) -> Result<(Self, String), Failure> {
        let mut keys = Self {
            bundle: Value::Null,
            device: B64.encode(random::<16>()?),
            x25519: Zeroizing::new(random()?),
            mlkem: Zeroizing::new(random()?),
            ed25519: Zeroizing::new(random()?),
        };
        let (x, kem, ed) = keys.public()?;
        let mut bundle = json!({"v":1,"userId":user,"deviceId":keys.device,"x25519":x,"mlkem":kem,
            "ed25519":ed,"createdAt":created_at});
        bundle["sig"] = json!(keys.sign(&bundle_signed(&bundle))?);
        keys.bundle = bundle;
        let stored = json!({"bundle":keys.bundle,"x25519":pkcs8(X25519_HEAD, &*keys.x25519),
            "mlkem":pkcs8(MLKEM_HEAD, &*keys.mlkem),"ed25519":pkcs8(ED25519_HEAD, &*keys.ed25519)});
        Ok((keys, stored.to_string()))
    }

    /// The device's Ed25519 signature.
    pub(super) fn sign(&self, bytes: &[u8]) -> Result<String, Failure> {
        let signer = Ed25519KeyPair::from_seed_unchecked(&*self.ed25519)
            .map_err(|_| "the device's Ed25519 key is not valid")?;
        Ok(B64.encode(signer.sign(bytes)))
    }

    /// Opens a wrap addressed to this device. Fails when anything was altered.
    pub fn unwrap(
        &self,
        wrap: &Value,
        channel: &str,
        epoch: u64,
        sender: &str,
    ) -> Result<Zeroizing<[u8; 32]>, Failure> {
        if wrap["device"].as_str() != Some(&self.device) {
            return Err("that wrap is for another device".into());
        }
        let eph: [u8; 32] = fixed(&wrap["eph"], "the ephemeral key")?;
        let kem: [u8; 1088] = fixed(&wrap["kem"], "the ML-KEM ciphertext")?;
        let iv: [u8; 12] = fixed(&wrap["iv"], "the IV")?;
        let sealed: [u8; 48] = fixed(&wrap["ct"], "the ciphertext")?;
        let own = PrivateKey::from_private_key(&X25519, &*self.x25519)
            .map_err(|_| "the device's X25519 key is not valid")?;
        let mut shared = Zeroizing::new(agree(&own, &eph)?.to_vec());
        let pair = mlkem768::generate_key_pair(*self.mlkem);
        let ciphertext = mlkem768::MlKem768Ciphertext::from(kem);
        shared.extend_from_slice(&mlkem768::decapsulate(pair.private_key(), &ciphertext));
        let info = wrap_info(channel, epoch, sender, &self.device, &eph, &kem);
        let key = hkdf384(&shared, &info);
        let opened = open(&key, iv, &info, &sealed)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(opened.get(..32).ok_or("the wrap holds no key")?);
        Ok(secret)
    }

    /// A share of text epoch `epoch` for the device `recipient` (its bundle),
    /// signed by this device: the commit header and its one wrap.
    pub fn share(
        &self,
        channel: &str,
        epoch: u64,
        secret: &[u8; 32],
        recipient: &Value,
        created_at: i64,
    ) -> Result<(Value, Value), Failure> {
        let device = recipient["deviceId"]
            .as_str()
            .ok_or("the recipient has no id")?;
        let their_x: [u8; 32] = fixed(&recipient["x25519"], "the recipient's X25519 key")?;
        let their_kem: [u8; 1184] = fixed(&recipient["mlkem"], "the recipient's ML-KEM key")?;
        let ephemeral = PrivateKey::generate(&X25519).map_err(|_| "no ephemeral X25519 key")?;
        let eph = ephemeral
            .compute_public_key()
            .map_err(|_| "no ephemeral X25519 key")?;
        let mut shared = Zeroizing::new(agree(&ephemeral, &their_x)?.to_vec());
        let public = mlkem768::MlKem768PublicKey::from(their_kem);
        if !mlkem768::validate_public_key(&public) {
            return Err("the recipient's ML-KEM key is not valid".into());
        }
        let (kem, kem_shared) = mlkem768::encapsulate(&public, random()?);
        shared.extend_from_slice(&kem_shared);
        let info = wrap_info(
            channel,
            epoch,
            &self.device,
            device,
            eph.as_ref(),
            kem.as_ref(),
        );
        let key = hkdf384(&shared, &info);
        let iv: [u8; 12] = random()?;
        let ct = seal(&key, iv, &info, secret)?;
        let all = [eph.as_ref(), kem.as_ref(), &iv, &ct].concat();
        let pairs = json!([[device, B64.encode(digest(&SHA256, &all))]]);
        let mut signed = b"invid-e2ee-commit-v1\n".to_vec();
        signed.extend(serde_json::to_vec(&(
            "text",
            channel,
            epoch,
            &self.device,
            created_at,
            &pairs,
        ))?);
        let header = json!({"scope":"text","channelId":channel,"epoch":epoch,"sender":self.device,
            "createdAt":created_at,"pairs":pairs,"sig":self.sign(&signed)?});
        let wrap = json!({"device":device,"eph":B64.encode(eph.as_ref()),"kem":B64.encode(kem.as_ref()),
            "iv":B64.encode(iv),"ct":B64.encode(&ct)});
        Ok((header, wrap))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey as Verify};

    #[test]
    fn a_history_device_shares_to_itself_and_survives_storage() {
        let (made, stored) = Keys::create(0, 1_700_000_000_000).unwrap();
        let keys = Keys::parse(&stored).unwrap();
        assert_eq!(keys.bundle, made.bundle);
        let ed: [u8; 32] = fixed(&keys.bundle["ed25519"], "ed").unwrap();
        let sig: [u8; 64] = fixed(&keys.bundle["sig"], "sig").unwrap();
        Verify::new(&ED25519, ed)
            .verify(&bundle_signed(&keys.bundle), &sig)
            .unwrap();
        // A share addressed to the history device itself opens with its keys.
        let secret = [7u8; 32];
        let (header, wrap) = keys.share("chan", 3, &secret, &keys.bundle, 5).unwrap();
        assert_eq!(
            *keys.unwrap(&wrap, "chan", 3, &keys.device).unwrap(),
            secret
        );
        assert!(keys.unwrap(&wrap, "chan", 4, &keys.device).is_err());
        assert!(keys.unwrap(&wrap, "other", 3, &keys.device).is_err());
        let mut tampered = wrap.clone();
        tampered["iv"] = json!(B64.encode([0u8; 12]));
        assert!(keys.unwrap(&tampered, "chan", 3, &keys.device).is_err());
        assert_eq!(header["pairs"][0][0], keys.device);
        // Keys that are not the bundle's are refused.
        let mut other: Value = serde_json::from_str(&stored).unwrap();
        let (_, foreign) = Keys::create(0, 1).unwrap();
        let foreign: Value = serde_json::from_str(&foreign).unwrap();
        other["mlkem"] = foreign["mlkem"].clone();
        assert!(Keys::parse(&other.to_string()).is_err());
    }
}
