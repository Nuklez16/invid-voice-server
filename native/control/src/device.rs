//! The wire byte sequences are fixed by src/e2ee.ts and src/nativeRelay.ts.
//! Never accept a device identifier without both signatures and matching pins.
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    v: u8,
    user_id: u64,
    device_id: String,
    x25519: String,
    mlkem: String,
    ed25519: String,
    created_at: u64,
    sig: String,
}

#[derive(PartialEq, Eq)]
struct Pin {
    owner: u64,
    x: [u8; 32],
    kem: [u8; 1184],
    ed: [u8; 32],
}

fn fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    (B64.decode_slice(s, &mut bytes).ok()? == N).then_some(bytes)
}

impl Bundle {
    fn pin(&self, user: u64, device: &str) -> Option<Pin> {
        if self.v != 1
            || self.user_id != user
            || self.device_id != device
            || self.created_at > 9_007_199_254_740_991
        {
            return None;
        }
        fixed::<16>(device)?;
        let pin = Pin {
            owner: user,
            x: fixed(&self.x25519)?,
            kem: fixed(&self.mlkem)?,
            ed: fixed(&self.ed25519)?,
        };
        let mut signed = b"invid-e2ee-device-v1\n".to_vec();
        serde_json::to_writer(
            &mut signed,
            &(
                1,
                user,
                device,
                &self.x25519,
                &self.mlkem,
                &self.ed25519,
                self.created_at,
            ),
        )
        .ok()?;
        UnparsedPublicKey::new(&ED25519, pin.ed)
            .verify(&signed, &fixed::<64>(&self.sig)?)
            .ok()?;
        Some(pin)
    }
}

pub(super) struct Registry {
    pins: HashMap<String, Pin>,
    counts: HashMap<u64, usize>,
    added: usize,
}

impl Registry {
    pub(super) fn load(tx: &rusqlite::Transaction<'_>) -> Result<Self, Box<dyn std::error::Error>> {
        let mut registry = Self {
            pins: HashMap::new(),
            counts: HashMap::new(),
            added: 0,
        };
        let mut stmt = tx.prepare("SELECT device_id,user_id,bundle FROM devices")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let user = u64::try_from(row.get::<_, i64>(1)?)?;
            let bundle: Bundle = serde_json::from_str(&row.get::<_, String>(2)?)?;
            let pin = bundle.pin(user, &id).ok_or("invalid stored device")?;
            if registry.pins.insert(id, pin).is_some() {
                return Err("duplicate device".into());
            }
            *registry.counts.entry(user).or_default() += 1;
        }
        Ok(registry)
    }

    /// This development listener operates on a read-only copy. Keep new
    /// public pins in memory until shutdown and never evict existing trust.
    pub(super) fn register(
        &mut self,
        user: u64,
        device: &str,
        challenge: &str,
        record: &Value,
    ) -> Option<()> {
        let bundle = Bundle::deserialize(record.get("bundle")?).ok()?;
        let pin = bundle.pin(user, device)?;
        let mut signed = b"invid-device-proof-v2\n".to_vec();
        serde_json::to_writer(&mut signed, &(device, challenge)).ok()?;
        let proof = fixed::<64>(record["proof"].as_str()?)?;
        UnparsedPublicKey::new(&ED25519, pin.ed)
            .verify(&signed, &proof)
            .ok()?;
        if let Some(existing) = self.pins.get(device) {
            return (existing == &pin).then_some(());
        }
        if self.added >= 4096 {
            return None;
        }
        let count = self.counts.entry(user).or_default();
        if *count >= 10 {
            return None;
        }
        self.pins.insert(device.to_owned(), pin);
        *count += 1;
        self.added += 1;
        Some(())
    }
}
