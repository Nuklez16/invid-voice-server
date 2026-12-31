//! Protocol 2 Ed25519 voice passes. The signing key set is supplied only by
//! trusted configuration. Keep the replay state across signing key refreshes.
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Deserialize;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};

/// Ids from here up are the server's own, for authors that are no account
/// (webhooks). No pass may name one, so nobody can sign in as one.
pub const RESERVED: u64 = 1 << 52;

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Signature,
    UnknownKey,
    Issuer,
    Audience,
    Expired,
    Future,
    Account,
    Replay,
    Busy,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
}
#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
    sub: String,
    name: String,
    avatar: Option<String>,
    jti: String,
}

pub struct Identity {
    pub id: u64,
    pub username: String,
    pub avatar: Option<String>,
}

pub struct Keys(HashMap<String, [u8; 32]>);
impl Keys {
    /// No keys: every pass is refused until some are fetched.
    pub fn none() -> Self {
        Self(HashMap::new())
    }

    /// Whether the key a pass says it was signed with is held. A pass that
    /// names none counts as known: fetching keys again would not help it.
    pub fn knows(&self, pass: &str) -> bool {
        let header = pass
            .split('.')
            .next()
            .and_then(|part| B64.decode(part).ok());
        let header: Option<serde_json::Value> =
            header.and_then(|bytes| serde_json::from_slice(&bytes).ok());
        match header.as_ref().and_then(|header| header["kid"].as_str()) {
            Some(kid) => self.0.contains_key(kid),
            None => true,
        }
    }

    /// Both sets, this one's key kept where both have the same ID.
    pub fn and(mut self, other: Keys) -> Self {
        for (kid, key) in other.0 {
            self.0.entry(kid).or_insert(key);
        }
        self
    }

    /// Reject ambiguous key IDs. Leave the previous key set in use on error.
    pub fn from_jwks(data: &[u8]) -> Result<Self, Refusal> {
        #[derive(Deserialize)]
        struct Set {
            keys: Vec<serde_json::Value>,
        }
        if data.len() > 256 * 1024 {
            return Err(Refusal::Malformed);
        }
        let set: Set = serde_json::from_slice(data).map_err(|_| Refusal::Malformed)?;
        let mut keys = HashMap::new();
        for key in set.keys {
            if key["kty"] != "OKP" || key["crv"] != "Ed25519" {
                continue;
            }
            let kid = key["kid"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Refusal::Malformed)?;
            let raw = B64
                .decode(key["x"].as_str().ok_or(Refusal::Malformed)?)
                .map_err(|_| Refusal::Malformed)?;
            if keys
                .insert(
                    kid.to_owned(),
                    raw.try_into().map_err(|_| Refusal::Malformed)?,
                )
                .is_some()
            {
                return Err(Refusal::Malformed);
            }
        }
        if keys.is_empty() {
            return Err(Refusal::UnknownKey);
        }
        Ok(Self(keys))
    }
}

/// One owner per server. Never evict a live ID to accommodate a new login.
pub struct Passes {
    audience: String,
    seen: HashSet<Arc<str>>,
    expiry: BinaryHeap<Reverse<(u64, Arc<str>)>>,
    limit: usize,
    latest_ms: u64,
}

impl Passes {
    pub fn new(audience: String, limit: usize) -> Self {
        Self {
            audience,
            limit,
            seen: HashSet::new(),
            expiry: BinaryHeap::new(),
            latest_ms: 0,
        }
    }

    /// Use the server clock. Time rollback must not reopen an expired replay window.
    pub fn consume(&mut self, pass: &str, keys: &Keys, now_ms: u64) -> Result<Identity, Refusal> {
        if pass.len() > 4096 {
            return Err(Refusal::Malformed);
        }
        let (signed, signature) = pass.rsplit_once('.').ok_or(Refusal::Malformed)?;
        let (header, body) = signed.split_once('.').ok_or(Refusal::Malformed)?;
        let decode = |s: &str| B64.decode(s).map_err(|_| Refusal::Malformed);
        let header: Header =
            serde_json::from_slice(&decode(header)?).map_err(|_| Refusal::Malformed)?;
        if header.alg != "EdDSA" {
            return Err(Refusal::Signature);
        }
        let key = keys.0.get(&header.kid).ok_or(Refusal::UnknownKey)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(signed.as_bytes(), &decode(signature)?)
            .map_err(|_| Refusal::Signature)?;
        let claims: Claims =
            serde_json::from_slice(&decode(body)?).map_err(|_| Refusal::Malformed)?;
        if claims.iss != "https://invid.au" {
            return Err(Refusal::Issuer);
        }
        if self.audience.is_empty() || claims.aud != self.audience {
            return Err(Refusal::Audience);
        }
        let until = claims
            .exp
            .checked_add(30)
            .and_then(|s| s.checked_mul(1000))
            .ok_or(Refusal::Malformed)?;
        let start = claims.iat.checked_mul(1000).ok_or(Refusal::Malformed)?;
        if claims.exp < claims.iat || claims.jti.is_empty() {
            return Err(Refusal::Malformed);
        }
        self.latest_ms = self.latest_ms.max(now_ms);
        if until < self.latest_ms {
            return Err(Refusal::Expired);
        }
        if start > now_ms.saturating_add(30_000) {
            return Err(Refusal::Future);
        }
        let id = claims.sub.parse::<u64>().map_err(|_| Refusal::Account)?;
        if !(1..RESERVED).contains(&id)
            || claims.name.is_empty()
            || claims.name.encode_utf16().count() > 64
        {
            return Err(Refusal::Account);
        }
        while self
            .expiry
            .peek()
            .is_some_and(|Reverse((expiry, _))| *expiry < self.latest_ms)
        {
            if let Some(Reverse((_, id))) = self.expiry.pop() {
                self.seen.remove(&id);
            }
        }
        if self.seen.contains(claims.jti.as_str()) {
            return Err(Refusal::Replay);
        }
        if self.seen.len() >= self.limit {
            return Err(Refusal::Busy);
        }
        let token: Arc<str> = claims.jti.into();
        self.seen.insert(token.clone());
        self.expiry.push(Reverse((until, token)));
        Ok(Identity {
            id,
            username: claims.name,
            avatar: claims
                .avatar
                .filter(|v| v.starts_with("https://") && v.encode_utf16().count() <= 512),
        })
    }
}

#[cfg(test)]
mod keys_tests {
    use super::Keys;

    fn set(keys: &[(&str, u8)]) -> Keys {
        Keys(
            keys.iter()
                .map(|(kid, b)| ((*kid).to_owned(), [*b; 32]))
                .collect(),
        )
    }

    #[test]
    fn joined_sets_keep_the_first_ones_key_for_a_shared_id() {
        let both = set(&[("new", 1), ("same", 1)]).and(set(&[("old", 2), ("same", 2)]));
        assert_eq!(both.0.len(), 3);
        assert_eq!(both.0["same"], [1; 32]);
        assert_eq!((both.0["new"], both.0["old"]), ([1; 32], [2; 32]));
    }
}
