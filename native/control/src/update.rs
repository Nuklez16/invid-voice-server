//! Read-only verification of the existing stable feed and staged package.
//! No network, extraction, service management or installation is performed.
use aws_lc_rs::{
    digest::{Context, SHA256},
    signature::{ED25519, UnparsedPublicKey},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::io::Read;

pub(crate) const KEY: &str = "raFcUA/J4inKIHAjp2o0PABh3HHFiuvsNf+2g42iclc=";
const MAX_FEED: usize = 64 * 1024;
const MAX_PACKAGE: u64 = 512 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Manifest,
    Signature,
    Version,
    Platform,
    Location,
    Size,
    Hash,
    Read,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Platform {
    WindowsX64,
    LinuxX64,
}

#[derive(Deserialize)]
struct Envelope {
    signed: String,
    signature: String,
}
#[derive(Deserialize)]
struct Manifest {
    version: String,
    published: String,
    packages: Packages,
}
#[derive(Deserialize)]
struct Packages {
    #[serde(rename = "win-x64")]
    windows: Option<Package>,
    #[serde(rename = "linux-x64")]
    linux: Option<Package>,
}
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Package {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

pub(crate) fn version(value: &str) -> Result<[u32; 3], Error> {
    let mut pieces = value.split('.');
    let mut result = [0; 3];
    for field in &mut result {
        let n = pieces.next().ok_or(Error::Version)?;
        if n.len() > 9
            || (n.starts_with('0') && n.len() > 1)
            || !n.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::Version);
        }
        *field = n.parse().map_err(|_| Error::Version)?;
    }
    if pieces.next().is_some() {
        return Err(Error::Version);
    }
    Ok(result)
}

/// What a signed feed offers, once its signature and every field are checked.
pub(crate) struct Offer {
    pub version: String,
    pub linux: Option<Package>,
    pub windows: Option<Package>,
}

impl Offer {
    pub fn package(&self, platform: Platform) -> Option<&Package> {
        match platform {
            Platform::LinuxX64 => self.linux.as_ref(),
            Platform::WindowsX64 => self.windows.as_ref(),
        }
    }
}

/// The feed's offer, only if `key` signed it and every package is where a
/// publish puts it under `origin`.
pub(crate) fn read(bytes: &[u8], key: &[u8], origin: &str) -> Result<Offer, Error> {
    if bytes.len() > MAX_FEED {
        return Err(Error::Manifest);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Manifest)?;
    let signature = STANDARD
        .decode(envelope.signature)
        .map_err(|_| Error::Signature)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(envelope.signed.as_bytes(), &signature)
        .map_err(|_| Error::Signature)?;
    let manifest: Manifest = serde_json::from_str(&envelope.signed).map_err(|_| Error::Manifest)?;
    version(&manifest.version)?;
    if manifest.published.is_empty() {
        return Err(Error::Manifest);
    }
    let Packages { linux, windows } = manifest.packages;
    for (item, suffix) in [(&linux, "linux-x64.tar.gz"), (&windows, "win-x64.zip")] {
        if let Some(p) = item {
            let v = &manifest.version;
            if p.url != format!("{origin}{v}/invid-voice-server-{v}-{suffix}") {
                return Err(Error::Location);
            }
            if !(1..=MAX_PACKAGE).contains(&p.size) {
                return Err(Error::Size);
            }
            if p.sha256.len() != 64
                || !p
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
            {
                return Err(Error::Hash);
            }
        }
    }
    Ok(Offer {
        version: manifest.version,
        linux,
        windows,
    })
}

/// Whether `current` may move to `target`: the native server is reached
/// only from the 1.0.0 bridge or a later native release.
pub(crate) fn path_allowed(from: [u32; 3], to: [u32; 3]) -> bool {
    !(to > [1, 0, 0] && ((from != [1, 0, 0] && from < [1, 1, 0]) || to < [1, 1, 0]))
}

pub(crate) const ORIGIN: &str = "https://updates.invid.au/voice-server/";

fn parse(
    bytes: &[u8],
    key: &[u8],
    platform: Platform,
    current: &str,
) -> Result<(String, Package), Error> {
    let offer = read(bytes, key, ORIGIN)?;
    let from = version(current)?;
    let to = version(&offer.version)?;
    if to <= from || !path_allowed(from, to) {
        return Err(Error::Version);
    }
    let package = offer.package(platform).cloned().ok_or(Error::Platform)?;
    Ok((offer.version, package))
}

impl Package {
    pub(crate) fn verify(&self, mut input: impl Read) -> Result<(), Error> {
        let mut remaining = self.size;
        let mut buffer = [0u8; 32768];
        let mut hash = Context::new(&SHA256);
        loop {
            let n = input.read(&mut buffer).map_err(|_| Error::Read)?;
            if n == 0 {
                break;
            }
            remaining = remaining.checked_sub(n as u64).ok_or(Error::Size)?;
            hash.update(&buffer[..n]);
        }
        if remaining != 0 {
            return Err(Error::Size);
        }
        let expected = hash.finish();
        let hex: String = expected
            .as_ref()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        if self.sha256 != hex {
            return Err(Error::Hash);
        }
        Ok(())
    }
}

/// Verify a stable upgrade against the embedded trust anchor. The caller must
/// supply the installed version and retain exclusive control of staged bytes.
pub fn verify(
    feed: impl Read,
    package: impl Read,
    platform: Platform,
    current: &str,
) -> Result<String, Error> {
    let mut bytes = Vec::new();
    feed.take(MAX_FEED as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Read)?;
    let (next, item) = parse(
        &bytes,
        &STANDARD.decode(KEY).map_err(|_| Error::Signature)?,
        platform,
        current,
    )?;
    item.verify(package)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    #[test]
    fn stable_versions_only() {
        for v in [
            "1.0",
            "1.0.0.0",
            "1.0.0-rc",
            "01.0.0",
            "0.+1.0",
            "1000000000.0.0",
        ] {
            assert!(version(v).is_err())
        }
        assert!(version("1.10.0").unwrap() > version("1.9.9").unwrap());
    }
    #[test]
    fn signed_bytes_platform_and_integrity() {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap();
        let key = pair.public_key().as_ref();
        let mut value = json!({"version":"1.0.0","published":"fixture","packages":{"linux-x64":{
            "url":"https://updates.invid.au/voice-server/1.0.0/invid-voice-server-1.0.0-linux-x64.tar.gz",
            "size":3,"sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }}});
        let sign = |v: &serde_json::Value| {
            let signed = v.to_string();
            let signature = STANDARD.encode(pair.sign(signed.as_bytes()).as_ref());
            json!({"signed":signed,"signature":signature})
                .to_string()
                .into_bytes()
        };
        let bytes = sign(&value);
        let check = |b: &[u8]| parse(b, key, Platform::LinuxX64, "0.5.4");
        let (_, package) = check(&bytes).unwrap();
        assert_eq!(package.verify(&b"abc"[..]), Ok(()));
        assert_eq!(package.verify(&b"ab"[..]), Err(Error::Size));
        assert_eq!(package.verify(&b"abcd"[..]), Err(Error::Size));
        assert_eq!(package.verify(&b"abd"[..]), Err(Error::Hash));
        assert!(matches!(
            parse(&bytes, key, Platform::WindowsX64, "0.5.4"),
            Err(Error::Platform)
        ));
        for v in ["1.0.0", "1.0.1"] {
            assert!(matches!(
                parse(&bytes, key, Platform::LinuxX64, v),
                Err(Error::Version)
            ))
        }
        let native =
            sign(&serde_json::from_str(&value.to_string().replace("1.0.0", "1.1.0")).unwrap());
        assert!(matches!(check(&native), Err(Error::Version)));
        assert!(parse(&native, key, Platform::LinuxX64, "1.0.0").is_ok());
        assert!(matches!(
            parse(&native, key, Platform::LinuxX64, "1.0.1"),
            Err(Error::Version)
        ));
        let tampered = String::from_utf8(bytes)
            .unwrap()
            .replace("fixture", "changed");
        assert!(matches!(check(tampered.as_bytes()), Err(Error::Signature)));
        value["packages"]["linux-x64"]["url"] =
            json!("https://updates.invid.au/voice-server/1.0.0/%2e%2e/package");
        assert!(matches!(check(&sign(&value)), Err(Error::Location)));
    }
}
