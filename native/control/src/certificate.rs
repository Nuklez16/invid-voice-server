//! The certificate people's apps connect over. Three ways to get one:
//!   self-signed  made here on first start; the app pins its fingerprint
//!   acme         Let's Encrypt for a domain (HTTP-01, needs port 80)
//!   files        a certificate and key the operator supplies
//! One that exists is never remade: the fingerprint apps have pinned stays.
use crate::log;
use aws_lc_rs::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{
    fs,
    net::IpAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

type Failure = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug)]
pub struct Certificate {
    pub cert: String,
    pub key: String,
    /// SHA-256 of the certificate, as the app shows it: AA:BB:…
    pub fingerprint: String,
    /// "self-signed", "acme" or "files": what the app should expect.
    pub mode: &'static str,
    /// When it stops being valid, in milliseconds since 1970.
    pub expires_at: i64,
    /// Why the configured certificate could not be used, if it could not.
    pub problem: String,
}

#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub mode: String,
    pub domain: String,
    pub acme_email: String,
    pub cert_file: String,
    pub key_file: String,
    /// The public address without its port: an IP address or a host name.
    pub public_host: String,
}

/// Certificates are renewed this long before they end.
pub const RENEW_BEFORE: i64 = 30 * 24 * 3_600_000;

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// One DER element: its tag, its contents and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        (length, &rest[count..])
    };
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

/// When a certificate stops being valid, read from its DER.
fn not_after(der: &[u8]) -> Option<i64> {
    let (_, certificate, _) = element(der)?;
    let (_, mut tbs, _) = element(certificate)?;
    // version (if present), serial, signature algorithm, issuer.
    if tbs.first() == Some(&0xa0) {
        tbs = element(tbs)?.2;
    }
    for _ in 0..3 {
        tbs = element(tbs)?.2;
    }
    let (_, validity, _) = element(tbs)?;
    let (_, _, rest) = element(validity)?;
    let (tag, time, _) = element(rest)?;
    let text = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        // UTCTime has two digits for the year: 50 to 99 are the 1900s.
        0x17 => {
            let year: i64 = text.get(..2)?.parse().ok()?;
            (
                if year < 50 { 2000 + year } else { 1900 + year },
                text.get(2..)?,
            )
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    if rest.len() < 10 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let part = |at: usize| rest[at..at + 2].parse::<i64>().ok();
    let days = log::days_from_civil(year, part(0)?, part(2)?);
    Some(((days * 24 + part(4)?) * 60 + part(6)?) * 60_000 + part(8)? * 1000)
}

/// What a certificate and key in PEM are: both must parse, and the pair is
/// described by the certificate's fingerprint and end date.
fn describe(cert: String, key: String, mode: &'static str) -> Result<Certificate, Failure> {
    let der = CertificateDer::pem_slice_iter(cert.as_bytes())
        .next()
        .ok_or("The certificate file holds no certificate.")?
        .map_err(|_| "The certificate could not be read.")?;
    PrivateKeyDer::from_pem_slice(key.as_bytes())
        .map_err(|_| "The private key could not be read.")?;
    let fingerprint: Vec<String> = (digest(&SHA256, &der).as_ref().iter())
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let expires_at = not_after(&der).ok_or("The certificate's end date could not be read.")?;
    Ok(Certificate {
        cert,
        key,
        fingerprint: fingerprint.join(":"),
        mode,
        expires_at,
        problem: String::new(),
    })
}

fn local_addresses() -> Vec<String> {
    let mut found = vec!["127.0.0.1".to_owned(), "::1".to_owned()];
    for interface in if_addrs::get_if_addrs().unwrap_or_default() {
        let address = interface.ip().to_string();
        if !found.contains(&address) {
            found.push(address);
        }
    }
    found
}

/// A ten-year certificate for this machine. The app trusts it by fingerprint.
pub fn make_self_signed(names: &[String]) -> Result<(String, String), Failure> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use rcgen::{
        CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
    };
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let mut all = vec!["localhost".to_owned()];
    for name in names.iter().cloned().chain(local_addresses()) {
        if !name.is_empty() && !all.contains(&name) {
            all.push(name);
        }
    }
    params.subject_alt_names = (all.into_iter())
        .filter_map(|name| match name.parse::<IpAddr>() {
            Ok(address) => Some(SanType::IpAddress(address)),
            Err(_) => Some(SanType::DnsName(name.try_into().ok()?)),
        })
        .collect();
    let mut subject = DistinguishedName::new();
    subject.push(DnType::CommonName, "Invid Voice Server");
    params.distinguished_name = subject;
    let today = time::OffsetDateTime::now_utc();
    params.not_before = today - time::Duration::days(1);
    params.not_after = today + time::Duration::days(3650);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut serial = [0u8; 12];
    SystemRandom::new()
        .fill(&mut serial)
        .map_err(|_| "no randomness")?;
    // Positive, so it is twelve bytes however it is encoded.
    serial[0] = serial[0] & 0x7f | 0x40;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let certificate = params.self_signed(&key)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

/// Writes a private key so that only the service's account can read it.
pub(crate) fn write_private(path: &Path, text: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(text.as_ref())
}

fn self_signed(dir: &Path, settings: &Settings) -> Result<Certificate, Failure> {
    let (cert_path, key_path) = (dir.join("self-signed.crt"), dir.join("self-signed.key"));
    if !cert_path.exists() || !key_path.exists() {
        let names = [settings.public_host.clone(), settings.domain.clone()];
        let (cert, key) = make_self_signed(&names)?;
        write_private(&key_path, &key)?;
        fs::write(&cert_path, cert)?;
        log::info("tls", "Made a self-signed certificate");
    }
    describe(
        fs::read_to_string(cert_path)?,
        fs::read_to_string(key_path)?,
        "self-signed",
    )
}

/// The ACME certificate already held for the domain, if it is not yet due
/// for renewal.
fn held(dir: &Path, domain: &str) -> Option<Certificate> {
    let cert = fs::read_to_string(dir.join(format!("{domain}.crt"))).ok()?;
    let key = fs::read_to_string(dir.join(format!("{domain}.key"))).ok()?;
    let current = describe(cert, key, "acme").ok()?;
    (current.expires_at - now() > RENEW_BEFORE).then_some(current)
}

async fn configured(dir: &Path, settings: &Settings) -> Result<Certificate, Failure> {
    match settings.mode.as_str() {
        "acme" => {
            let domain = &settings.domain;
            if domain.is_empty() {
                return Err("A domain is needed for a Let's Encrypt certificate.".into());
            }
            if let Some(current) = held(dir, domain) {
                return Ok(current);
            }
            log::info(
                "tls",
                format!("Requesting a certificate for {domain} from Let's Encrypt"),
            );
            let (cert, key) = crate::acme::order(dir, domain, &settings.acme_email).await?;
            // Checked before it replaces anything: a reply that is not a
            // certificate and its key leaves the stored pair alone.
            let made = describe(cert, key, "acme")?;
            write_private(&dir.join(format!("{domain}.key")), &made.key)?;
            fs::write(dir.join(format!("{domain}.crt")), &made.cert)?;
            Ok(made)
        }
        "files" => {
            if settings.cert_file.is_empty() || settings.key_file.is_empty() {
                return Err("Set both the certificate file and the key file.".into());
            }
            let cert = fs::read_to_string(&settings.cert_file)?;
            describe(cert, fs::read_to_string(&settings.key_file)?, "files")
        }
        _ => self_signed(dir, settings),
    }
}

/// The certificate to serve. A mode that cannot be satisfied falls back to
/// the self-signed certificate, so the server still starts and the panel can
/// show what went wrong (`problem`).
pub async fn load(data: &Path, settings: &Settings) -> Result<Certificate, Failure> {
    let dir = data.join("tls");
    fs::create_dir_all(&dir)?;
    let problem = match configured(&dir, settings).await {
        Ok(certificate) => return Ok(certificate),
        Err(problem) => problem.to_string(),
    };
    let wanted = match settings.mode.as_str() {
        "acme" => {
            let domain = if settings.domain.is_empty() {
                "(no domain)"
            } else {
                &settings.domain
            };
            format!("a Let's Encrypt certificate for {domain}")
        }
        _ => "the configured certificate files".to_owned(),
    };
    // Loud on purpose: apps that expect a trusted certificate will now refuse to connect.
    log::error(
        "tls",
        format!("CERTIFICATE PROBLEM: could not load {wanted}: {problem}"),
    );
    log::error(
        "tls",
        "Serving the self-signed certificate instead. Apps that connect by domain will refuse it until this is fixed; see the panel's Overview.",
    );
    let mut fallback = self_signed(&dir, settings)?;
    fallback.problem = problem;
    Ok(fallback)
}

/// Milliseconds until a Let's Encrypt certificate should be renewed, or None
/// for one that is not renewed here.
pub fn renew_in(certificate: &Certificate) -> Option<i64> {
    (certificate.mode == "acme").then(|| (certificate.expires_at - now() - RENEW_BEFORE).max(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_self_signed_certificate_is_made_once_and_kept() {
        let dir =
            std::env::temp_dir().join(format!("invid-tls-{}", crate::store::token(8).unwrap()));
        let settings = Settings {
            public_host: "203.0.113.7".into(),
            domain: "voice.example.org".into(),
            ..Settings::default()
        };
        let first = load(&dir, &settings).await.unwrap();
        assert_eq!((first.mode, first.problem.as_str()), ("self-signed", ""));
        assert_eq!(first.fingerprint.len(), 95);
        // Ten years, give or take the day it starts early.
        let years = (first.expires_at - now()) as f64 / (365.25 * 86_400_000.0);
        assert!((9.9..10.1).contains(&years), "{years}");
        let der = CertificateDer::pem_slice_iter(first.cert.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        let has = |needle: &[u8]| der.windows(needle.len()).any(|window| window == needle);
        assert!(has(b"voice.example.org") && has(b"localhost") && has(&[203, 0, 113, 7]));
        // The public address can be a name as well.
        let (pem, _) = make_self_signed(&["den.example.org".into()]).unwrap();
        let der = CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .unwrap()
            .unwrap();
        assert!(der.windows(15).any(|window| window == b"den.example.org"));
        // The same certificate the next time, whatever the names are now.
        let again = load(&dir, &Settings::default()).await.unwrap();
        assert_eq!(again.fingerprint, first.fingerprint);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("tls/self-signed.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Supplied files are used as they are; missing ones fall back, saying why.
        let files = Settings {
            mode: "files".into(),
            cert_file: dir
                .join("tls/self-signed.crt")
                .to_string_lossy()
                .into_owned(),
            key_file: dir
                .join("tls/self-signed.key")
                .to_string_lossy()
                .into_owned(),
            ..Settings::default()
        };
        let supplied = load(&dir, &files).await.unwrap();
        assert_eq!(
            (supplied.mode, supplied.fingerprint.as_str()),
            ("files", first.fingerprint.as_str())
        );
        let missing = load(
            &dir,
            &Settings {
                key_file: String::new(),
                ..files
            },
        )
        .await
        .unwrap();
        assert_eq!(missing.mode, "self-signed");
        assert_eq!(
            missing.problem,
            "Set both the certificate file and the key file."
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn end_dates_are_read_in_both_encodings() {
        // SEQUENCE { SEQUENCE { serial, algorithm, issuer, validity { notBefore, notAfter } } }
        let build = |tag: u8, time: &str| {
            let stamp = |text: &str| [&[tag, text.len() as u8], text.as_bytes()].concat();
            let validity = [stamp(time), stamp(time)].concat();
            let tbs = [
                vec![2, 1, 1, 0x30, 0, 0x30, 0, 0x30, validity.len() as u8],
                validity,
            ]
            .concat();
            let inner = [vec![0x30, tbs.len() as u8], tbs].concat();
            [vec![0x30, inner.len() as u8], inner].concat()
        };
        assert_eq!(
            not_after(&build(0x17, "261215013045Z")),
            Some(1_797_298_245_000)
        );
        assert_eq!(
            not_after(&build(0x18, "20261215013045Z")),
            Some(1_797_298_245_000)
        );
        assert_eq!(
            not_after(&build(0x17, "991231235959Z")),
            Some(946_684_799_000)
        );
        assert_eq!(not_after(&build(0x17, "2612150130")), None);
        assert_eq!(not_after(&[0x30, 0x82]), None);
    }
}
