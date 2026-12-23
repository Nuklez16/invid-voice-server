//! Whispered audio (datagram kind 4) through a real relay: it reaches the
//! whisper's targets wherever they are, and nobody else.
use invid_relay::{Command, Grant, Relay, Setup, WHISPER_EPOCHS};
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{sync::Arc, time::Duration};
use tokio::{io::AsyncReadExt, time::timeout};

fn client(cert: &str) -> Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap())
        .unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"invid/2".to_vec()];
    let mut ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    ep
}

struct Rig {
    relay: Arc<Relay>,
    client: Endpoint,
}

/// A connected session. Its streams stay open while it lives.
struct Peer {
    n: u64,
    conn: Connection,
    _streams: [(quinn::SendStream, quinn::RecvStream); 2],
}

impl Rig {
    fn start() -> Self {
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let cert = made.cert.pem();
        let (relay, mut events) = Relay::bind(Setup {
            bind: "127.0.0.1:0".parse().unwrap(),
            cert: cert.clone(),
            key: made.signing_key.serialize_pem(),
        })
        .unwrap();
        let relay = Arc::new(relay);
        let running = relay.clone();
        tokio::spawn(async move { running.run().await });
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        Self {
            relay,
            client: client(&cert),
        }
    }

    fn base(n: u64) -> Grant {
        Grant::initial(format!("s{n}"), format!("d{n}"), n, 100 + n)
    }

    /// Session `s{n}` of user `n`, media sender 100 + n.
    async fn connect(&self, n: u64) -> Peer {
        let ticket = format!("{n:064x}");
        self.relay
            .apply(Command::Issue {
                ticket: ticket.clone(),
                grant: Self::base(n),
            })
            .unwrap();
        let addr = self.relay.local_addr().unwrap();
        let conn = self
            .client
            .connect(addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut control = conn.open_bi().await.unwrap();
        control.0.write_all(ticket.as_bytes()).await.unwrap();
        assert_eq!(control.1.read_u8().await.unwrap(), 2);
        let mut text = conn.open_bi().await.unwrap();
        text.0.write_all(b"T").await.unwrap();
        assert_eq!(text.1.read_u8().await.unwrap(), 2);
        Peer {
            n,
            conn,
            _streams: [control, text],
        }
    }

    /// In `room` (none for a closed grant), with or without the microphone.
    fn grant(&self, n: u64, room: Option<&str>, microphone: bool) {
        let grant = Self::base(n).media(room.map(str::to_owned), microphone, true, 64000, 10);
        self.relay.apply(Command::Update { grant }).unwrap();
    }

    fn whisper(&self, n: u64, media_epoch: u32, to: &[u64]) {
        self.relay
            .apply(Command::Whisper {
                session: format!("s{n}"),
                media_epoch,
                to: to.iter().map(|n| format!("s{n}")).collect(),
            })
            .unwrap();
    }
}

fn datagram(kind: u8, sender: u64, epoch: u32, tag: u8) -> Vec<u8> {
    let mut data = vec![0u8; 60];
    data[0] = kind;
    data[5] = 1;
    data[8..16].copy_from_slice(&sender.to_be_bytes());
    data[16..20].copy_from_slice(&epoch.to_be_bytes());
    data[59] = tag;
    data
}

impl Peer {
    fn send(&self, kind: u8, epoch: u32, tag: u8) {
        self.send_raw(datagram(kind, 100 + self.n, epoch, tag));
    }
    fn send_raw(&self, data: Vec<u8>) {
        self.conn.send_datagram(data.into()).unwrap();
    }
    /// Kind and tag of everything that arrives until `ms` pass in silence.
    async fn heard(&self, ms: u64) -> Vec<(u8, u8)> {
        let mut all = Vec::new();
        while let Ok(data) = timeout(Duration::from_millis(ms), self.conn.read_datagram()).await {
            let data = data.unwrap();
            all.push((data[0], data[data.len() - 1]));
        }
        all
    }
}

const W: u32 = WHISPER_EPOCHS;

#[tokio::test]
async fn only_the_targets_hear_a_whisper_wherever_they_are() {
    let rig = Rig::start();
    // 1 whispers; 2 shares its room; 3 is in another; 4 in none yet.
    let (one, two) = (rig.connect(1).await, rig.connect(2).await);
    let (three, four) = (rig.connect(3).await, rig.connect(4).await);
    rig.grant(1, Some("a"), true);
    rig.grant(2, Some("a"), true);
    rig.grant(3, Some("b"), true);
    rig.whisper(1, W, &[3, 4]);
    one.send(4, W, 1);
    assert_eq!(three.heard(200).await, [(4, 1)]);
    assert_eq!(four.heard(200).await, [(4, 1)]);
    assert!(two.heard(200).await.is_empty(), "the room heard a whisper");
    // Room speech still goes to the room alone.
    one.send(1, 1, 2);
    assert_eq!(two.heard(200).await, [(1, 2)]);
    assert!(three.heard(200).await.is_empty() && four.heard(1).await.is_empty());

    // A target taken off hears nothing more, with no new key.
    rig.whisper(1, W, &[4]);
    one.send(4, W, 3);
    assert_eq!(four.heard(200).await, [(4, 3)]);
    assert!(
        three.heard(200).await.is_empty(),
        "a removed target heard more"
    );
    // The next key's epoch; the one before is closed.
    rig.whisper(1, W + 1, &[3]);
    rig.whisper(1, W, &[]);
    one.send(4, W, 4);
    one.send(4, W + 1, 5);
    assert_eq!(three.heard(200).await, [(4, 5)]);
    assert!(four.heard(200).await.is_empty());
}

#[tokio::test]
async fn a_whisper_needs_its_epoch_its_sender_and_the_microphone() {
    let rig = Rig::start();
    let (one, two, three) = (
        rig.connect(1).await,
        rig.connect(2).await,
        rig.connect(3).await,
    );
    rig.grant(1, Some("a"), true);
    rig.grant(2, Some("a"), true);
    rig.grant(3, Some("b"), true);
    rig.whisper(1, W, &[3]);
    // Never opened, a room's epoch, and speech under a whisper's.
    one.send(4, W + 1, 1);
    one.send(4, 1, 1);
    one.send(1, W, 1);
    // Someone else's sender number, and someone else using this epoch.
    one.send_raw(datagram(4, 102, W, 1));
    two.send(4, W, 1);
    two.send_raw(datagram(4, 101, W, 1));
    // Longer than a frame of speech may be.
    let mut long = datagram(4, 101, W, 1);
    long.resize(32 + 17 + 16 + 80 + 1, 1);
    one.send_raw(long);
    assert!(three.heard(250).await.is_empty());
    assert!(two.heard(1).await.is_empty());

    // Without the microphone, nothing; with it back, it flows again.
    rig.grant(1, Some("a"), false);
    one.send(4, W, 2);
    assert!(three.heard(200).await.is_empty());
    rig.grant(1, Some("a"), true);
    one.send(4, W, 3);
    assert_eq!(three.heard(200).await, [(4, 3)]);
    // The next generation of the whisperer's room, then a closed grant.
    rig.grant(1, Some("a2"), true);
    one.send(4, W, 4);
    assert_eq!(three.heard(200).await, [(4, 4)]);
    rig.grant(1, None, true);
    one.send(4, W, 5);
    assert!(three.heard(200).await.is_empty());
}

#[tokio::test]
async fn whispers_and_speech_share_one_budget() {
    let rig = Rig::start();
    let (one, two, three) = (
        rig.connect(1).await,
        rig.connect(2).await,
        rig.connect(3).await,
    );
    rig.grant(1, Some("a"), true);
    rig.grant(2, Some("a"), true);
    rig.grant(3, Some("b"), true);
    rig.whisper(1, W, &[3]);
    let full = |kind, epoch| {
        let mut data = datagram(kind, 101, epoch, 0);
        data.resize(32 + 17 + 16 + 80, 0);
        data
    };
    // Far more than half a second of speech at once, alternating.
    for _ in 0..300 {
        one.send_raw(full(1, 1));
        one.send_raw(full(4, W));
    }
    let (spoken, whispered) = (two.heard(200).await.len(), three.heard(50).await.len());
    // One budget is half a second of 100 datagrams of 145 bytes each and
    // 1152 bytes more, and what comes in while they are sent.
    assert!(spoken > 0 && whispered > 0, "{spoken} {whispered}");
    let total = spoken + whispered;
    assert!((8..90).contains(&total), "{spoken} + {whispered}");
    // Spent by speech alone, there is none left for a whisper.
    for _ in 0..600 {
        one.send_raw(full(1, 1));
    }
    one.send_raw(full(4, W));
    assert!(!two.heard(200).await.is_empty());
    assert!(
        three.heard(50).await.is_empty(),
        "a whisper had its own budget"
    );
}
