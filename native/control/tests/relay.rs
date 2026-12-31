use invid_control::{
    admission::{Admission, Policy},
    pass::{Keys, Passes},
};
use invid_relay::{Relay, Setup};
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::{Value, json};
use std::{process::Command, sync::Arc, time::Duration};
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

#[tokio::test]
async fn authenticated_ticket_is_single_use_and_lease_revokes() {
    let output = Command::new("node").arg("tests/pass.mjs").output().unwrap();
    assert!(output.status.success());
    let f: Value = serde_json::from_slice(&output.stdout).unwrap();
    let keys = Keys::from_jwks(f["keys"].as_str().unwrap().as_bytes()).unwrap();
    let admission = Admission::new(Passes::new("srv_test".into(), 32));
    let certs = Command::new("node").args(["--input-type=module","-e",
        "import { makeSelfSigned } from '../../src/tls.ts'; process.stdout.write(JSON.stringify(await makeSelfSigned([])))"]).output().unwrap();
    assert!(certs.status.success());
    let tls: Value = serde_json::from_slice(&certs.stdout).unwrap();
    let cert = tls["cert"].as_str().unwrap();
    let client = client(cert);
    let (relay, mut events) = Relay::bind(Setup {
        bind: "127.0.0.1:0".parse().unwrap(),
        cert: cert.into(),
        key: tls["key"].as_str().unwrap().into(),
    })
    .unwrap();
    let relay = Arc::new(relay);
    let addr = relay.local_addr().unwrap();
    let exercise = async {
        let authenticate = |pass: &Value| {
            serde_json::to_vec(&json!({"protocol":2,
            "deviceId":"AAAAAAAAAAAAAAAAAAAAAA","pass":pass}))
            .unwrap()
        };
        let empty = Default::default();
        let policy = || Policy {
            keys: &keys,
            banned: &empty,
            password_record: None,
            relay_available: true,
            invites: None,
            bots: None,
        };
        let checked = admission
            .check(addr.ip(), 1_000_000, policy(), &authenticate(&f["valid"]))
            .await
            .unwrap();
        let (lease, ticket) = checked.issue(relay.clone()).unwrap();
        assert!(lease.sender() > 0 && lease.sender() < (1 << 48) - 1);
        let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut control, mut reply) = conn.open_bi().await.unwrap();
        control.write_all(ticket.as_bytes()).await.unwrap();
        assert_eq!(reply.read_u8().await.unwrap(), 2);
        let (mut text, mut response) = conn.open_bi().await.unwrap();
        text.write_all(b"T").await.unwrap();
        assert_eq!(response.read_u8().await.unwrap(), 2);
        let joined = events.recv().await.unwrap();
        assert_eq!(joined["event"], "joined");
        assert!(joined["session"].as_str() == Some(lease.session()));
        let checked = admission
            .check(addr.ip(), 1_000_000, policy(), &authenticate(&f["another"]))
            .await
            .unwrap();
        let (cancelled, unused) = checked.issue(relay.clone()).unwrap();
        drop(cancelled);
        for denied in [&ticket, &unused] {
            let second = client.connect(addr, "localhost").unwrap().await.unwrap();
            let (mut tx, mut rx) = second.open_bi().await.unwrap();
            tx.write_all(denied.as_bytes()).await.unwrap();
            assert!(rx.read_u8().await.is_err());
        }
        assert!(conn.close_reason().is_none());
        drop(lease);
        conn.closed().await;
    };
    tokio::select! {
        _ = relay.run() => panic!("unexpected relay shutdown"),
        result = timeout(Duration::from_secs(12),exercise) => result.unwrap(),
    }
}
