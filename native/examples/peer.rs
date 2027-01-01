// Integration fixture. Trust only the certificate from the ephemeral test server.
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde_json::Value;
use std::{
    error::Error,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[path = "peer/keys.rs"]
mod keys;
use keys::Keeper;
/// The text keys it keeps, when it is given a device, and where its answers go.
type Keys = Option<(Mutex<Keeper>, tokio::sync::mpsc::UnboundedSender<Value>)>;
type Result<T> = std::result::Result<T, Box<dyn Error>>;
async fn read(mut stream: quinn::RecvStream, keys: &Keys) -> Result<()> {
    loop {
        // A stream the relay finished (revoked and drained) ends cleanly.
        let n = match stream.read_u32().await {
            Ok(n) => n as usize,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if n > 16 * 1024 * 1024 {
            return Err("oversized frame".into());
        }
        let mut buf = vec![0; n];
        stream.read_exact(&mut buf).await?;
        let Some((keeper, answers)) = keys else {
            println!("{}", std::str::from_utf8(&buf)?);
            continue;
        };
        let mut record: Value = serde_json::from_slice(&buf)?;
        for answer in keeper.lock().unwrap().receive(&mut record) {
            answers.send(answer)?;
        }
        println!("{record}");
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let init: Value = serde_json::from_str(&lines.next_line().await?.ok_or("missing session")?)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(
        init["cert"].as_str().unwrap().as_bytes(),
    )?)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"invid/2".to_vec()];
    let mut ep = Endpoint::client("127.0.0.1:0".parse()?)?;
    let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    // {"idleMs": n}: a short idle time-out, with keep-alives, as the app
    // uses, so a peer killed without closing is noticed soon.
    if let Some(ms) = init["idleMs"].as_u64() {
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(std::time::Duration::from_millis(ms).try_into()?))
            .keep_alive_interval(Some(std::time::Duration::from_millis(ms / 3)));
        client.transport_config(Arc::new(transport));
    }
    ep.set_default_client_config(client);
    let conn = ep
        .connect(format!("127.0.0.1:{}", init["port"]).parse()?, "localhost")?
        .await?;
    // Hold an unauthenticated connection open (no ticket) until stdin closes.
    if init["hold"] == true {
        println!("{{\"held\":true}}");
        while lines.next_line().await?.is_some() {}
        return Ok(());
    }
    let (mut control, mut a) = conn.open_bi().await?;
    control
        .write_all(init["ticket"].as_str().unwrap().as_bytes())
        .await?;
    assert_eq!(a.read_u8().await?, 2);
    let (mut text, mut b) = conn.open_bi().await?;
    text.write_all(b"T").await?;
    assert_eq!(b.read_u8().await?, 2);
    // {"device": {bundle, x25519, mlkem, ed25519}, "webhooks": true?, "silent":
    // true?}: it keeps that device's text keys. Without `webhooks` it is an app
    // from before them; a silent one shares no key it is asked for.
    let (answer, mut answers) = tokio::sync::mpsc::unbounded_channel();
    let keys: Keys = match &init["device"] {
        Value::Null => None,
        device => {
            let (webhooks, silent) = (init["webhooks"] == true, init["silent"] == true);
            let keeper = Keeper::new(device, webhooks, silent).ok_or("invalid device")?;
            Some((Mutex::new(keeper), answer.clone()))
        }
    };
    let write = async {
        loop {
            let mut line = tokio::select! {
                line = lines.next_line() => match line? {
                    Some(line) => line,
                    None => break,
                },
                Some(answer) = answers.recv() => answer.to_string(),
            };
            let frame: Value = serde_json::from_str(&line)?;
            // {"start": {...}}: makes a new text epoch (see Keeper::start).
            if let Some((keeper, _)) = keys.as_ref().filter(|_| frame["start"].is_object()) {
                let made = keeper.lock().unwrap().start(&frame["start"]);
                line = made.ok_or("invalid epoch")?.to_string();
            }
            // {"seal": {...}}: writes a message (see Keeper::seal).
            if let Some((keeper, _)) = keys.as_ref().filter(|_| frame["seal"].is_object()) {
                let sealed = keeper.lock().unwrap().seal(&frame["seal"]);
                line = sealed.ok_or("no key for the message")?.to_string();
            }
            // A media datagram, as hex. The relay forwards or drops it unread.
            if let Some(hex) = frame["datagram"].as_str() {
                let bytes = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
                    .collect::<std::result::Result<Vec<u8>, _>>()?;
                conn.send_datagram(bytes.into())?;
                continue;
            }
            // Bytes as they are, unframed, for malformed-input tests:
            // {"raw": hex, "stream": "text"?}; {"finish": true} ends the stream.
            if let Some(hex) = frame["raw"].as_str() {
                let bytes = (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
                    .collect::<std::result::Result<Vec<u8>, _>>()?;
                let out = if frame["stream"] == "text" {
                    &mut text
                } else {
                    &mut control
                };
                out.write_all(&bytes).await?;
                if frame["finish"] == true {
                    out.finish()?;
                }
                continue;
            }
            let text_op = frame["op"].as_str().unwrap_or("").starts_with("text.");
            let out = if text_op || frame["seal"].is_object() {
                &mut text
            } else {
                &mut control
            };
            out.write_u32(line.len() as u32).await?;
            out.write_all(line.as_bytes()).await?;
        }
        Ok::<(), Box<dyn Error>>(())
    };
    let media = async {
        loop {
            // The streams say how the connection ended, once what the server
            // sent before that is read. Ending here could lose the last of it.
            let Ok(data) = conn.read_datagram().await else {
                std::future::pending().await
            };
            let hex: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
            println!("{{\"datagram\":\"{hex}\"}}");
        }
        #[allow(unreachable_code)]
        Ok::<(), Box<dyn Error>>(())
    };
    let reads = async {
        tokio::select! {
            r = async { tokio::try_join!(read(a, &keys), read(b, &keys)).map(|_| ()) } => r,
            r = media => r,
        }
    };
    tokio::select! {r=reads=>r?,r=write=>r?}
    conn.close(0u32.into(), b"closed");
    ep.wait_idle().await;
    // A pending read of stdin would keep the runtime from shutting down
    // after the server ended the connection.
    std::process::exit(0)
}
