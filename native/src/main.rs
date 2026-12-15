//! Protocol 2 parent-process adapter for existing installations.
#![forbid(unsafe_code)]
use invid_relay::{Command, Relay, Result};
use serde_json::json;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main]
async fn main() -> Result<()> {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let setup = serde_json::from_str(&lines.next_line().await?.ok_or("missing configuration")?)?;
    let (relay, mut outgoing) = Relay::bind(setup)?;
    let port = relay.local_addr()?.port();
    relay
        .acknowledge(json!({"event":"ready","port":port}))
        .await?;
    let mut writer = tokio::spawn(async move {
        let mut output = tokio::io::stdout();
        while let Some(value) = outgoing.recv().await {
            let mut line = serde_json::to_vec(&value)?;
            line.push(b'\n');
            output.write_all(&line).await?;
            output.flush().await?;
        }
        std::io::Result::Ok(())
    });
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _=&mut writer=>break,
            _=sweep.tick()=>relay.sweep(),
            line=lines.next_line()=>{
                let Some(line)=line? else {break};
                // One bad command must never take every session down with
                // the process. Log only the position: lines carry tickets.
                match serde_json::from_str::<Command>(&line) {
                    // Only new handshakes use the renewed certificate.
                    Ok(Command::Renew { cert, key }) => {
                        match relay.apply(Command::Renew { cert, key }) {
                            Ok(()) => relay.acknowledge(json!({"event":"renewed"})).await?,
                            Err(error) => eprintln!("relay: renewal refused: {error}"),
                        }
                    }
                    Ok(command) => if let Err(error) = relay.apply(command) {
                        eprintln!("relay: command refused: {error}");
                    },
                    Err(error) => eprintln!("relay: unreadable command ({:?} at column {})", error.classify(), error.column()),
                }
            }
            open = relay.accept() => if !open { break; },
        }
    }
    Ok(())
}
