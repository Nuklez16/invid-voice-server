//! One-use native relay tickets. The session owner must hold the lease until
//! logout, removal or expiry. Issuing a ticket grants no room or media access.
use crate::admission::Checked;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use invid_relay::{Command, Grant, Relay};
use std::sync::Arc;
use zeroize::Zeroizing;

pub struct Lease {
    relay: Arc<Relay>,
    session: String,
    sender: u64,
}

#[derive(Debug)]
pub struct Unavailable;

impl Checked {
    /// Consume an admission result only after capacity and mutable policies
    /// have been confirmed. Pass the ticket to the authenticated client once.
    pub fn issue(self, relay: Arc<Relay>) -> Result<(Lease, Zeroizing<String>), Unavailable> {
        let rng = SystemRandom::new();
        let mut random = Zeroizing::new([0u8; 62]);
        rng.fill(&mut *random).map_err(|_| Unavailable)?;
        let hex = |bytes: &[u8]| {
            use std::fmt::Write;
            bytes
                .iter()
                .fold(String::with_capacity(2 * bytes.len()), |mut s, byte| {
                    write!(s, "{byte:02x}").expect("writing into String");
                    s
                })
        };
        let session = hex(&random[..24]);
        let ticket = Zeroizing::new(hex(&random[24..56]));
        let mut sender_bytes = [0; 8];
        sender_bytes[2..].copy_from_slice(&random[56..]);
        let sender = u64::from_be_bytes(sender_bytes);
        if sender == 0 || sender == (1 << 48) - 1 {
            return Err(Unavailable);
        }
        let grant = Grant::initial(
            session.clone(),
            URL_SAFE_NO_PAD.encode(self.device),
            self.identity.id,
            sender,
        );
        relay
            .apply(Command::Issue {
                ticket: ticket.to_string(),
                grant,
            })
            .map_err(|_| Unavailable)?;
        Ok((
            Lease {
                relay,
                session,
                sender,
            },
            ticket,
        ))
    }
}

impl Lease {
    /// Match internal events without exposing the session id to clients.
    pub fn session(&self) -> &str {
        &self.session
    }
    pub fn sender(&self) -> u64 {
        self.sender
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.relay.apply(Command::Revoke {
            session: std::mem::take(&mut self.session),
        });
    }
}
