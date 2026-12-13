# Native communications protocol 2

Development contract for the coordinated desktop and server upgrade. Both require protocol 2.

The existing signed pass, certificate pin and TLS 1.3 policy bootstrap one device session. The Node daemon grants a fresh 256-bit random bearer ticket through that session. The Rust child accepts grants only over inherited pipes. The ticket is presented once on the first bidirectional QUIC stream after handshake, expires in 30 seconds and is never logged. Bind each ticket to the expected device and session. Revoke the previous connection and any unused grants on a move, disconnect, permission loss or device replacement. Disable early data. Use ALPN invid/2.

Reliable streams carry length-delimited control and channel text records. The authenticated connection supplies the identity, never a client-supplied user id. The daemon applies the existing permissions, persistence and rate limits. Stopping voice must leave text available. Separate MLS groups hold voice devices and text readers. The history device is excluded from media.

Media datagrams are at most 1152 bytes. Integers use network byte order. The first 32 bytes are the media kind (1 microphone, 2 shared sound, 3 screen), flags (bit zero for video keyframe), fragment number and count (u16 each), reserved (two zero bytes), sender handle (u64), epoch (u32), frame sequence (u64), and timestamp (u32, 48 kHz audio or 90 kHz video). Sequence is per sender, epoch and kind. Authenticate the common header with the fragment number set to zero. Seal the complete encoded frame once before fragmentation. All fragments except the last carry 1120 bytes. Audio uses one fragment. Limit video to 2048 fragments. Discard incomplete frames at their deadline. Verify SFrame authentication before advancing replay state or decoding. Forward only between current members of the same channel and epoch. Never transcode or retransmit media.

Deploy both sides together after backing up the database, configuration and device stores. Require a matching protocol before issuing a grant. Preserve v1 ciphertext and key wraps. Distinguish new records with an explicit version. Restore matching snapshots and binaries together on rollback. Retain new records for recovery and never downgrade them to plaintext.

## Session and reliable records

Use TCP and UDP on the same configured port, default 9987. The relay requests a dual-stack UDP socket and falls back to IPv4 when dual stack is unavailable. The client reuses the TLS probe peer address for QUIC. Allow traffic for each advertised address family. HTTPS still carries bootstrap, icons and file transfers. On QUIC stream 0 the client writes the 64 lowercase hexadecimal ASCII ticket bytes. After receiving a single byte with value 2, open the next bidirectional stream and write ASCII T. Wait for the same acknowledgement. Thereafter each record is a four-byte big-endian byte length followed by nonempty UTF-8 JSON. Requests are capped at 1 MiB. Server records allow up to 16 MiB for history pages and quoted replies. Use the second stream for text operations, live messages and their replies. Other operations use stream 0. Sequence records within a stream. Neither stream implies arrival order on the other.

The server adds a random 32-byte base64url challenge to hello. Register before any other operation. Sign the UTF-8 bytes of `invid-device-proof-v2\n` followed by compact JSON of `[deviceId, challenge]` with the device's Ed25519 key. Send the unpadded base64url signature as `proof` alongside the signed bundle. The ticket and bundle must identify the same device. A connection loss invalidates its media grants and a new handshake requires a fresh ticket.

## Groups

The operations below use a voice or text prefix. Each includes channelId and the random 32-byte generation identifier. The server sends an ordered roster of device, user, signingKey and sender entries. Verify every entry against signed, pinned bundles. The first member creates the group. The server discards old grants before issuing a replacement roster.

1. Each client sends `package` with a fresh serialized MLS KeyPackage. The creator sends null.
2. For multiple members, `packages` gives the creator the other packages in order. It adds all members and sends a serialized MLS Welcome with the ratchet tree via `welcome`. A solo creator advances the epoch with a self-update.
3. Verify the group identifier, exact membership and key bindings. Each member sends `confirm` with a 32-byte exporter confirmation. All confirmations must match before the relay opens media or the server sends `text.ready`. A nonresponding device can delay the group. Never fall back to plaintext.
4. A `voice.grant` has a sender, room generation, epoch, microphone and screenshare permissions, bitrate and frameMs. Epoch zero closes transmission. Every replacement starts a fresh MLS group at epoch one. The default microphone frame is 10 ms. A server can select 5 ms after a restart. Shared sound stays at 10 ms. AEC and denoising may still buffer 10 ms.

Use the pinned OpenMLS 0.10.0-rc.2 and libcrux provider 0.5.0-rc.2 draft suite MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 for development. Independent review of this suite and the integration is required before production. Sender keys come from the group exporter with a separate context per media kind and sender. SFrame uses AES-GCM-256 with SHA-512.

## Group lifecycle

Rotate active voice groups after 30 minutes and online text groups after 60 minutes. The archive epoch is independent. Revoke the previous generation before sending another roster. The `expired` field on a voice revocation and `generation` on `text.expired` identify the retired group. Ignore late responses to superseded exchanges.

Each package, Welcome and confirmation stage has eight seconds with a one-second maintenance interval. Retry a stalled or inconsistent exchange once with a fresh generation. On a second voice timeout, release only voice seats missing packages, the leader missing a Welcome, or missing confirmers as appropriate. A repeated disagreement ends voice for that group because the relay cannot identify the incorrect exporter. Text failure emits `text.failed` with channelId and generation followed by `text.expired`. The next prepare rebuilds the full authorised roster. Neither failure closes unrelated sessions. No partial group receives a grant.

The relay reserves 64 KiB of datagram queue space against video and 16 KiB against system audio to protect speech. These limits are queue policies, not latency guarantees.

## Text and history

`text.prepare` creates or locates the online reader group. The daemon retains up to 32 active text groups and signals expiry on eviction. A new message or edit carries `sealed` with v equal to 2, generation, mls, epoch, device, iv and ct. Encrypt compact JSON of `[epoch, signedBody]` with MLS. The archive uses the same signed body and existing text key with UTF-8 compact JSON of `["invid-archive-v2", channelId, epoch, authorUserId, device, generation, mls]` as AES-GCM additional authenticated data. An edit has `edited: true` in the message.updated event. Reactions and other metadata updates do not consume the MLS ratchet again.

Recipients compare the live body to the authenticated archive when opening it. Archive reads can use the wrapped epoch without a live session from the original send. Legacy records with no outer version retain the original authenticated data. History access intentionally retains the ability to decrypt archived messages, including through the optional operator device. The archive therefore does not inherit MLS forward secrecy. Permissions, routing metadata and message sizes remain visible to the server.
