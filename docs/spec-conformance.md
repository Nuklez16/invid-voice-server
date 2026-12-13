# Native voice and text implementation status

Protocol 2 is a coordinated development upgrade. See [Native communications](native-communications.md) and [Protocol](protocol.md). Independent review of the pinned draft MLS suite and integration is required before production. Implementation status here describes the code, without a claim of runtime certification or measured latency.

| Area | Implementation and limits |
| --- | --- |
| Transport | Dual-stack QUIC over UDP where supported for live traffic with separate control and text streams. HTTPS for bootstrap and files. Same TLS 1.3 hybrid group and certificate on both. No TCP fallback for live sessions. |
| Encryption | AES-256-GCM preferred in TLS with ChaCha20-Poly1305 also available. QUIC also lists AES-128-GCM last, which RFC 9001 requires for Initial packets; the server's order keeps AES-256 in use. MLS uses the draft hybrid ML-KEM-768/X25519 suite. Separate text and voice groups. SFrame protects encoded media. |
| Authentication | Signed pass, single-use ticket, signed device proof and exact roster checks. Membership changes replace online groups. No publication until all members confirm. At most 16 unauthenticated QUIC connections per source address (IPv6 /64) and 1,024 in all. |
| Voice | Windows WASAPI and Rust processing at 48 kHz with 10 ms or 5 ms Opus, per-channel bitrate, RNNoise, echo cancellation, gain control and adaptive playout. Opus DTX and in-band FEC use 10 ms mode. |
| Sharing | Windows Graphics Capture, Media Foundation H.264 and process loopback Opus via encrypted datagrams. No media transcoding or retransmission at the relay. |
| Text | MLS live messages and edits plus persistent signed, AES-GCM encrypted history. Existing hybrid archive wraps, encrypted attachments, files and optional operator history access are retained. |
| Storage | Server metadata remains visible. Windows protects device private keys with current-user DPAPI inside encrypted IndexedDB. Archive epoch keys and pins retain WebCrypto protection. Retained history does not have per-message forward secrecy. |
| Devices | One voice connection per person. Online text membership is per registered device. A stalled stage triggers one fresh group before releasing affected voice seats or retiring the failed text group. Voice rotation is make-before-break on the server: people who stay keep the previous generation for up to 20 seconds until the next is confirmed; leavers lose media at once. Invid Desktop 0.6.0 drops its previous group on a new roster, so it still has a short gap. |
| Verification | Windows device behaviour, packet loss, background performance, screen synchronisation and interoperability need separate validation. The MLS suite and integration have not had an independent cryptographic audit. |
