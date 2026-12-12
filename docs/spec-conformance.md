# Invid.au Voice & Text Communications Specification: where this release stands

This release meets the specification on the current stack: Invid Desktop's WebView, LiveKit for media, and this Node server. The parts that need a native engine (QUIC, SFrame, MLS) are planned for the next release. Nothing here claims MLS, SFrame or QUIC.

**Met** means done as the spec says. **Partly** means done with a stated difference. **Next release** means it needs the native engine.

## Encryption

| Requirement | Status | How |
| --- | --- | --- |
| AES-256-GCM primary | Met | TLS 1.3 prefers TLS_AES_256_GCM_SHA384. Messages, attachments, file records and key wraps use AES-256-GCM. Voice frames use AES-GCM with 256-bit keys. |
| ChaCha20-Poly1305 alternative | Met (transport) | Offered in TLS 1.3 after AES-256-GCM. End-to-end layers use AES-256-GCM only. |
| Hybrid X25519 + ML-KEM-768 | Met | TLS uses X25519MLKEM768 only, on the server and in the app's tunnel. Every end-to-end key is wrapped with X25519 and ML-KEM-768 combined ([e2ee.md](e2ee.md)). |
| TLS 1.3 with HKDF-SHA-384 | Met | TLS 1.3 only, with SHA-384 suites preferred. End-to-end keys are derived with HKDF-SHA-384. |
| E2EE by default, no unencrypted fallback | Met (with the history option) | The server refuses plain messages and stores attachments and files as opaque bytes. Voice won't join without frame encryption. If an operator turns on "Let newcomers read history straight away", that server can read its text history; this is off by default and announced in every channel header. |
| Forward secrecy and key rotation | Partly | TLS is ephemeral. Voice keys rotate whenever anyone joins or leaves. Text keys rotate on ban, kick and device removal, and daily. Within one epoch, keys don't ratchet per message as MLS would. |
| Replay protection and device authentication | Met | Each message has a unique id inside its signature. Devices are Ed25519-signed, pinned on first use and compared by security code. Voice passes are single-use, and a server that changes its id is refused. |
| Independent voice, text and attachment keys | Met | Separate keys are derived with HKDF-SHA-384 for voice, text and files, per channel and epoch. Each attachment has its own random key. |

## Voice

| Requirement | Status | How |
| --- | --- | --- |
| Opus 48 kHz, 64/128 kbps | Met | Bitrate per channel, from 64 to 128 kbps. |
| 10 ms / 5 ms frames | Next release | WebRTC in the WebView sends 20 ms frames. |
| QUIC datagrams | Next release | Media goes over WebRTC (DTLS-SRTP over UDP). |
| SFrame + MLS | Next release | Frames use LiveKit's frame encryption (AES-GCM, 256-bit) with keys delivered by Invid E2EE v1. |
| Adaptive jitter buffer | Met | WebRTC's NetEQ. |
| RNNoise | Met | A WebAssembly AudioWorklet at 48 kHz, with the browser's suppression as fallback. |
| No transcoding, no retransmission | Met | The SFU forwards Opus as sent. Voice is not retransmitted; Opus FEC/RED is used instead. |

## Text

| Requirement | Status | How |
| --- | --- | --- |
| MLS with AES-256-GCM | Partly | AES-256-GCM sealed messages under per-channel epoch keys. Group keys are signed commits with hybrid wraps, not MLS. |
| QUIC streams | Next release | Text goes over WebSocket, inside TLS 1.3. |
| AES-256-GCM attachments | Met | Encrypted in the app before upload. |
| Encrypted database and local storage | Partly | Content is end-to-end encrypted in the server's database, and deleted rows are overwritten (secure_delete). Metadata (who, when, which channel) is not encrypted. The app's keys and pins are encrypted in IndexedDB under a non-extractable key; DPAPI protection is planned. |
| Multi-device | Partly | Up to 10 devices a person, each with its own keys. A newer connection still replaces an older one, so only one device is connected at a time. |
| Rekey on membership change | Met | Voice: on every join and leave. Text: on ban, kick and device removal. |
| Persistent encrypted history | Met | Stored sealed. Members read what they missed with their own wraps, and newcomers get older keys from members (or from the history device if the operator turned it on). |

## Architecture

| Requirement | Status | How |
| --- | --- | --- |
| Native Rust engine | Next release | Today only the TLS tunnel is native (rustls with aws-lc-rs). |
| Hardware-accelerated crypto | Met | AES-GCM in WebCrypto, aws-lc-rs and OpenSSL uses AES-NI. |
