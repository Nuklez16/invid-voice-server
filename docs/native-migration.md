# Voice Server migration ledger

A historical record of the move from the 1.0.0 Node server to the native server, written from 13 to 20 December 2026 while 1.1.0 was built. Statements about what was not yet done describe that time; where one is now plainly wrong it has been corrected. For the server as it is now see the [README](../README.md), the [operating guide](operating.md) and [protocol.md](protocol.md).

The full 1.1.0 checklist for both repositories, with status, is in the desktop repository: `docs/release-1.1.0-checklist.md` on `develop`.

See the [1.0.0 bridge and 1.1.0 native upgrade path](bridge.md).

[Tracker #23](https://github.com/Nuklez16/invid-voice-server/issues/23). Fetched 14 December 2026. Master and v0.5.4 at f9962aef69bcf24c93346f34144e59f3eaacbe71 and develop at 0bea852bc724994e450da5532c7b42afee0f158e share tree 95dc8ab6bb8bb6055c0a17bc408ccd87064124a8. No outstanding changes at inspection.

## Parity matrix

All native control replacements require integration and differential testing. Retain the 0.5.4 runtime during validation.

| Current owner | Native destination and required checks |
|---|---|
| main, app, log | CLI and process supervisor, structured logs with bounded local tail, separate voice and process restarts |
| clientServer, http, auth, tlsPolicy | Axum with TLS 1.3 hybrid KEX, signed audience-bound voice passes, replay cache, legacy and parameterised scrypt, bounded login work, HTTP sessions bound to live connections |
| tls | Preserve self-signed identity, ACME renewal and supplied files. Verify certificate replacement across TLS and relay |
| hub, refusal | Ordered channel changes, visibility, categories, roles, moderation, slow mode, spam limits, audit records, device limits and error codes |
| permissions | Typed snapshots. Everyone and assigned roles combine by union. Admin wildcard bypasses channel overrides. Apply everyone deny then allow, then all role denies then all allows. Threads inherit parents. Compare role position separately. Revoke routing before publishing changed access |
| nativeRelay, nativeRooms | Replace line IPC with bounded in-process commands. Keep Quinn, ticket binding, stream budgets and opaque forwarding. Review byte accounting and unbounded channel declarations before load tests |
| e2ee, history | Validate bundles, signed commits and epochs. Preserve optional server access to archived text only when historyEscrow is enabled (default off). Live voice and sharing stay encrypted |
| store | SQLite worker outside forwarding, prepared statements, WAL consistency, existing retention, opaque files and attachments, emoji, category images and schema fixtures |
| panelServer, panel/src | Retain compiled Preact assets, setup, cookie authentication, localhost default, explicit remote HTTPS, service, update, settings, logs and moderation routes below |
| service, packaging | Keep Windows InvidVoiceServer, WinSW, tray, run-mode.json, switch and update tasks, ProgramData/InvidVoice and firewall rules. Debian invid-voice runs /opt/invid-voice/invid-voice with /var/lib/invid-voice. Preserve hardening, update path, timer and manual controls |
| updater | Verify Ed25519 over exact signed feed text and package hash, size, origin, platform and version. Preserve Windows wizard, ZIP and Debian tar.gz |

## Contract index

[Protocol 2](protocol.md) governs framing, events, refusal shapes and MLS sequencing. Keep [archive rules](e2ee.md) and [operator procedures](operating.md).

Client prefix /api. OPTIONS preflight, GET info, POST session, POST files and attachments, GET files/{id}, GET and HEAD attachments/{id}, emojis/{id} and category-icons/{id}. Preserve range, visibility and attached-session checks.

Panel prefix /api. Serve static assets separately.

| Method | Paths without leading slash |
|---|---|
| GET | state, overview, update, service, channels, channels/{id}/overrides, categories, category-icons/{id}, members, members/inactive/{days}, roles, bans, keys, emojis, emojis/{id}, settings, logs, audit |
| POST | setup, login, logout, voice, restart, update, service/mode, service/boot, channels, channels/order, categories, members/prune, members/{id}/{admin,roles,kick,ban,mute,move,timeout}, roles, roles/order, keys, emojis |
| PUT | channels/{id}/overrides, categories/{id}/image, settings |
| PATCH | channels/{id}, categories/{id}, roles/{id} |
| DELETE | channels/{id}, categories/{id}, categories/{id}/image, roles/{id}, bans/{id}, keys/{id}, emojis/{id} |

CLI defaults to run. Keep setup-code, privilege-key [label], reset-panel-password, settings, set name value, service (status, start, stop, restart, enable, disable, mode, install, uninstall), update (check, run, finish), --data, --keys, --native-relay, --json, --mode, --user, --pause, --install, --target, --result, --version/-v and --help/-h. Retain INVID_VOICE_DATA, INVID_VOICE_KEYS and INVID_VOICE_RUN.

Relay commands include issue, revoke, deliver, update and renew. Native MLS includes voice and text package, welcome, confirm, reject and text.prepare.

Hub operations — activity, stats.report, member.info, member.list, files.list, file.delete, channel.join, channel.leave, device.register, device.remove, e2ee.commit, e2ee.keys, voice.state, typing, text.history, text.send, text.edit, text.delete, reaction.add, reaction.remove, read.mark, message.pin, message.unpin, pins.list, thread.create, thread.update, threads.list, key.redeem, channel.create, channel.update, channel.delete, channel.reorder, channel.permissions, category.create, category.update, category.delete, role.create, role.update, role.delete, role.reorder, member.roles, member.poke, member.kick, member.leave, member.move, member.mute, member.timeout, member.ban, member.unban, member.admin, bans.list

### Default settings

| Field | Default |
|---|---|
| serverName | Invid Voice Server |
| nameColour | (empty) |
| serverPassword | (empty) |
| maxUsers | 64 |
| panelPassword | (empty) |
| clientPort | 9987 |
| panelPort | 9988 |
| integrationsPort | 0 (off) |
| webhookPictures | 1 |
| panelHost | 127.0.0.1 |
| tlsMode | self-signed |
| domain | (empty) |
| acmeEmail | (empty) |
| certFile | (empty) |
| keyFile | (empty) |
| publicIp | (empty) |
| voiceEnabled | 1 |
| voiceFrameMs | 10 |
| maxFileMb | 100 |
| filesQuotaMb | 2048 |
| maxImageMb | 10 |
| maxVideoMb | 50 |
| maxAudioMb | 20 |
| historyEscrow | 0 |
| autoUpdate | 1 |
| spamMessages | 8 |
| spamMentions | 10 |
| spamAttachments | 10 |
| spamNewMemberMinutes | 0 |
| afkChannel | (empty: none) |
| afkMinutes | 15 |
| inviteSite | https://voice.invid.au |

### SQLite history

Each SCHEMA entry and user_version increment share one transaction. Preserve the original serverId. The following table lists affected schema objects by step. Consult src/store.ts for data conversions.

| Version | Objects |
|---|---|
| 1 | settings, channels, members, messages, messages_by_channel, roles, member_roles, bans, privilege_keys, audit_log |
| 2 | files, files_channel |
| 3 | attachments, attachments_message, emojis |
| 4 | messages, attachments, reactions |
| 5 | channels |
| 6 | devices, devices_user, text_epochs, epoch_wraps, epoch_wraps_device, messages, files |
| 7 | roles, channel_overrides, channels, channels_parent, channels_origin, members, messages, messages_pinned, message_mentions, message_mentions_member, read_markers |
| 8 | roles |
| 9 | categories, channels, channels_category |
| 10 | categories, members |
| 11 | members |
| 12 | polls, polls_open, poll_answers, poll_votes, roles (everyone gets `poll.create`) |
| 13 | roles (everyone gets `watch.start`) |
| 14 | nicknames |
| 15 | invites, invite_uses |
| 16 | invites (`kept`) |
| 17 | invite_links |
| 18 | webhooks, webhooks_channel, members (`kind`: everyone there is a `user`), text_rekeys |
| 19 | bots, messages (`command`: null on everything there), roles (everyone gets `command.use`) |

Before any real upgrade, validate signed input and installation ownership, stop writers, create a consistent database and files backup including certificates, settings, credentials and installation mode. Verify integrity, stage code, migrate a copy, then test identity, encrypted reads, authorisation and service health before switching. Keep writes gated until committed. Restore both code and data on failure before accepting writes. After writes, isolate and reconcile with explicit operator recovery. No automated rollback has been verified.

## Baseline

Debian 13.7 x64, OptiPlex 7040 i5-6500, 4 cores, 8019908 KiB RAM. Node 24.22.1, rustc 1.100.1. Development host with concurrent build and test activity. These observations are for reproducibility on this host, unsuitable for modern hardware acceptance. See [process samples](../benchmarks/server-0.5.4.json) and [control samples](../benchmarks/control-0.5.4.json).

Run from the 0.5.4 source tree with locked dependencies and the benchmark scripts present.

    cargo build --release --locked --manifest-path native/Cargo.toml
    unshare -n sh -c 'ip link set lo up && python3 benchmarks/legacy.py'
    node benchmarks/control.ts

Use an isolated Linux host with network namespace privileges. One fresh default data directory then three restarts. Time to first successful panel state response including process launch, polling every 5 ms. No cache flush or media readiness assertion. One second settle then ten seconds idle, summed Node and relay private clean plus dirty and RSS, process ticks as percentage of one core. Zero is below sampling resolution. Control test uses a fresh seeded database and synthetic thread override. Discard ten warmup batches, time 100 batches of 1000 calls each. Percentiles apply to batch averages.

136 Node tests passed including the native peer example. Retain test/*.test.ts, native unit tests, ci.yml and manual release.yml for comparison. Still outstanding are production package measurements, connected and realistic encrypted workloads through 512 clients, relay latency, resource recovery, Windows and Debian service validation, upgrade rehearsals and all production release gates.

## Read-only control tool

From the repository root run the following commands against synthetic or consistent staged copies. The existing default relay build is unchanged.

    cargo build --locked --manifest-path native/Cargo.toml -p invid-control
    node native/control/tests/database.mjs native/target/debug/invid-control
    native/target/debug/invid-control check-database /path/to/snapshot.db

The check requires user_version 11, SQLite integrity, valid foreign keys and a nonempty serverId. It cannot establish archive decryptability, certificate continuity or complete schema equivalence. Never treat this check alone as an upgrade authorisation. An older or future schema needs separate handling. The harness verifies the legacy Store can produce a readable database, unchanged database bytes, refusal of version 10 and 12, orphan role assignment, missing ID and missing path.

Deferred hosting work is tracked in #24 and platform work in #22.

## Role resolution experiment

Run cargo test --locked --workspace from native with Node 24 available. The comparison uses the original Access class directly. For each of 11 channel keys, cover both initial values, 64 combinations of everyone and two role allow/deny masks, and three assignment sets including deleted roles and Admin. Eight server keys add 48 cases. Compare hierarchy, server, child, parent and repeated cache lookups. All 4,272 cases matched on Debian 13.

The Rust evaluator rejects unknown permission names, wildcard grants outside Admin, duplicate overrides, invalid thread parents and server keys in channel overrides. Corrupt snapshots require operator investigation. Legacy aliases apply only to role grants. This is a member-scoped snapshot with a cache limited to known channels. Rebuild before allowing further access after policy changes. Session, ban, mute, timeout, device, encryption and subscription checks still belong to the live path. The running server now makes its permission checks with this evaluator. Concurrent revocation tests remain open.

During staged registration the server sends the existing `overrides` events for visible channels with stored overrides, before acknowledging the device. The voice fixture checks that ordinary members receive only visible rules and an administrator also sees the hidden channel’s rules. The desktop protected text fixture verifies the recipient list on a child thread.

## Signed voice-pass verification

The control library accepts a trusted JWKS document and checks compact EdDSA tokens using AWS-LC. The server must retain a single Passes owner through key refreshes. The replay cache rejects new logins at capacity without evicting valid entries. The test uses test/helpers.ts to issue ephemeral tokens and exercises signed substitution, issuer, audience, expiry, skew, identity, duplicate consumption, capacity and clock rollback.

This is now live: `control/src/fetch.rs` refetches the keys once they are an hour old, and at most once a minute for a key id it does not hold, and keeps the last set in `invid-voice-keys.json` in the data folder for use after a restart. Preserve the bundled key fallback, one-hour refresh, throttled unknown-key fetch and the existing check order in clientServer.ts when connecting it. Malformed or ambiguous key sets, non-integer timestamps and inverted validity intervals fail closed. Replay state is process-local. Clock rollback after a forward jump can temporarily deny legitimate logins. No change to the website or signing contract is required.

## Packaged server baseline

[Debian archive results](../benchmarks/package-0.5.4.json) use the extracted 0.5.4 Linux x64 package, bundled Node 24.22.1 and bundled relay. The local archive matched the Ed25519-verified manifest at 49,097,769 bytes and SHA-256 9594d3a48f4a118d281ad2961de706bf85679c08419c29b7d6e7becb8c13cfd3. Use the same host and process methodology above, extracting into native/target/reference with the top directory stripped. Run as a disposable unprivileged account.

    unshare -n bash -c 'ip link set lo up && runuser -u nobody -- env -i PATH=/usr/bin:/bin python3 benchmarks/legacy.py --package native/target/reference'

Fresh panel response at 328.68 ms, warm median 315.18 ms. Warm medians for Node plus relay were 122904 KiB private and 128268 KiB summed RSS. Idle CPU measured 0 to 0.1% of one core. Compare future packaged builds to this run. Executable page sharing and host activity can affect private and startup figures. The extracted package does not exercise systemd or the installer.

## Offline update compatibility

Build from native with cargo build --locked -p invid-control --example check_package. Run target/debug/examples/check_package with the package key, simulated installed version, a local copy of the signed feed and the archive. This reads files only. The example accepts a test version on the command line. A production updater must obtain the actual installed version from a trusted installation.

On Debian 13 the embedded Ed25519 key verified the existing signed 0.5.4 manifest. Using a simulated source version 0.5.3, the native verifier accepted the Linux x64 tar.gz and Windows x64 ZIP from dist after streaming size and SHA-256 verification. It refused the same version and rejected the Windows ZIP against the Linux entry. Unit tests cover tampering, traversal, malformed versions, incorrect hashes, truncation and trailing bytes. The native parser requires exact versioned filenames, stricter than the 0.5.4 prefix rule. Future filename changes need compatibility review.

This validates neither Windows execution nor installation. A privileged updater still needs protected staging, safe archive extraction, version rechecks, database and file backups, gated writes, health checks and rollback. No signing material, production manifest or binary is included here.

### Native discovery checkpoint

`invid-control serve-discovery <database-copy> <certificate-chain.pem> <private-key.pem>` serves Protocol 2 GET /api/info on a random loopback port printed at startup. Use a staged schema 11 database and disposable test credentials. It checks the database and reads settings in one read-only transaction before listening. Settings are static until restart. The service allows 64 concurrent connections, TLS 1.3 with X25519MLKEM768 and the two existing 256-bit suites. It advertises no optional features, has no sessions and returns 404 for login. Do not substitute this command for the installed service.

After building invid-control run `node native/control/tests/discovery.mjs native/target/debug/invid-control` from the repository root with Node 24 and OpenSSL. Append the desktop native workspace's `target/debug/examples/probe` path for a cross-repository test. On Debian 13 x64 the test passed with a real legacy Store fixture and the Rust desktop core. It verified public metadata, rejected changed identities and weaker TLS configurations, and left the database file unchanged. Voice passes, session admission, relay integration, certificate renewal and the administrative panel remain separate integration gates.

### Login checks before session creation

`control::admission` checks Protocol 2, the canonical 16-byte device ID and relay availability before consuming a signed voice pass. It then applies the supplied ban snapshot and password policy. Login attempts share a limiter across IPv4 and IPv4-mapped IPv6 addresses. Eight failures in ten minutes block a source. In-flight checks reserve slots and cancelled password checks count as failures. The map caps tracked sources at 16,384 and rejects new sources under pressure. A process-wide two-worker limit covers scrypt even after callers disconnect.

The existing Store writes 16-byte salts and 32-byte outputs with unpadded base64url. Tests run both implementations on those credentials with the implicit legacy cost and explicit server and panel costs. Other operator-supplied cost strings and noncanonical encodings fail closed. Audit such records before enabling a native service. Never treat an unrecognised hash as an empty password.

For production POST /api/session the session owner must enforce current bans, mutable password policy, capacity, member updates and expiry, and bind an actual one-use relay ticket to the checked device. Use the transport peer address and server clock, maintain one replay cache across key refreshes and enforce the JSON limit during HTTP reads. The listener remains discovery-only.

### In-process relay checkpoint

The native workspace now exposes the existing Quinn listener as `invid_relay::Relay`. The 1.0.0 parent-process adapter still uses stdin and stdout. The native control library can bind the listener in-process and pass typed commands directly. Poll the accept loop separately and drain its bounded event queue. `Checked::issue` consumes a verified identity and device to create a random one-use ticket and a lease with no room membership or media grants. The session owner must retain the lease. Dropping it removes pending tickets and stops forwarding for a connected peer. A pending grant update cannot replace the user, device or sender. The relay rejects new pending tickets at 4096, consistent with the existing parent.

From `native`, run `cargo test --locked -p invid-control --test relay` with the repository's Node test dependencies installed. This test uses the original issuer and certificate generator as disposable fixtures. The Rust admission and relay code runs in one process. A Quinn client establishes both reliable streams with hybrid TLS, then proves that replay and a revoked unused ticket fail and that releasing the live lease closes the connection. This is a library integration test. It does not implement the HTTP session owner, the full control protocol, MLS roster coordination or the administration panel.

On Debian 13 x64 the rebuilt adapter passed the 140 existing server tests and all six desktop engine `e2e_server` cases on isolated loopback, including encrypted voice and live MLS text. This run still used the existing TypeScript session owner. It provides no physical audio latency or 512-client load measurement.

### Staged login and device registration

`invid-control serve-staged-admission <writable-test-copy.db> <chain.pem> <key.pem> <trusted-jwks.json>` is an opt-in loopback development service. Use only a disposable schema 11 database, a test certificate and a trusted fixture issuer. Unlike `serve-discovery`, this command **writes member and device rows**. Never point it at a live installation. The published service entry point is unchanged.

HTTP and Quinn share the assigned port and certificate. The service reserves capacity before issuing a single-use ticket. Unclaimed tickets and unregistered connections time out separately after 30 seconds. The signed pass, account, device ID, session challenge and signed bundle must agree. Existing device keys cannot change. The worker checks stored pins, the ten-device limit and bans under an immediate transaction. It commits member and device changes together after proof, later than the legacy server's first member update. The control plane checks for external SQLite changes and refuses new admissions until restart. The database worker has a 32-item queue and does not run on the media path.

This service implements only discovery, admission, the identity fields of hello and device registration, followed by filtered sidebar events. It advertises no optional capabilities. A grant or registration does not enable media, file access or messaging. Other control operations close the session. Full hello state, token-backed HTTP operations, live policy updates, rekeys, session resumption, graceful disconnect and administrative integration remain outstanding.

From the repository root run `node native/control/tests/session.mjs - --native native/target/debug/invid-control` after building the native workspace. For cross-version Linux testing use `bash native/control/tests/protected-session.sh /path/to/session_probe /path/to/invid-control /verified/1.0.0/package`. This requires Node 24, an isolated network namespace and a disposable Secret Service. The Debian 13 x64 run verified the published 1.0.0 and staged native services with a synthetic issuer. It also forced a failed device insert, checked member rollback, reopened the staged server and rejected changed device keys. No production account, data or website was used.

After verifying device proof the database worker computes the visible channels, categories and channel permissions in the same transaction as the member and device changes. The staged service sends the Protocol 2 channels, categories and permissions events before the successful registration reply. The 1.0.0 server includes these fields in hello instead. Both paths are exercised by the desktop session probe. The staged service has no mutable role administration or live permission change notifications yet. While leases exist, a watchdog checks the database version once per second on the SQLite worker. A changed version, worker failure or five-second watchdog timeout revokes all leases and blocks admission until restart. This delayed detection is suitable only for the staged service with no media or history access. These snapshots cannot authorise media or history access.

### Voice channels and MLS roster coordination

A registered device can now join and leave a voice channel on the staged service. `channel.join` answers `not_found` for a channel the member cannot see, `forbidden` without `voice.connect`, `full` when the user limit is reached (people already inside, and places kept for dropped connections, count; `channel.manage` passes) and `busy` with `retryAfter` during a cooldown. A person is in voice on one device: their other device gets `voice.elsewhere`. Presence carries the real `channelId`. Channel rights are those read in the registration transaction.

`control::rooms` ports `src/nativeRooms.ts` for voice. A changed roster gets a fresh 32-byte generation and `voice.roster`, in registration order, so the earliest member leads. The leader's null package, the others' key packages, `voice.packages`, `voice.welcome`, every member's matching `voice.confirm` and then `voice.grant` with epoch 1 follow the existing order and size limits. The relay is updated before the client is told. No partial group is granted. Each stage has eight seconds and one retry; a member who stalls the retry is moved out of voice and their device waits 30 seconds, doubling to ten minutes. A confirmation mismatch blames nobody. A leader who rejects more than three key packages in ten minutes is the one released. People who stay keep the previous generation for up to 20 seconds while the next is agreed; leavers are revoked at once and told which generations ended. Confirmed groups rotate after 30 minutes. Mute, deafen and server mute close the microphone at the relay without a new group.

Registration now sends a `devices` event with every unbanned device bundle before its reply, and to other registered sessions, so a client can check roster signing keys. A device that registers again replaces its older connection, which receives `replaced` before it is released. A connection that ends while in voice keeps its place for 120 seconds; a reconnect still needs a new pass, ticket and challenge, and the group is rebuilt.

From the repository root run `node native/control/tests/voice.mjs native/target/debug/invid-control native/target/debug/examples/peer`. Three fixture accounts negotiate with placeholder MLS bytes and exchange datagrams through the relay. It checks that nothing is forwarded before confirmation, after mute, after leaving, or under another member's sender ID. The peer example gained datagram support for this. No real MLS client, audio or load is involved in those checks. Given the desktop repository's `voice_probe` example as a third argument, inside a disposable Secret Service, the same test then runs two native desktop cores with protected identities and real MLS: both reach a confirmed group, one mutes and leaves, and the other forms a new group. It then stops the server and starts it again on the same port (`INVID_STAGED_PORT`, read by the staged service for this purpose) while a client is in a channel, and the client must sign in again by itself and return to the channel with a new group. On Debian 13 x64 on 15 December 2026 both passed. The host has no sound card, so no microphone or speaker was involved; the desktop engine's `e2e_server` suite with `INVID_VOICE_NATIVE` exchanges encrypted audio through this server with a generated signal.

### Moderation

`member.kick`, `member.ban`, `member.mute`, `member.timeout` and `member.move` are handled for registered sessions. The database worker checks the moderator's server permission and that their highest role is above the target's (Admins pass), makes the change and writes the audit entry in one immediate transaction, and reads the target's rights back in the same transaction. Nothing is written on a refusal. Refusals use the 1.0.0 codes: `forbidden`, `not_found`, `invalid`.

A kick or ban queues `kicked` or `banned` with the reason, then releases every session of that person; the relay delivers what is queued and closes the connection within two seconds. Their kept place in a channel goes too. A ban also removes the Admin role, adds the person to the in-memory ban set that sign-in checks, and sends everyone `member.forgotten` and the device list without their devices. A server mute closes the microphone at the relay by a grant update, without a new group, and shows in presence. A time-out is recorded and shown in presence; it does not affect voice. A move places the person's session in the channel, or out of voice with a null channel, sends `moved` with the reason, and the rooms on both sides form new groups; a person's other session in voice gets `voice.elsewhere`.

`native/control/tests/voice.mjs` covers each of these, the refusals, the audit entries and a refused sign-in after a ban.

### Live permission changes

`member.roles`, `member.admin`, `channel.permissions`, `member.unban` and `bans.list` are handled (`control/src/admin.rs`). Each runs in one immediate transaction: the caller's permission and rank are checked as the 1.0.0 server checks them, the change and its audit entry are written, and the rights of every member with a registered session are read back before the commit. Nothing is written on a refusal.

Sessions are then brought into line at once. Each gets only the records that differ from what it was last sent: `channels`, `categories`, `permissions` and `me` (which registration now also sends, with server permissions, roles, Admin and time-out). A device in a voice channel its member can no longer see or connect to is put out of voice with `moved` and its kept place released; a lost right to speak or share closes that at the relay by a grant update in the same group. `member.known` goes to everyone when someone's roles change, `overrides` to those who can see the channel, `bans` to those who may ban, and an unban restores the person to the sign-in check and the device list.

### Roles, channels and categories

`role.create`, `role.update`, `role.delete`, `role.reorder`, `channel.create`, `channel.update`, `channel.delete`, `channel.reorder`, `category.create`, `category.update` and `category.delete` are handled (`control/src/structure.rs`), through the same transaction and live update as above. Limits, messages and rank rules follow the 1.0.0 server: 250 roles, 200 channels, 50 categories; a new role sits just above everyone; a person who is not an Admin gives only permissions they hold and changes only roles below their highest; names lose control and invisible characters, keeping the joiners inside an emoji (the Extended_Pictographic table is generated from the 1.0.0 server's own expression, Unicode 17.0). A new channel's slow mode is now checked before the channel is made, so a refused request no longer leaves a channel behind.

Registration and every change send `roles` to all sessions, compared like the other sidebar records. Deleting a role also sends `overrides` for the channels it had overrides in and `member.known` for those who held it (`member.refresh` above 20 people). Deleting a channel puts its occupants out of voice with "The channel was deleted.", drops places kept in it, and removes its stored files and attachments from `files/` beside the database after the commit; deleting a category removes its icon file.

Evidence: `control/tests/voice.mjs` (refusals for each request without the permission, rank and held-permission rules, ordering, a live bitrate and screen share change inside a channel, default channel moves, deletion with a person inside and a stored file) and unit tests for names, numbers and colours.

### Member requests

`member.list` (pages of 1000 by user id, banned people and those who left kept out), `member.info` and `stats.report` (answered from the sessions; the device in voice, or else the one used most recently), `member.poke` (five sent pokes in 30 seconds, the sealed note checked as the 1.0.0 server checks it), `key.redeem` (the key is spent and the Admin role given in one transaction, and the first-start key is cleared) and `member.leave` (roles, devices and their text key wraps go, the person is marked as having left, and their sessions end with `left` after the reply) are handled.

Registration now announces `member.known` when someone is new, renamed or back after leaving, and the time a person's last session ended is recorded as their last seen. A moderated member's own `me` record follows a server mute or time-out.

Evidence: `control/tests/voice.mjs`.

### Text archive keys

`e2ee.keys`, `e2ee.commit` and `device.remove` are handled (`control/src/keys.rs`). A commit's shape, wrap hashes, signer (a registered device of the person sending it) and recipients (registered devices of people who can see the channel, and the history device) are checked as the 1.0.0 server checks them; a new epoch and its wraps are stored in one transaction and each wrap is passed to its device if connected. A second key for an existing epoch is dropped, a share adds wraps, and wraps for someone kicked and not yet back are withheld. A device that lacks epochs has the connected holders who can still see the channel asked with `e2ee.need`, at most every 30 seconds per channel and device. Registration and changes send `history` (the history device's public keys, or null).

Channels with text keys are owed a new epoch after a ban, a kick, a device removal or a person leaving (all of them), and when who can read a channel changes through roles, overrides or channel changes (those channels). The longest-connected device that can still see the channel is asked with `e2ee.rekey`; one silent for 30 seconds is passed over for the next, and the request is dropped once the epoch exists. What is owed is held in memory, as in the 1.0.0 server, except two that are also in `text_rekeys`: the epoch owed when a channel's last webhook leaves, and the one asked for when a webhook posts under an epoch over 24 hours old, with when it was last asked for.

Evidence: `control/tests/voice.mjs` and a unit test for commit parsing and the signed bytes.

Still outstanding: the history device's own shares (it is told of and asked for, but this server does not yet open its wraps to share them with newcomers), and removing devices unseen for 90 days; category icon upload (panel); the `timeoutUntil` and `retryAfter` fields on a timed-out poke's refusal. An external database change still revokes every session, by design, until this service is the only writer.

### Text chat

Encrypted text groups (`control/src/texts.rs`, using the same coordinator as voice in `rooms.rs`): `text.prepare` makes or updates a channel's group from every connected, registered device whose member can see the channel, and `text.package`, `text.welcome`, `text.confirm` and `text.reject` carry it to `text.ready`. Groups follow registrations, disconnections and permission changes (`text.expired`, then a new roster), rotate after 60 minutes, and have no hold period. A reader that stalls a channel's group twice, or whose key package the leader rejects, sits out that channel for 30 seconds doubling to 10 minutes and returns when it asks again. At most 128 groups exist; a 129th replaces one idle for ten minutes or is refused. These requests and events use the text stream.

Messages (`control/src/messages.rs`): `text.send`, `text.edit`, `text.delete`, `text.history`, `reaction.add`, `reaction.remove`, `read.mark`, `message.pin`, `message.unpin`, `pins.list`, `typing`, `thread.create`, `thread.update`, `threads.list` and `channel.delete` for a thread, with the 1.0.0 server's checks, limits, wording and audit entries. A message must be sealed by the sending session's registered device with the channel's latest archive epoch and must name the generation of the channel's confirmed text group, or it is refused. Mentions are checked and counted into read markers; slow mode, the new-member wait, the message and attachment windows and the three-strike automatic time-out are enforced, with `retryAfter` and `timeoutUntil` on those refusals. Each request is one database transaction. `message` and `message.updated` go out on the text stream to sessions that can see the channel. Registration now also sends a `reads` record with the member's read markers.

Channel and category changes are rationed for each person (ten at once, one more each second), as in the 1.0.0 server.

Evidence: unit tests for the group manager (agreement, departure, two stalls), emoji and mention parsing; `control/tests/voice.mjs` drives five devices through a channel's text group and then each request and refusal above, a thread with its own group, a newcomer expiring the group, the anti-spam time-out and the change ration. The desktop probes still pass against this server. The test peer uses placeholder bytes for MLS and ciphertext; no native client sends text yet.

The `limits` the 1.0.0 `hello` carried (message length, bitrates, file and attachment sizes, mentions, pins, devices) are sent as a `limits` record at registration, beside `emojis`. The periodic sweep also removes devices unseen for 90 days with their wraps, tells everyone and asks for new text epochs; a connected device counts as seen. Evidence: `control/tests/panel-manage.mjs`.

The history device (`control/src/history.rs`, docs/e2ee.md "History for newcomers") follows the `historyEscrow` setting whenever settings are read again (at start, after a panel save, after an outside change): turned on it is made and stored as 1.0.0 stored it (the bundle and PKCS#8 keys, the ML-KEM key in its 64-byte seed form), online apps are asked for every epoch it lacks, and the apps hear of it in the state each is sent; turned off its keys and wraps are deleted. On `e2ee.keys` the epochs a device lacks that the history device holds are opened and shared at once, signed by it, before anyone else is asked. ML-KEM-768 is libcrux-ml-kem (the desktop engine's), since aws-lc-rs cannot load a key from its seed; X25519, Ed25519, HKDF-SHA-384 and AES-256-GCM are aws-lc-rs. Evidence: a unit test (share to itself, tampering, keys that are not the bundle's refused) and `control/tests/history.mjs`: a history device the 1.0.0 store made carries over and shares an epoch a real app wrapped for it, a newcomer opens the share as its recipient, turning it off removes keys and wraps and stops sharing, turning it on makes a new device that the apps fill and that shares again, the 1.0.0 code opens with the keys this server stored, and it survives a restart.

### Files and attachments

`POST /api/files`, `POST /api/attachments`, `GET /api/files/<id>` and `GET` or `HEAD` on `/api/attachments/<id>`, `/api/emojis/<id>` and `/api/category-icons/<id>` are served on the client HTTPS port (`control/src/transfer.rs`), with `files.list` and `file.delete` on the control stream (`control/src/files.rs`). The session token from sign-in names the caller, as a bearer header or in the query, and is accepted only while that session's connection is open and registered; the server keeps a SHA-256 digest of it, not the token. The database decides each transfer with the 1.0.0 server's checks, limits and wording: visibility, `text.attach`, time-outs, the per-kind size limits, the storage quota counting uploads still arriving, the sealed file record, and file names reduced to a safe base name. An upload is written as it arrives with owner-only permissions, kept only if it is exactly as long as it declared, and removed if the channel went meanwhile. Downloads are sent as `application/octet-stream` attachments with `nosniff`; attachments, emoji and icons support byte ranges. Only ids this server generated are ever joined to the files folder. A connection is closed when no data has moved for ten seconds, so a long transfer continues while it makes progress. Every ten minutes while someone is connected, attachments that were never sent after an hour are removed and threads idle for a week are archived.

Evidence: `control/tests/voice.mjs` uploads, lists, fetches and deletes a file with and without a sealed record, sends and fetches an attachment whole, by ranges and by `HEAD`, checks each refusal and status code, that another member cannot claim an attachment, and that stored bytes go when the record does. Unit tests cover file names and percent-coding.

Still outstanding: an upload that is cut short or overruns is handled but not yet exercised by a test; at most 64 HTTPS connections are served at once, transfers included; the sweep does not run while nobody is connected.

### Connection quality

The relay's two-second measurements reach the control plane: each session's round trip is kept, `member.info` reports it, and a session in a voice channel is sent `transport.stats` with packets sent and lost. Every five seconds, when anything changed, everyone is sent `quality` with each person's round trip and, while they are in a channel and reporting, their packet loss; a device is sent it on registering. Evidence: `control/tests/voice.mjs`.


### The installed service

`invid-voice` is the service itself, with the 1.0.0 command line: `--data`, `--keys`, `--version`, `--help`, `setup-code`, `privilege-key [label]`, `reset-panel-password`, `settings` and `set <name> <value>`, and the environment variables `INVID_VOICE_DATA`, `INVID_VOICE_KEYS` and `INVID_VOICE_RUN`. In an empty folder it makes the database from the 1.0.0 schema steps (`control/src/schema-steps.json`, checked equal to `SCHEMA`), the server identity, the two first channels, a ten-year P-256 self-signed certificate with a private key only its account can read, the setup code and the first privilege key. Settings are checked as the panel checks them. It listens on the client port over TCP and UDP for IPv4 and IPv6, fetches Invid's voice pass keys from the configured address or file (hourly, and at most once a minute for a key it does not hold), logs in the 1.0.0 format with the last 500 lines kept, writes the systemd readiness record, and on SIGINT, SIGTERM or the tray closing its pipe tells every device `closing` and exits.

A change another program makes to the database (the command line today) no longer ends every session: bans, the server password, the user limit, the server's name and colour, and each connected person's access are read again, and a rename is sent as `server`. Evidence: `control/tests/runtime.mjs`, which also checks that a database made here has the same schema and seed rows as one the 1.0.0 server makes, and that each opens the other's.

Let's Encrypt: with `tlsMode` `acme` the service orders a certificate for the domain (HTTP-01, answered on port 80 only while an order is open), keeps it and its key in `tls/<domain>.crt|key`, and serves a stored one until it is 30 days from ending. It is then renewed and put on the HTTPS and QUIC listeners without a restart. A renewal that fails keeps the current certificate and is tried again in an hour; when no certificate can be had at start, the self-signed one is served with the reason logged, and the order is tried again hourly (the 1.0.0 server waited for a restart). The account key is new (`tls/acme-account-p256.key`, P-256); the 1.0.0 server's RSA account key is left where it is and not used. Evidence: `control/tests/acme.mjs`, against a certificate authority run by the test (`INVID_VOICE_ACME_DIRECTORY` and `INVID_VOICE_ACME_PORT` point the service at it); the test reads the renewed certificate from the HTTPS listener, not from QUIC, and nothing here has been run against Let's Encrypt itself.

The web panel is served by the service on `panelHost`:`panelPort` (plain HTTP on the loopback, the client certificate otherwise) from the built files in `panel/dist`. So far: `/api/state`, `/setup`, `/login`, `/logout`, `/overview`, `/voice`, `/restart` (the service starts again in place), `/settings`, `/logs`, `/audit` and `/keys`, with the 1.0.0 messages, cookie, attempt limit and cross-site check. The panel writes through its own database connection and the service reads the change at once. Evidence: `control/tests/panel.mjs`. Differences: the audit entry for a settings change lists the names in alphabetical order; with voice stopped an application's sign-in is refused as `unavailable`.

The panel's channel, category, role, member, ban and inactive-member routes go to the same code a signed-in Admin's requests do, as the panel: every permission, above every role, and not rationed. Connected applications are told of each change as they are of an Admin's. The lists are compared with what the 1.0.0 `Store` reads from the same database. A change made while another program has just written to the database is read again and retried once. Evidence: `control/tests/panel-manage.mjs`.

Custom emoji and category icons are managed from the panel: an upload is checked by its bytes (PNG, GIF, WebP or JPEG, up to 256 KB), kept in the files folder under a new name and served back only as that type; a replaced or removed image is deleted. Applications are sent `emojis` on registering and whenever the list changes. Evidence: `control/tests/panel-manage.mjs`.

Signed updates (`control/src/updater.rs`, on the feed verifier in `control/src/update.rs`): `invid-voice update check` and, for the privileged side, `invid-voice update run [--install]`, which reads `stable-v1.json`, decides as the 1.0.0 updater does (automatic or asked for; a version that failed is left for a day), downloads the package to a root-only folder, refuses it unless its size and SHA-256 are the signed feed's, unpacks it, checks its `VERSION` and runs its `install.sh`. The status and request files are the 1.0.0 ones, so the existing systemd timer and path units drive it unchanged. The panel shows the status and passes on Check now, Install now and the automatic-updates setting (`/api/update`). The package address must be exactly where a release publishes it, which is stricter than the 1.0.0 prefix rule. Evidence: unit tests and `control/tests/update.mjs`, which serves a feed signed with a test key; only a build for testing reads the feed address, key and install folder from the environment (`INVID_VOICE_UPDATE_*`, `INVID_VOICE_PREFIX`), a release build ignores them. Not yet run: a real package's `install.sh` replacing a running server. The Windows side is below ("The Windows package").

How the server is run (`control/src/service.rs`): `invid-voice service status|start|stop|restart|enable|disable` for the systemd unit, and the panel's `/api/service` and `/api/service/boot`. Mode switching is Windows only (`control/src/windows.rs`) and is refused on Linux.

The Linux package (`npm run package -- linux`) is now the native server: the `invid-voice` program with the relay inside it, the built panel, the installer and the units; no Node runtime. It is 5.8 MB where 0.5.4 was 49 MB. The installer's checks are the program's own (`invid-voice upgrade version|data|tree`, `control/src/upgrade.rs`): a native server installs on a clean machine or over 1.0.0 or a later native release, never over anything older and never as a downgrade; the data must be ordinary files, a database at a schema this server reads that passes SQLite's integrity checks, a server ID, and a self-signed certificate that matches its key. Building on a system newer than Debian 12 needs a Debian 12 sysroot for the C compiler and the linker: `packaging/sysroot.sh <folder>` makes one from packages checked against Debian's signed release file, and `INVID_VOICE_SYSROOT=<folder>` uses it. The linker must be given the sysroot's library folders by name, or the compiler's own search path links this machine's C library; and the sysroot's absolute links must be made relative. Built that way on Debian 13 the program needs nothing newer than GLIBC_2.34 and runs in a root made of Debian 12's libraries.

Evidence: `packaging/linux/test/rehearse.sh <package>` runs the real `install.sh` and `uninstall.sh` in a private bubblewrap root: a fresh install that serves and shows a setup code; a reinstall that keeps the server ID and certificate and makes a private backup; a candidate that never becomes ready, after which the previous program and data are back and serving; uninstall with and without `--purge`; an upgrade over data written by the 1.0.0 store (server ID, certificate, name and a channel kept, the Node program gone); and a refused upgrade from 0.5.4 that changes nothing. systemd is a stand-in there (`packaging/linux/test/systemctl`), so the real units, their sandboxing, the update timer and path unit, and an update started by the installed 1.0.0 updater are not yet rehearsed; the systemd-nspawn rehearsal in docs/bridge.md needs repeating with this package on Debian 12 and 13.

Outstanding: Windows not yet run (see "The Windows package" for what to run there). The periodic sweep of unsent attachments was refused before this change because it ran with nobody behind it; it now runs, but no test waits the ten minutes for it.

### The Windows package

`npm run package -- win` now builds the native server for Windows too: `invid-voice.exe` (native/control, the relay inside it), the built panel, WinSW as `invid-voice-service.exe` with `invid-voice-service.xml`, the tray (`tray/tray.ps1` and its icons), `install.ps1`, `folder.ps1`, `uninstall.ps1`, `update.ps1`, `invid-voice.cmd` and `VERSION`; no `node.exe` and no `app/`. Off Windows the program is cross-built with MinGW-w64 (`x86_64-pc-windows-gnu`, Debian: `gcc-mingw-w64-x86-64`) and stripped; it imports only system DLLs (kernel32, ntdll, ws2_32, iphlpapi, userenv, bcryptprimitives, msvcrt, api-ms-win-core-synch). Both native archives use the version reported by the program. The 1.1.0 package, relay and control manifests and their lockfiles carry the same version. Setup.exe is built the same way when `makensis` is there; Windows' file version is the version's numbers (`FILEVERSION`).

What the 1.0.0 Windows install did is kept, from `control/src/windows.rs`, a port of `src/service.ts` that runs the same Windows programs (sc.exe, schtasks.exe, icacls.exe, whoami.exe, reg.exe, PowerShell with its input in `INVID_VOICE_INPUT`) by full path under System32, hidden:

- Service mode: WinSW registers `InvidVoiceServer` as LocalSystem, running `%BASE%\invid-voice.exe` with `INVID_VOICE_DATA=%ProgramData%\InvidVoice` and `INVID_VOICE_RUN=service`; WinSW stops it with Ctrl+C, which the server takes as a stop (it also stops on Ctrl+Break, the console closing and shutdown). The data folder is locked to SYSTEM and administrators, a tray account's access removed, ownership given back and entries inside reset (refused if it holds links or junctions). The tray account is given start/stop rights on the service, and the `\Invid Voice Server\Switch mode` task (SYSTEM, `invid-voice.exe service run-switch`) is registered for the panel.
- Tray mode: the tray runs `invid-voice.exe` hidden as the signed-in account, its output appended to `logs\server.log`; closing its standard input stops the server. The account is given modify rights on the data folder; the tray is started on their desktop through `\Invid Voice Server\Tray <SID>`.
- Switching: `invid-voice service mode service|tray [--user <account>] [--pause]` (elevated; the tray's menu runs it through UAC with `--pause`), with the 1.0.0 order and rollback: to tray, the service is removed only once the tray's server answers; to service, the tray is told through `run-mode.json` and the service must answer within 90 seconds. The panel's `POST /api/service/mode` (service mode, to tray) writes `state\switch.json` and starts the switch task; `GET /api/service` reports mode, account, service state, what switch is offered and the last switch, as 1.0.0 did.
- `invid-voice service status [--json]|start|stop|restart|enable|disable|install --mode <m> --user <account>|uninstall` as in 1.0.0 (install.ps1 and uninstall.ps1 call `install` and `uninstall`). `service install` also registers the `\Invid Voice Server\Update` task (SYSTEM, update.ps1, after boot and every 6 hours) if it is missing; an existing one is left as it is, as 1.0.0 left it, and runs the new update.ps1 at the same path.
- Updates: `update run [--install]` (elevated or SYSTEM) writes its status to `<program>\state\update.json` and the request is read from `%ProgramData%\InvidVoice\update-request.json`, as in 1.0.0. The package is downloaded into `<program folder>.update` (administrators only, beside the program folder), checked against the signed feed, unpacked with .NET's `ZipFile` (which refuses entries outside the folder), and its folder and version printed as `ready <folder>` and `target <version>` for update.ps1, which runs the package's install.ps1 from outside the program folder and reports with `update finish --target <version> --result ok|failed`. The panel's Check now starts the update task in service mode and is refused in tray mode, as 1.0.0 did.
- The installer: install.ps1 checks the package's program runs (`--version`), that the version may follow the installed one (`invid-voice upgrade version`: a clean machine, 1.0.0 or a later native release; never older, never a downgrade) and the data (`invid-voice upgrade data`, on the data folder and again on the private backup) before it stops anything, then stages, swaps and puts the previous version back (1.0.0 on its Node runtime, or a native release) if setting up the mode fails. It recognises a 1.0.0 install by `node.exe` and a native one by `invid-voice.exe` (folder.ps1 and Setup.exe as well). The firewall program rule is now for `invid-voice.exe`; 1.0.0's rules for `node.exe` and `invid-relay.exe` are removed once the install has succeeded. When 1.0.0's update task installs this release, its update.ps1 reports the result with a `node.exe` that is no longer there, so install.ps1 reports it itself (`update finish`) when it replaced 1.0.0 from `<program folder>.update`.

Evidence on Linux only: unit tests for the parts that do not need Windows (`control/src/windows.rs`: the mode and switch files as 1.0.0 wrote them, sc.exe query and configuration output, whoami's integrity level, the service DACL grant, schtasks' CSV list, reg.exe's build number, the task definitions and their XML escaping, UTF-16 and PowerShell's encoded command, the tray launch before and after build 17763, links in the data folder, the app port read without making a database; `control/src/updater.rs`: the Windows status, request and staging paths and the status `update finish` writes), `control/tests/update.mjs` (`update finish` and `service mode` refusals), `cargo clippy -p invid-control --target x86_64-pc-windows-gnu -- -D warnings`, and the package built on Debian 13 with MinGW-w64. Nothing here has run on Windows: no service, task, ACL, tray, PowerShell script or update has been exercised.

On 15 December 2026, `node packaging/build.ts win` built the 1.1.0-dev zip and Setup.exe with MinGW and NSIS. The archive passed a CRC check and contained the exact release-profile executable, the matching VERSION, WinSW, panel and tray files, with no Node binary. In a private Wine 10 environment the Windows executable printed `1.1.0-dev`. Its `upgrade version` command accepted a clean install, a 1.0.0 bridge and a reinstall for a simulated 1.1.0 target. It refused 0.9.9 and a downgrade from 1.2.0. The installer, Windows service manager, system tray and signed upgrades still need the Windows checks below.

To verify on Windows (Windows Server 2022 and 2025, and Windows 11; a disposable machine or snapshot each, elevated PowerShell unless said otherwise, `$p = "$env:ProgramFiles\Invid Voice Server"`):

1. Fresh install, service mode: unzip, `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Service`. Expect the setup code, `Get-Service InvidVoiceServer` Running and start type Automatic (delayed), `http://127.0.0.1:9988` answering, `& "$p\invid-voice.exe" service status` saying service mode, `Get-ScheduledTask -TaskPath '\Invid Voice Server\'` listing Update and Switch mode (SYSTEM), firewall rules `Invid Voice Server (app, TCP 9987)`, `(app, UDP 9987)` and `(program, invid-voice.exe)`, `icacls $env:ProgramData\InvidVoice` showing only SYSTEM and Administrators, and the desktop app connecting (TLS and voice over UDP 9987 from another machine).
2. Stopping: `Restart-Service InvidVoiceServer` and `& "$p\invid-voice.exe" service restart`; the log in `%ProgramData%\InvidVoice\logs` must show "Stopping" (an orderly stop by Ctrl+C from WinSW, not a kill after 20 seconds) and connected apps get `closing`.
3. Tray: as the installing user, the tray icon appears; Stop/Start/Restart from its menu without UAC (the granted service rights). Switch from the panel's Service page ("Run from the tray instead"): `state\switch.json` ends `done`, the service is removed, the server runs as that user (`Get-Process invid-voice -IncludeUserName`), `logs\server.log` grows. Then the tray's "Run as a Windows service…" (UAC, the window stays open with `--pause`) brings the service back. Also `service mode tray --user <account>` from an elevated prompt while that account is signed out: it says the tray starts at their next sign-in.
4. Tray mode lifetime: Quit tray stops the server (stdin closed) within 20 s; sign-out and sign-in restart it; killing `invid-voice.exe` five times in ten minutes leaves it stopped with the balloon.
5. Fresh install, tray mode: `install.ps1 -Mode Tray`, and Setup.exe (`/S` and the wizard) with each mode and a custom folder (e.g. `D:\Invid Voice Server`, which becomes `...\program`).
6. Upgrade from 1.0.0 (the published 1.0.0 zip, then this zip's install.ps1) in each mode: the server ID, certificate fingerprint, channels and settings are kept, the mode and account in `run-mode.json` are kept, `node.exe` and `app\` are gone, a private `InvidVoice-before-upgrade-*` backup exists, 1.0.0's `(program, node.exe)` and `(program, invid-relay.exe)` firewall rules are gone, and the Update task still points at `$p\update.ps1`. Also through Setup.exe over 1.0.0.
7. Refusals that change nothing: this zip over 0.5.4; an older native package over this one (downgrade); a data folder with a junction inside (`upgrade data` refuses); a staging folder `$p.new` left over.
8. Rollback: an install.ps1 made to throw after the swap (as test/windows-bridge.ps1 does for 1.0.0) puts 1.0.0 back on Node in its mode, its firewall rules intact, with later writes kept in the backup's `failed-data`.
9. Signed update from 1.0.0: point the installed 1.0.0 at a test feed (test/windows-signed-update.ps1 and windows-feed.py, adapted for a 1.1.0 zip and `stable-v1.json`), run the Update task, and expect 1.1.0 installed and `state\update.json` `done` with target 1.1.0 (reported by the new install.ps1). Then a native-to-native update (1.1.0 to a 1.1.1 test build signed with a test key; this needs a build that reads `INVID_VOICE_UPDATE_*`, i.e. a debug build): `update run` prints `ready ...\Invid Voice Server.update\unpacked\...` and `target 1.1.1`, update.ps1 installs and `update finish` writes `done`; a tampered package leaves `failed` with the SHA-256 message and 1.1.0 running; the panel's Check now in service mode starts the task, and is refused in tray mode.
10. Uninstall from Installed apps (UAC, `-Pause`): service, tasks, firewall rules, Run entry and shortcut removed, data kept and the tray account's access to it removed; `uninstall.ps1 -Purge` removes the data.
11. Windows 11 only: the tray starts hidden at sign-in through `conhost --headless` with no window flash, and the Start menu shortcut brings it back after Quit.

### Staged service measurement

On 15 December 2026, four launches on the Debian 13 development host took 3.877–7.851 ms from process creation to the listener address being printed. Private memory after six seconds ranged from 6,144 to 6,324 KiB. CPU time was below the 10 ms tick resolution during each five-second idle sample. The [raw results](../benchmarks/staged-4735165.json) include hardware, commit and binary hash. This measures a partial service with no clients, no admin panel and a disposable database. It does not measure full startup, media forwarding or capacity. There is no comparative performance claim.

Reproduce from the repository root with the pinned native toolchain and Node 24 dependencies installed. Run the second command in a disposable environment that permits network namespaces.

```sh
(cd native && cargo build --release --locked -p invid-control)
unshare --net bash -ec 'ip link set lo up; python3 -B benchmarks/staged.py'
```

### Registered member presence

A completed registration now includes role and moderation state from its SQLite transaction. The staged server broadcasts Protocol 2 presence only to registered peers, grouping devices by account. It batches changes over 50 ms and never assigns a channel. The live fixture connects a second protected device for the same member and checks that the count goes from one to two and back to one. It changes the staged database from a second connection and waits for revocation before attempting another login. Run the paired fixture with the matching desktop session probe. No live media or archived content is authorised by this test.

Registered devices can send activity and voice.state control records. The latter updates local mute, deafen and away metadata only. It never changes server moderation or forwards media. The test runs on disposable Linux and Windows guests with the native Quinn peer. From the repository root build the peer with `cargo build --locked --manifest-path native/Cargo.toml --example peer`. Append `native/target/debug/examples/peer` to the session.mjs command to exercise signed registration, filtered presence, status validation and resistance to client-supplied role and room fields.

### Returning 1.0.0 devices

On 15 December 2026 the desktop upgrade fixture caught a reconnect failure after switching the 1.0.0 Node server to the Linux Rust package. The 1.0.0 client enumerates protocol 2 lists while handling the challenge. The staged greeting now includes empty channels, members and devices. Only successful device proof releases the actual lists. The runtime test checks the empty lists even when another member is online.

With the rebuilt Debian 12 package the original client reconnected and decrypted its old text and image. The fixture compared the server ID, certificate and both registered device bundles before and after. The sandbox installer also passed fresh installation, reinstallation, failed-start rollback, removal and migration of 1.0.0 data. The later hosted results are recorded in the 1.1.0 developer package rehearsal below.

### Hosted checks on 15 December 2026

[Run 49496282249](https://github.com/Nuklez16/invid-voice-server/actions/runs/49496282249) built and tested the native Rust workspace on Windows Server 2025, including the database, discovery and protocol 2 session fixtures. The same run verified the **1.0.0 bridge** in Service mode on Server 2022 and 2025, Tray mode on Server 2025 and systemd on Ubuntu 24.04. The 1.1.0 native service and tray checks ran separately below.

The Linux private-root rehearsal now uses Node 24 with X25519MLKEM768 and the installed leaf certificate for HTTPS discovery. This avoids relying on hybrid TLS support in Ubuntu 22.04 curl. The service account imports the bridge fixture from read-only mounts in the private root so the runner's home can remain private. Fresh install, reinstall, rollback, uninstall and 1.0.0 migration passed locally with the Debian 12 package.

### 1.1.0 developer package rehearsal

The [native package build](https://github.com/Nuklez16/invid-voice-server/actions/runs/49519730300) built all three assets from `050128f`. The release machine verified the signed public feeds against authenticated storage and confirmed they both served the original 1.0.0 bridge. All asset checksums, both archive version files and the Windows ZIP CRC agreed. The Linux archive SHA-256 was `0541ef8e092cef3e52340558ca2144d4ba95828b30663e17c45723c5cc1e403b`, the Windows ZIP SHA-256 was `82be618cd3a730c321d5538a53a2635ed764a442ac9df613c49a93d18fd83cf3` and Setup.exe SHA-256 was `e7fcda318b3eeb0bd0e1620f10a2b5292455e324dd612985f4a13ce52ff3c2b1`.

Debian 12 and 13 passed the [unsigned systemd rehearsal](https://github.com/Nuklez16/invid-voice-server/actions/runs/49520879845) with the published 1.0.0 archive and the exact 1.1.0 candidate. A real systemd startup failure triggered rollback, restored the bridge and left the write from the failed startup in the private recovery copy. The next install used the same native archive, kept the database records and certificate, and passed the unit restart, updater unit and both backup checks.

The [Windows legs](https://github.com/Nuklez16/invid-voice-server/actions/runs/49522171239) passed on Server 2022 and 2025 in Service mode and on Server 2025 in Tray mode. A faulted installer copy reached native startup and threw before commit. The test verified recovery of the bridge, its original mode and data, and quarantine of the failed write. The unchanged native ZIP then installed successfully. The checks covered both private backups, the installed Update task and firewall rules, service restart or both mode switches, plus Setup.exe reporting a staging conflict and reinstalling the package silently. The Debian 12 leg of this run stopped at an unrelated third-party Ubuntu repository error before it installed the guest tooling.

The [signed 1.0.0 bridge recheck](https://github.com/Nuklez16/invid-voice-server/actions/runs/49521236013) also passed on the Linux and Windows guests. It used the published bridge signature and bytes. The 1.1.0 developer rehearsals used the native installers directly. The [release checklist](release-prompt.md) calls for separate signed rehearsals using the exact approved master packages.

The [complete developer rerun](https://github.com/Nuklez16/invid-voice-server/actions/runs/49522659541) passed all five native guest checks together after limiting the Debian guest tooling installation to the Ubuntu runner's repositories.
