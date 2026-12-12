# Protocol

What Invid Desktop and a voice server say to each other. Version **1** (`protocol` in `/api/info` and `hello`). The server side is `src/clientServer.ts` and `src/hub.ts`.

## Transport

Everything runs over TLS on one TCP port (default 9987). A server reached by domain presents a certificate from a public authority. A server reached by IP address presents a self-signed certificate, and the app remembers its SHA-256 fingerprint the first time (after the person confirms it) and refuses a different one later.

The TLS is 1.3 only, with one key exchange group, the hybrid post-quantum `X25519MLKEM768`, and two cipher suites, `TLS_AES_256_GCM_SHA384` preferred over `TLS_CHACHA20_POLY1305_SHA256` (the server's order wins). A client offering TLS 1.2, only classical groups such as plain X25519, or neither suite is refused at the handshake; there is no fallback. The panel uses the same policy when it serves HTTPS. The policy lives in `src/tlsPolicy.ts`.

The app's pages cannot open TLS to a pinned certificate themselves, so the app's native side runs a loopback tunnel and the pages talk to `127.0.0.1`. The server therefore answers every HTTP request with `Access-Control-Allow-Origin: *` and uses no cookies.

Media goes directly between the app and LiveKit: UDP 7882, or TCP 7881 when UDP is blocked.

## Connecting

1. `GET /api/info` returns `{ protocol, serverId, name, passwordRequired, online, maxUsers, version }`.
2. The app asks Invid.au for a **voice pass** addressed to `serverId` (`POST https://invid.au/mobile/voice/pass`). The pass is an EdDSA JWT valid for 60 seconds with `iss`, `aud`, `sub` (account id), `name`, `avatar`, `iat`, `exp`, `jti`.
3. `POST /api/session` with `{ pass, password? }` returns `{ ok, token, expiresAt }`. `expiresAt` is two minutes away: open the WebSocket before then. The server checks the signature against Invid's published keys (`https://invid.au/.well-known/invid-voice-keys.json`), that `aud` is its own id, the times, and that the pass was not used before. Failures: `401 bad_pass`, `403 banned`, `403 password_required`, `403 wrong_password`, `503 full`, `429 slow_down`.
4. `WS /api/ws?token=<token>` opens the live connection. The server sends `hello` first. One connection per account: a new one replaces the old, which receives `replaced` and close code 4001. Then send `device.register` (see End-to-end encryption).

**Session lifetime.** While its WebSocket is open a session does not expire. It ends when the app closes the socket cleanly (close codes 1000, 1001, or a close frame without a code), when a connection with a different session replaces it, and on a kick or ban. When the connection drops without a clean close, the same token can reconnect for two minutes; after that the app needs a new voice pass. A token that cannot attach gets close code 4003.

**HTTP routes** (`/api/files`, `/api/attachments`, `/api/emojis`) take the session token as `Authorization: Bearer <token>` (preferred) or, for plain links, `?token=`. Either way it must be the session of the person's currently open connection.

HTTP errors are `{ ok: false, error, message }`; `message` is written for people.

## Live connection

Frames are JSON text. The app sends requests `{ id, op, … }` and gets `{ re: id, ok: true, … }` or `{ re: id, ok: false, error, message }`. The server sends events `{ event, … }` at any time.

### Events

| Event | Fields | Meaning |
| --- | --- | --- |
| `hello` | `protocol`, `server`, `me`, `channels`, `members`, `voice`, `limits`, `emojis`, `devices`, `history` | Full state on connect. `limits` is `{ message, bitrate, file, attachments: { image, video, audio } }` (bytes; 0 refuses that kind); `message` is the most characters of plain text before sealing. `devices` and `history`: see End-to-end encryption |
| `channels` | `channels` | The channel list changed (always the whole list) |
| `presence` | `members` | Who is online and where (always the whole list). Each is `{ id, username, avatar, channelId, muted, deafened, serverMuted, admin, away, awayMessage }` |
| `quality` | `members` | Everyone's connection, `[{ id, ping, loss }]`: `ping` in milliseconds (null until measured), `loss` the worse of their send and receive packet loss in percent (null outside a channel). Sent on connect, then every 5 seconds when it changes |
| `typing` | `channelId`, `userId` | Someone is typing in that channel. Not sent back to the typist. Show it for about 6 seconds, or until their message arrives |
| `emojis` | `emojis` | The server's custom emoji changed (always the whole list of `{ id, name }`) |
| `me` | `me` | Your role or server mute changed |
| `message` | `message` | New text message |
| `message.updated` | `message` | A message was edited or deleted (`deleted: true`, empty `body`, `sealed: null`) |
| `devices` | `devices` | Every device bundle of everyone not banned (always the whole list) |
| `history` | `history` | The server's history device bundle, or null |
| `e2ee.commit`, `e2ee.need`, `e2ee.rekey` | | See End-to-end encryption |
| `moved` | `channelId`, `token`, `reason` | An admin moved you; join `channelId` with `token`, or leave voice when both are null |
| `voice` | `voice` | The voice service is `running`, `starting`, `stopped` or `failed`. When it is not running everyone is out of their channel |
| `server` | `server` | The server was renamed |
| `kicked`, `banned` | `reason` | You were removed; the connection closes with code 4002 |
| `replaced` | | You connected from somewhere else |
| `closing` | `reason` | The server is shutting down or restarting |

Shapes: a **channel** is `{ id, name, kind, topic, position, parentId, codec, bitrate, screenshare, isDefault }`; `codec` is `"opus"` and `parentId` is null in this version. `kind` is `"voice"` (joined to talk, and has a chat) or `"text"` (chat only: history, typing, reactions, attachments and files, but no voice); it is set when the channel is made and never changes. `bitrate` and `screenshare` mean nothing for a text channel. The default channel is always a voice channel. A **member** in `presence` is `{ id, username, avatar, channelId, muted, deafened, serverMuted, admin }`. A **message** is `{ id, channelId, author: { id, username, avatar }, body, sealed, createdAt, editedAt, deleted, attachments, replyTo, reactions }`: `sealed` is `{ epoch, device, iv, ct }` (null for messages from before encryption, whose plain text is in `body`, and for deleted ones); `body` is empty for every sealed message. `me` is `{ id, username, avatar, admin, serverMuted, permissions }`.

### Requests

| `op` | Fields | Reply | Who |
| --- | --- | --- | --- |
| `channel.join` | `channelId` | `channelId`, `token` | Anyone; refused (`invalid`) for a text channel |
| `channel.leave` | | | Anyone |
| `voice.state` | `muted`, `deafened`, `away?`, `awayMessage?` (up to 80 characters) | | Anyone; not counted as activity |
| `typing` | `channelId` | | Anyone; passed on at most every 2 seconds per person, and again at once after they send |
| `text.history` | `channelId`, `before?` | `messages` (oldest first, up to 50), `hasMore` | Anyone |
| `text.send` | `channelId`, `sealed`, `attachmentIds?` (up to 4, kept in this order), `replyTo?` (a message id in the same channel) | `message` | Anyone. `body` must be absent or empty: a plain message is refused (`invalid`, "This server only takes encrypted messages") |
| `reaction.add` / `reaction.remove` | `messageId`, `emoji` | | Anyone; `emoji` is one emoji character or `:name:` of a server emoji. Up to 20 different emoji a message. Broadcasts `message.updated` |
| `text.edit` | `messageId`, `sealed` | `message` | The author; replaces the text (an old plain message's `body` goes) |
| `text.delete` | `messageId` | | The author, or `message.moderate` |
| `key.redeem` | `key` | | Anyone; grants admin once |
| `channel.create` | `name`, `kind?` (`"voice"`, the default, or `"text"`), `topic?`, `bitrate?`, `screenshare?` | `channel` | `channel.manage` |
| `channel.update` | `channelId`, any of `name`, `topic`, `bitrate`, `screenshare`, `isDefault: true` | `channel` | `channel.manage`; a different `kind` is refused (`invalid`), as is `isDefault` on a text channel |
| `channel.delete` | `channelId` | | `channel.manage` |
| `channel.reorder` | `ids` | | `channel.manage` |
| `member.kick` | `userId`, `reason?` | | `member.kick` |
| `member.move` | `userId`, `channelId` (null to remove from voice) | | `member.move`; refused (`invalid`) into a text channel |
| `member.mute` | `userId`, `muted` | | `member.mute` |
| `member.ban` / `member.unban` | `userId`, `reason?` | | `member.ban` |
| `member.admin` | `userId`, `admin` | | `role.grant` |
| `bans.list` | | `bans` | `member.ban` |
| `member.info` | `userId` | `info` | Anyone |
| `activity` | | | Anyone; sent while the person talks, so they do not read as idle |
| `stats.report` | `bytesSent`, `bytesReceived`, `rateSent`, `rateReceived`, `lossSent`, `lossReceived`, `voiceBitrate` | | Anyone; the app's own media figures, every second while in a channel |
| `files.list` | `channelId` | `files` (newest first), `limit` | Anyone |
| `file.delete` | `fileId` | | The uploader, or `file.manage` |
| `device.register` | `bundle` | | Anyone, for their own account; see End-to-end encryption |
| `device.remove` | `deviceId` | | Your own devices other than the one this connection uses; anyone's that is not connected with `member.ban`. See End-to-end encryption |
| `e2ee.commit` | `commit` | `created`, `stored` | Anyone, from their own device |
| `e2ee.keys` | `channelId` | `latest`, `epochs` | Anyone with a registered device |

Error codes: `forbidden`, `not_found`, `invalid`, `invalid_key`, `voice_offline`, `slow_down`, `too_large`, `full`, `files_off`, `signed_out`, `stale`, `unknown_op`, `server_error`.

`info` is `{ id, username, admin, channelId, connectedMs, idleMs, ping, stats }`. `ping` is the server's measured round trip to that app in milliseconds (null until measured). `idleMs` is the time since the person last did anything or spoke. `stats` is what that person's app last sent in `stats.report` plus `at`, or null when they are not in a channel: rates are bytes a second, losses are percentages, and none of it is measured by the server.

The only role today is **admin**, which holds every permission (`"*"`). Permissions are named so later roles can hold some of them.

## Channel files

Each channel holds files for everyone on the server. A **file** is `{ id, channelId, name, meta, size, uploader: { id, username }, createdAt }`, and `limit` is `{ maxBytes, enabled }` (also in `hello` as `limits.file`). The `files` event (`channelId`) says a channel's list changed.

The app encrypts a file before uploading it and sends its name, type, key and IV as a sealed record, `meta: { epoch, device, iv, ct }` (docs/e2ee.md). For such a file `name` is the placeholder `"file"`; files from before encryption have `meta: null` and their real `name`.

| Request | Does |
| --- | --- |
| `POST /api/files?channel=` with `X-Invid-Meta: <base64url of the meta JSON>` | Stores the request body (ciphertext) as a file. `meta.epoch` must be one of the channel's text epochs and `meta.device` one of yours; the header is at most 4096 characters, `meta.ct` at most 2048. A `name` parameter is ignored. `Content-Length` is required and must be exact. Replies `{ ok, file }` |
| `POST /api/files?channel=&name=` | The same without a record, storing a readable name (older apps) |
| `GET /api/files/{id}` | Sends the file as `application/octet-stream` with `Content-Disposition: attachment` |

Authenticate with `Authorization: Bearer <token>` or `?token=`. Names are cleaned of path separators and control characters. Files are never served for display, only for saving. Deleting a channel deletes its files.

## Chat attachments and emoji

Every message also carries `replyTo`, null or `{ id, author: { id, username }, body, sealed, deleted, attachments }` (the answered message as it reads now: its `sealed` text for the app to decrypt and quote, or for an old plain message the start of its `body`; and how many attachments it has), and `reactions`, `[{ emoji, userIds }]` in the order each emoji was first given. Deleting a message removes its reactions.

Images, video and sound can be sent in a channel's chat, encrypted by the app (docs/e2ee.md): the key, IV, real name and type travel inside the sealed message. Upload each first, then send its id with the message in `text.send`. An **attachment** is `{ id, kind, type, name, size }` with `kind` one of `image`, `video`, `audio`; for encrypted uploads `type` is `application/octet-stream` and `name` is `"attachment"` (older ones keep the type their bytes proved and their name). Every message carries `attachments` (often empty).

| Request | Does |
| --- | --- |
| `POST /api/attachments?channel=&kind=` | Stores the body (ciphertext) for a message about to be sent. `Content-Type` must be `application/octet-stream` (anything else is refused with 415); `kind` (`image`, `video` or `audio`) decides which size limit applies. Nothing else is checked: the bytes cannot be read. Replies `{ ok, attachment }` |
| `GET /api/attachments/{id}` | Sends it as `application/octet-stream`, `Content-Disposition: attachment`, `nosniff`, a sandboxing `Content-Security-Policy` and `Cache-Control: no-store`, for the app to decrypt. Supports `Range` |
| `GET /api/emojis/{id}` | Sends a custom emoji's image as the type its bytes proved, inline, with `nosniff` and the sandboxing CSP |

All three authenticate with `Authorization: Bearer <token>` or `?token=`.

The largest image, video and sound are set in the panel (**Chat uploads**) and count towards the file storage limit. An attachment can be sent once, by its uploader, in the channel it was uploaded to; one never sent is removed after an hour. Deleting a message or channel deletes its attachments.

**Custom emoji** are added and removed in the panel. Each has a shortcut name of 2 to 32 lowercase letters, numbers and underscores, typed in messages as `:name:`; the server stores the text and apps draw the picture. Images are PNG, GIF, WebP or JPEG, up to 256 KB.

## End-to-end encryption

docs/e2ee.md is the contract; this is what the server does with it. The server stores and relays device bundles, commits, wraps and sealed text, and checks shapes, ordering and Ed25519 signatures (with node:crypto, as a sanity check: apps verify everything themselves). It holds no key that decrypts anything, except the history device's when the operator turns that on.

Shapes (all binary values base64url without padding):

- **bundle** `{ v: 1, userId, deviceId (16 bytes), x25519 (32), mlkem (1184), ed25519 (32), createdAt, sig (64) }`. Other fields are dropped.
- **wrap** `{ device (16), eph (32), kem (1088), iv (12), ct (48) }`.
- **commit** `{ scope: "text" | "voice", channelId, epoch (1 or more), sender (16), createdAt, pairs, wraps (1 to 1000, one per device), sig (64) }`. `pairs` is `[[device, b64(SHA-256(eph ‖ kem ‖ iv ‖ ct))], ...]`, one per wrap, strictly sorted by device in code-unit order, each matching its wrap.
- **delivered commit**: a commit with `wraps` holding only the recipient's wrap and `pairs` unchanged, so the signature still verifies.
- **sealed** `{ epoch, device (16), iv (12), ct (16 to 12288 bytes; at most 16384 characters) }`; a channel file's `meta` has the same shape with `ct` at most 2048 characters.

| Op / event | Fields | What the server does |
| --- | --- | --- |
| `device.register` | `bundle` | Checks the shape and the self-signature (`invalid`), that `userId` is yours and the `deviceId` is not someone else's (`forbidden`), and at most 10 devices a person (`full`; re-registering a known device is fine). Stores it, ties this connection to it, and broadcasts `devices`. Replies `{}` |
| `device.remove` | `deviceId` | Removes a device: one of yours that is not the one this connection registered, or with `member.ban` anyone's (audited). A device in use by a connection is refused (`invalid`), an unknown one is `not_found`, someone else's without the permission `forbidden`. Deletes its bundle and every wrap addressed to it, broadcasts `devices`, and asks for a text rekey of every channel that has a text epoch (as after a ban). Devices whose `last_seen` (updated on every `device.register`, and daily for connected ones) is more than 90 days old are removed the same way at startup and once a day. Replies `{}` |
| `devices` event, `hello.devices` | `devices: [bundle]` | Every registered device of everyone not banned. Sent again on every register, removal, ban and unban |
| `history` event, `hello.history` | `history: bundle \| null` | The server's history device (`userId` 0), when the operator has turned it on |
| `e2ee.commit` | `commit` | The sender must be one of your registered devices (`invalid`) and its signature must verify (`invalid`). **Text**: every recipient must be a registered device of someone not banned, or the history device (`invalid`); wraps for the devices of someone kicked and not yet reconnected are dropped (not stored or delivered, and left out of `stored`). `epoch` = latest + 1 makes a new epoch; an existing epoch with `share: true` on the commit (unsigned) is a share and only stores wraps for devices without one; anything else is `stale`. **Voice**: the channel must be a voice channel you are in; `epoch` must be the channel's current + 1 and, while the server has asked a device (`e2ee.rekey`), only that device may commit (`stale` otherwise); every recipient must be the device of someone in the channel. Voice commits are only kept in memory. Replies `{ created, stored }`: whether this commit made the epoch, and the device ids that got a wrap from it. **A commit for an existing epoch without `share: true` is a new epoch that lost a race: nothing of it is stored or delivered, and it replies `created: false`**: the app must then drop its own secret and use the epoch it receives |
| `e2ee.commit` event | `commit` | A delivered commit, to each recipient device's connection |
| `e2ee.keys` | `channelId` | Needs a registered device. Replies `{ latest, epochs: [delivered commit] }` with every text epoch of the channel this device holds a wrap for (latest is 0 before the first). For epochs it lacks: the history device, if there is one and holds them, shares them at once (each as an `e2ee.commit` event signed by the history device, and also in this reply); for the rest, online devices that hold them get `e2ee.need`, at most every 30 seconds per channel and device |
| `e2ee.need` event | `channelId`, `device`, `epochs` | Please share these epochs (the ones you hold) with `device`. `device` may be the history device |
| `e2ee.rekey` event | `scope`, `channelId`, `epoch`, `devices` | Please commit `epoch` for `devices`. **Text**: after a ban, kick or device removal, for every channel that has a text epoch, sent to the longest-connected online device of someone not banned; `devices` is every eligible device plus the history device, less the devices of anyone kicked who has not reconnected since. If that device disconnects first, or is still connected but has not committed within 30 seconds, the next not yet asked is; after every online device has been asked, it starts over from the longest connected. A device that registers later is asked if nobody was. **Voice**: about 300 ms after the people in a voice channel change (join, leave, move, disconnect, kick, channel deleted), sent to the device that has been in it longest, with the devices of everyone in it. If that device leaves first, the next is asked; if it stays but has not committed within 10 seconds, the next not yet asked is (and only it may commit), starting over after every one has been asked. An empty channel forgets its voice epoch, so the next starts at 1 |

## Voice

Each voice channel is a LiveKit room named by the channel id; text channels have none. `channel.join` returns a LiveKit token for that room, good for two minutes to connect; LiveKit renews it while connected. The app connects `livekit-client` to the same host and port (signalling is proxied at `/rtc`).

The token lets a person publish a microphone track, plus screen share video and audio when the channel allows it, and nothing if they are server-muted. The app publishes Opus at the channel's `bitrate`, and screen shares at no more than 1920x1080 and 30 frames a second. That cap is the app's; the server cannot see a stream's resolution.

The server keeps its own record of who is in which channel and removes any media connection that does not match it, so a kicked or moved person cannot stay in a room on an old token.
