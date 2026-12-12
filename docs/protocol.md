# Protocol

What Invid Desktop and a voice server say to each other. Version **1** (`protocol` in `/api/info` and `hello`). The server side is `src/clientServer.ts` and `src/hub.ts`.

## Transport

Everything runs over TLS on one TCP port (default 9987). A server reached by domain presents a certificate from a public authority. A server reached by IP address presents a self-signed certificate, and the app remembers its SHA-256 fingerprint the first time (after the person confirms it) and refuses a different one later.

The app's pages cannot open TLS to a pinned certificate themselves, so the app's native side runs a loopback tunnel and the pages talk to `127.0.0.1`. The server therefore answers every HTTP request with `Access-Control-Allow-Origin: *` and uses no cookies.

Media goes directly between the app and LiveKit: UDP 7882, or TCP 7881 when UDP is blocked.

## Connecting

1. `GET /api/info` returns `{ protocol, serverId, name, passwordRequired, online, maxUsers, version }`.
2. The app asks Invid.au for a **voice pass** addressed to `serverId` (`POST https://invid.au/mobile/voice/pass`). The pass is an EdDSA JWT valid for 60 seconds with `iss`, `aud`, `sub` (account id), `name`, `avatar`, `iat`, `exp`, `jti`.
3. `POST /api/session` with `{ pass, password? }` returns `{ ok, token, expiresAt }`. The server checks the signature against Invid's published keys (`https://invid.au/.well-known/invid-voice-keys.json`), that `aud` is its own id, the times, and that the pass was not used before. Failures: `401 bad_pass`, `403 banned`, `403 password_required`, `403 wrong_password`, `503 full`, `429 slow_down`.
4. `WS /api/ws?token=<token>` opens the live connection. The server sends `hello` first. One connection per account: a new one replaces the old, which receives `replaced` and close code 4001.

HTTP errors are `{ ok: false, error, message }`; `message` is written for people.

## Live connection

Frames are JSON text. The app sends requests `{ id, op, … }` and gets `{ re: id, ok: true, … }` or `{ re: id, ok: false, error, message }`. The server sends events `{ event, … }` at any time.

### Events

| Event | Fields | Meaning |
| --- | --- | --- |
| `hello` | `protocol`, `server`, `me`, `channels`, `members`, `voice`, `limits` | Full state on connect |
| `channels` | `channels` | The channel list changed (always the whole list) |
| `presence` | `members` | Who is online and where (always the whole list) |
| `me` | `me` | Your role or server mute changed |
| `message` | `message` | New text message |
| `message.updated` | `message` | A message was edited or deleted (`deleted: true`, empty `body`) |
| `moved` | `channelId`, `token`, `reason` | An admin moved you; join `channelId` with `token`, or leave voice when both are null |
| `voice` | `voice` | The voice service is `running`, `starting`, `stopped` or `failed`. When it is not running everyone is out of their channel |
| `server` | `server` | The server was renamed |
| `kicked`, `banned` | `reason` | You were removed; the connection closes with code 4002 |
| `replaced` | | You connected from somewhere else |
| `closing` | `reason` | The server is shutting down or restarting |

Shapes: a **channel** is `{ id, name, topic, position, parentId, codec, bitrate, screenshare, isDefault }`; `codec` is `"opus"` and `parentId` is null in this version. A **member** in `presence` is `{ id, username, avatar, channelId, muted, deafened, serverMuted, admin }`. A **message** is `{ id, channelId, author: { id, username, avatar }, body, createdAt, editedAt, deleted }`. `me` is `{ id, username, avatar, admin, serverMuted, permissions }`.

### Requests

| `op` | Fields | Reply | Who |
| --- | --- | --- | --- |
| `channel.join` | `channelId` | `channelId`, `token` | Anyone |
| `channel.leave` | | | Anyone |
| `voice.state` | `muted`, `deafened` | | Anyone |
| `text.history` | `channelId`, `before?` | `messages` (oldest first, up to 50), `hasMore` | Anyone |
| `text.send` | `channelId`, `body` | `message` | Anyone |
| `text.edit` | `messageId`, `body` | `message` | The author |
| `text.delete` | `messageId` | | The author, or `message.moderate` |
| `key.redeem` | `key` | | Anyone; grants admin once |
| `channel.create` | `name`, `topic?`, `bitrate?`, `screenshare?` | `channel` | `channel.manage` |
| `channel.update` | `channelId`, any of `name`, `topic`, `bitrate`, `screenshare`, `isDefault: true` | `channel` | `channel.manage` |
| `channel.delete` | `channelId` | | `channel.manage` |
| `channel.reorder` | `ids` | | `channel.manage` |
| `member.kick` | `userId`, `reason?` | | `member.kick` |
| `member.move` | `userId`, `channelId` (null to remove from voice) | | `member.move` |
| `member.mute` | `userId`, `muted` | | `member.mute` |
| `member.ban` / `member.unban` | `userId`, `reason?` | | `member.ban` |
| `member.admin` | `userId`, `admin` | | `role.grant` |
| `bans.list` | | `bans` | `member.ban` |
| `member.info` | `userId` | `info` | Anyone |
| `activity` | | | Anyone; sent while the person talks, so they do not read as idle |
| `stats.report` | `bytesSent`, `bytesReceived`, `rateSent`, `rateReceived`, `lossSent`, `lossReceived`, `voiceBitrate` | | Anyone; the app's own media figures, every second while in a channel |
| `files.list` | `channelId` | `files` (newest first), `limit` | Anyone |
| `file.delete` | `fileId` | | The uploader, or `file.manage` |

Error codes: `forbidden`, `not_found`, `invalid`, `invalid_key`, `voice_offline`, `slow_down`, `too_large`, `full`, `files_off`, `signed_out`, `unknown_op`, `server_error`.

`info` is `{ id, username, admin, channelId, connectedMs, idleMs, ping, stats }`. `ping` is the server's measured round trip to that app in milliseconds (null until measured). `idleMs` is the time since the person last did anything or spoke. `stats` is what that person's app last sent in `stats.report` plus `at`, or null when they are not in a channel: rates are bytes a second, losses are percentages, and none of it is measured by the server.

The only role today is **admin**, which holds every permission (`"*"`). Permissions are named so later roles can hold some of them.

## Channel files

Each channel holds files for everyone on the server. A **file** is `{ id, channelId, name, size, uploader: { id, username }, createdAt }`, and `limit` is `{ maxBytes, enabled }` (also in `hello` as `limits.file`). The `files` event (`channelId`) says a channel's list changed.

| Request | Does |
| --- | --- |
| `POST /api/files?token=&channel=&name=` | Stores the request body as a file. `Content-Length` is required and must be exact. Replies `{ ok, file }` |
| `GET /api/files/{id}?token=` | Sends the file as `application/octet-stream` with `Content-Disposition: attachment` |

`token` is the session token of a connected app, as on the WebSocket. Names are cleaned of path separators and control characters. Files are never served for display, only for saving. Deleting a channel deletes its files.

## Voice

Each channel is a LiveKit room named by the channel id. `channel.join` returns a LiveKit token for that room, good for two minutes to connect; LiveKit renews it while connected. The app connects `livekit-client` to the same host and port (signalling is proxied at `/rtc`).

The token lets a person publish a microphone track, plus screen share video and audio when the channel allows it, and nothing if they are server-muted. The app publishes Opus at the channel's `bitrate`, and screen shares at no more than 1920x1080 and 30 frames a second. That cap is the app's; the server cannot see a stream's resolution.

The server keeps its own record of who is in which channel and removes any media connection that does not match it, so a kicked or moved person cannot stay in a room on an old token.
