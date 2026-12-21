# Protocol

Protocol **2** requires a coordinated upgrade. See [Native communications](native-communications.md) for the wire format and deployment constraints.

## Transport

HTTPS and QUIC use the same port number (default 9987) over TCP and UDP respectively.

The TLS is 1.3 only, with one key exchange group, the hybrid post-quantum `X25519MLKEM768`, and two cipher suites, `TLS_AES_256_GCM_SHA384` preferred over `TLS_CHACHA20_POLY1305_SHA256` (the server's order wins). A client offering TLS 1.2, only classical groups such as plain X25519, or neither suite is refused at the handshake; there is no fallback. The panel uses the same policy when it serves HTTPS. The policy lives in `acceptor` in `native/control/src/discovery.rs`, and for QUIC in `server_config` in `native/src/lib.rs`.

The desktop checks the HTTPS certificate before pinning the same certificate for QUIC.

QUIC uses the same TLS 1.3 policy with one addition: `TLS_AES_128_GCM_SHA256` is listed last on both sides, because RFC 9001 protects Initial packets with it and rustls refuses QUIC without it. The server's order wins, so a client offering AES-256 or ChaCha20 always negotiates those; the Invid app offers AES-256 first.

**Request budget.** Each QUIC session may send 60 requests at once, refilling 20 a second, on both streams. Past it a request is refused with `busy` and `retryAfter` (seconds) rather than closing the connection. At most 16 hub requests are in flight per session; more are refused the same way. A request with a usable `id` (a whole number, or a string of 1 to 128 characters) and a string `op` that this server doesn't handle, or that came on the wrong stream (`text.*` requests go on the text stream, everything else on the control stream), is answered with `unknown_op` on the stream it came on, and the connection stays open; it counts towards the budget. A record without a usable `id` or `op` ends the connection.


## Connecting

1. `GET /api/info` returns `{ protocol, serverId, name, passwordRequired, online, maxUsers, version, features }`. See Features.
2. The app asks Invid.au for a **voice pass** addressed to `serverId` (`POST https://invid.au/mobile/voice/pass`). The pass is an EdDSA JWT valid for 60 seconds with `iss`, `aud`, `sub` (account id), `name`, `avatar`, `iat`, `exp`, `jti`.
3. `POST /api/session` with `{ protocol: 2, deviceId, pass, password? }` returns `{ ok, protocol, token, expiresAt, ticket, sender, port }`. The HTTP token stays out of QUIC. A wrong `protocol` (409 `protocol`), a bad `deviceId`, or a relay that isn't running (`unavailable`) is refused before the pass is checked, so its single use is not spent.
4. Present the single-use ticket on QUIC. The first record is `hello`. Sign the challenge and submit `device.register` before other requests.

**Several devices.** One person may be connected from up to **5** devices at once, one connection per device. A connection of the same session (reconnecting), or one that registers a device that already has a connection, replaces that older connection only: it receives `replaced` and close code 4001. A sixth device is refused: its `device.register` fails with `too_many_devices`, and the connection gets a `too_many_devices` event `{ max, message }` and close code 4004. The person is listed once in `presence`, with `devices`, and every connection gets the same text events, read markers and notifications. Voice is on one device at a time (see `voice.elsewhere`).

**Session lifetime.** HTTP transfers require an attached session. A reconnect requires a new pass, ticket and signed challenge.

**HTTP routes** (`/api/files`, `/api/attachments`, `/api/emojis`, `/api/category-icons`) take the session token as `Authorization: Bearer <token>` (preferred) or, for plain links, `?token=`. Either way it must be the session of one of the person's open connections. Uploads need `text.attach` in the channel (and are refused while timed out); files and attachments are only served from channels the person can view.

HTTP errors are `{ ok: false, error, message }`; `message` is written for people.

**Features.** Abilities added without a new protocol version are listed by name in `features`, in `/api/info` and `hello`. An app shows what a server lists and hides the rest; an older server has no `features` at all, which means none. An older app ignores fields and events it does not know, so these never break it.

| Feature | What the server does |
| --- | --- |
| `categories` | Categories (`hello.categories`, the `categories` event, `category.*` requests) and a channel's `categoryId` |
| `channel.description` | A channel's `description` |
| `channel.limit` | A voice channel's `userLimit`, enforced on `channel.join` |
| `members.list` | The `member.list` request and the `member.known`, `member.refresh` and `member.forgotten` events: everyone the server knows, connected or not |
| `member.leave` | The `member.leave` request: leave the server of your own accord |
| `category.image` | A category's `image`, a custom icon uploaded in the panel |
| `share.viewers` | The `share.watch` request and the `share.viewers` event: who is watching each screen share |
| `channel.password` | A voice channel's `hasPassword`, the `password` field of `channel.create`, `channel.update` and `channel.join`, and the `password_required` and `wrong_password` errors |
| `poll.create` | Polls: the `poll.create`, `poll.vote` and `poll.end` requests, a message's `poll`, and the `poll.create` permission |
| `watch` | Watch together: the `watch.*` requests, the `watch.state` and `watch.notice` events, and the `watch.start` permission |
| `watch.stop` | The `watch.stop` request, which ends a watch together session for everyone |

The native server (1.2.0 and later) lists every feature above. Polls need a later server than 1.2.0, watch together 1.4.0 or later, and `watch.stop` 1.5.0 or later. Apps should check `share.viewers`, `channel.password`, `poll.create`, `watch` and `watch.stop` by name: an empty or missing list means a server without them.

## Live connection

Frames are JSON text. The app sends requests `{ id, op, … }` and gets `{ re: id, ok: true, … }` or `{ re: id, ok: false, error, message }`; some refusals add fields beside `error` (`retryAfter` in milliseconds for `slow_down` and `slow_mode`; `timeoutUntil` and `retryAfter` for `timed_out`). The server sends events `{ event, … }` at any time.

Everything about a channel someone can't view (`channel.view`) is left out for them: it is not in `channels`, its messages, typing, reactions, files, pins, threads and overrides are not sent to them, and requests naming it answer `not_found`, as for a channel that does not exist. `presence` still shows people in a voice channel by its id.

### Events

| Event | Fields | Meaning |
| --- | --- | --- |
| `hello` | `protocol`, `features`, `server`, `me`, `channels`, `categories`, `members`, `voice`, `limits`, `emojis`, `devices`, `history`, `roles`, `overrides`, `channelPermissions`, `reads` | Full state on connect. `limits` is `{ message, bitrate, file, attachments: { image, video, audio }, mentions: { users, roles, total }, pins, devices }` (`attachments` in bytes, 0 refuses that kind; `message` is the most characters of plain text before sealing; `mentions.users` 20 and `mentions.roles` 5 per message, `mentions.total` the server's anti-spam limit on people and roles together, 0 for none; `pins` 50 a channel; `devices` 5 at once). `channels` holds only channels you can view; `categories` holds, in order, the categories that hold at least one of those channels, or every category if you have `channel.manage`. `roles` is every role (as the `roles` event), `overrides` every override of the channels you can view, `channelPermissions` as the `permissions` event, `reads` your read markers `[{ channelId, lastReadId, mentions }]` (channels and threads without one are left out: treat them as `lastReadId: 0, mentions: 0`). `devices` and `history`: see End-to-end encryption |
| `channels` | `channels` | The channels you can view changed (always the whole list, in order; threads are not in it). Sent only when your list differs from the last one you got |
| `presence` | `members` | Who is online and where (always the whole list, each person once). Each is `{ id, username, avatar, channelId, muted, deafened, serverMuted, admin, away, awayMessage, roles, devices, timeoutUntil }`: `channelId`, `muted` and `deafened` come from the device in voice (else the most recently active one), `away` is true only when every device is away, `roles` are role ids (not `everyone`), `devices` how many devices are connected, `timeoutUntil` when a time-out ends (ms) or null |
| `categories` | `categories` | The categories you can see changed: one was made, renamed, given another icon or deleted, or a change to channels or permissions changed which categories hold a channel you can view. Always the whole list, in order, as in `hello`: with `channel.manage` every category, otherwise only those holding a channel you can view. Sent only when your list differs from the last one you got; when `channels` changes too, `channels` comes first, so a channel may briefly name a category you have not been sent yet |
| `roles` | `roles` | The roles changed: every role, bottom (`everyone`, position 0) to top (`admin`) |
| `overrides` | `channelId`, `overrides` | A channel's permission overrides changed (all of that channel's), to the people who can view it |
| `permissions` | `permissions` | Your effective permissions per channel you can view, `{ [channelId]: string[] }` (channel keys; an Admin's list is every channel key). Re-sent whenever it changes: roles, overrides, channels. Threads use their channel's |
| `bans` | `bans` | The ban list changed; only to people who hold `member.ban` |
| `read` | `channelId`, `lastReadId`, `mentions` | Your read marker or mention count in a channel or thread changed (after `read.mark` from any of your devices, a new mention, or a mentioned message being deleted). To all your connections |
| `pins` | `channelId` | A channel's pins changed; fetch them with `pins.list` |
| `thread` | `thread` | A thread was made or changed (renamed, archived, unarchived, locked), to the people who can view its channel |
| `thread.deleted` | `threadId`, `parentId` | A thread was deleted |
| `share.viewers` | `userId`, `viewers` | Who is watching `userId`'s screen share: their distinct user ids, sorted (a person watching from two devices counts once). Sent to everyone in the sharer's channel, the sharer included, whenever the list changes; once with `viewers: []` when the list is cleared (the sharer left, changed channel or disconnected, or the last viewer stopped); and, to someone who arrives in a channel, once for each share there that has viewers. Feature `share.viewers` |
| `watch.state` | `channelId`, `session`, `nowMs` | A voice channel's watch together session: `null` when there is none (it ended, or never started), otherwise `{ controllerId, viewers, current, playing, positionMs, atMs, queue }`. `viewers` are user ids in the order they joined, which is the hand-over order; `current` is an item or null; `queue` the items after it. An item is `{ id, provider, mediaId, url, title, addedBy }`: `id` (`"w7"`) is unique for the server's lifetime, `provider` `"youtube"` or `"soundcloud"`, `url` canonical, `addedBy` a user id. `atMs` is the server clock (ms) when `positionMs` was true: while `playing`, the position now is `positionMs + (now - atMs)`. `nowMs` is the server clock as it was sent, for estimating the clock offset. Sent to everyone in the channel on each change, and to a device as it arrives in a channel, watching or not. Kept in memory only: a restart ends every session. Feature `watch` |
| `watch.notice` | `channelId`, `kind`, `userId`, `title`, `itemId` | `userId` started a watch together session (`kind: "started"`) or added an item (`"added"`). To everyone who can view the channel, like message events; not stored, so never in `text.history`. Feature `watch` |
| `voice.elsewhere` | `channelId` | You joined voice from another device; this one is out of voice (its media grant is revoked). Joining again here takes it back |
| `too_many_devices` | `max`, `message` | This connection is a sixth device; it closes with 4004 |
| `poke` | `from`, `at`, `sealed` | Someone poked you, to every one of your connections. `from` is their user id, `at` the server's time (ms), `sealed` their note sealed to your devices (see End-to-end encryption, Pokes) or null for none. Show it with a sound until closed |
| `quality` | `members` | Everyone's connection, `[{ id, ping, loss }]`: `ping` in milliseconds (null until measured), `loss` the worse of their send and receive packet loss in percent (null outside a channel). Sent on connect, then every 5 seconds when it changes |
| `typing` | `channelId`, `userId` | Someone is typing in that channel. Not sent to any of the typist's devices. Show it for about 6 seconds, or until their message arrives |
| `emojis` | `emojis` | The server's custom emoji changed (always the whole list of `{ id, name }`) |
| `member.known` | `member` | Someone was first seen (their first sign-in), their name changed (names come from Invid.au at sign-in), their roles changed, or they were unbanned. `member` is one entry as in `member.list`; replace the entry with that `userId`. To everyone. Never sent of a banned person. When one change (a role edited or deleted) alters the roles of more than 20 people, `member.refresh` is sent instead |
| `member.refresh` | (none) | Many people's entries changed at once (a role held by more than 20 people was changed or deleted). Fetch `member.list` again from the start and replace yours. To everyone. Sent instead of a `member.known` for each of them |
| `member.forgotten` | `userId` | Someone left the server's roster (they were banned, or left with `member.leave`): drop them from your `member.list`. To everyone still connected |
| `me` | `me` | Your roles, server permissions, server mute or time-out changed |
| `message` | `message` | New text message |
| `message.updated` | `message`, `edited?` | An edit requires `edited: true` and fresh MLS content. Metadata changes preserve content. A message can also be deleted (`deleted: true`, empty `body`, `sealed: null`) |
| `devices` | `devices` | Every device bundle of everyone not banned (always the whole list) |
| `history` | `history` | The server's history device bundle, or null |
| `e2ee.commit`, `e2ee.need`, `e2ee.rekey` | | See End-to-end encryption |
| `moved` | `channelId`, `reason` | Leave the old media group. A null channel removes you from voice. |
| `voice` | `voice` | The voice service is `running`, `starting`, `stopped` or `failed`. When it is not running everyone is out of their channel |
| `server` | `server` | The server was renamed, or its default name colour changed. `server` is `{ id, name, version, nameColour }`, as in `hello`; `nameColour` is `#rrggbb` for people whose roles have no colour, or `null` for the app's own text colour |
| `kicked`, `banned` | `reason` | You were removed; the connection closes with code 4002 |
| `left` | `reason` (empty) | Your `member.leave` went through; the connection closes with code 4002. Don't reconnect |
| `replaced` | | You connected from somewhere else |
| `closing` | `reason` | The server is shutting down or restarting |

Shapes: a **channel** is `{ id, name, kind, topic, position, parentId, codec, bitrate, screenshare, isDefault, slowmode, categoryId, description, userLimit }`; `codec` is `"opus"`. `kind` is `"voice"` (joined to talk, and has a chat) or `"text"` (chat only: history, typing, reactions, attachments and files, but no voice); it is set when the channel is made and never changes. `bitrate` and `screenshare` mean nothing for a text channel. `slowmode` is seconds between one person's messages (0 is off). The default channel is always a voice channel. `parentId` is null except on threads. `categoryId` is the category it is listed under, or null. `description` is up to 2000 characters and may hold line breaks (`""` for none). `userLimit` is the most people in a voice channel at once, 0 to 99, 0 meaning no limit; it is always 0 on a text channel. `audioMode` is `"voice"` or `"music"`. `hasPassword` is whether joining needs a password (feature `channel.password`); always false on a text channel and the default channel. The password itself, or anything derived from it, is never sent.

A **category** is `{ id, name, icon, position, image }`: `name` is 1 to 40 characters, `icon` a Material Symbols name, one of `folder`, `sports_esports`, `emoji_events`, `campaign`, `groups`, `shield`, `school`, `videocam`, `mic`, `star`, `bolt`, `local_fire_department`, `military_tech`, `calendar_month`, `coffee`, `lock`. Lower `position` comes first. `image` is null, or the path of a custom icon uploaded in the panel (`/api/category-icons/{id}?v={n}`, fetched like an emoji; `n` goes up with each upload, so a cached copy is never stale); show it in place of `icon`, and fall back to `icon` if it does not load. It is set and removed only in the panel, which sends `categories`. A server has at most 50. People without `channel.manage` are only told of categories that hold a channel they can view. Categories only group the channel list: `channel.reorder` still orders the channels as one flat list, and permissions do not depend on them.

A **thread** is a channel with `kind: "thread"`, `parentId` (its text or voice channel), without `categoryId`, `description` and `userLimit`, and also `originId` (the message it started from, or null), `creatorId`, `archived`, `locked`, `count` (messages, not counting deleted ones), `lastAt` (the last message's time, or null) and `createdAt`; its `slowmode` is its channel's. Threads are not in `channels`; list them with `threads.list`. A thread id works wherever a channel id does for text (history, send, typing, pins, files, keys, read markers); it has no voice.

A **message** is `{ id, channelId, author: { id, username, avatar }, body, sealed, createdAt, editedAt, deleted, attachments, replyTo, reactions, mentions, pinnedAt, pinnedBy, thread }`: `sealed` is `{ epoch, device, iv, ct }` (null for messages from before encryption, whose plain text is in `body`, and for deleted ones); `body` is empty for every sealed message. `mentions` is the mention metadata it was sent or last edited with, `{ users: number[], roles: string[], everyone: boolean, here: boolean }`, or null. `pinnedAt` (ms) and `pinnedBy` (user id) are null unless pinned. `thread` is `{ id, name, count, lastAt }` for the thread started from it, or null; it is kept current with `message.updated` (new messages in the thread, renames).

A **poll** message (feature `poll.create`) also has `poll: { question, multi, endsAt, ended, answers: [{ text, voters }] }`; other messages have no `poll` key. `endsAt` is in ms, like `createdAt`. `ended` is true once it was ended early or `endsAt` has passed. `voters` are the user ids who chose that answer, in the order they voted: everyone sees who voted for what. A poll's `sealed` is null and its `body` is `📊 Poll: <question> (update Invid Desktop to vote)` for apps that don't know polls; show the poll instead. A reply's preview of a poll has its question as `body`. A deleted poll is a deleted message with no `poll`. When a poll runs out, its channel gets one `message.updated` (within about 15 seconds).

`me` is `{ id, username, avatar, admin, serverMuted, permissions, roles, timeoutUntil }`: `permissions` are your server permissions (the union of everyone's and your roles'; `["*"]` for an Admin), `roles` your role ids.

A **role** is `{ id, name, colour, position, permissions, mentionable, hoist }`: `colour` is `#rrggbb` or null, higher `position` is higher. An **override** is `{ channelId, target, allow, deny }`, `target` being `"everyone"` or a role id.

### Requests

| `op` | Fields | Reply | Who |
| --- | --- | --- | --- |
| `channel.join` | `channelId`, `password?` | `channelId` | Requires `voice.connect` and an available slot. Wait for MLS confirmation and a grant. A channel with a password needs `password` (`password_required`, "This channel needs a password."; a wrong one is `wrong_password`, "That password isn't right.") unless you have `channel.manage`, are already in that channel, or are coming back to the place kept for a dropped connection. After 5 wrong passwords in a minute on one connection, joins of a passworded channel are refused with `busy` ("Too many attempts. Try again in a minute.") and `retryAfter` (seconds) until the minute passes. While the server is too busy to check a password the join is `busy`; try again. Events for the channel (grants, `share.viewers`) may arrive before the reply |
| `watch.add` | `url`, `title?` | | Every `watch.*` request applies to the voice channel you are in (`not_found` when you are in none). Where only the controller may ask, anyone else gets `forbidden` with `controllerId`, the controller's user id; a controller without `watch.start` there gets `forbidden`, except for `watch.handover` and `watch.stop`. This one needs `watch.start`. With no session in your voice channel, starts one: you control it and are its first viewer, and the item plays from 0. Otherwise only the controller (else `forbidden` with `controllerId`), and the item joins the end of the queue, or plays at once if nothing is current. At most 50 queued (`invalid`). `url` must be a YouTube (`youtube.com`, `www.`, `m.`, `music.`: `/watch?v=ID`, `/shorts/ID`, `/live/ID`, `/embed/ID`; `youtu.be/ID`; `ID` is 11 of `[A-Za-z0-9_-]`) or SoundCloud (`soundcloud.com`, `www.`, `m.`: `/<user>/<track>` or `/<user>/sets/<set>`, each 1 to 100 of `[A-Za-z0-9_-]`) link over https or http, without a user name or port; anything else, including `on.soundcloud.com` short links, is `invalid`. Query (other than YouTube's `v`) and fragment are ignored. `title` is trimmed, stripped of control characters and cut to 200 characters; empty or missing, it is the canonical `url`. 8 links per 10 seconds per person (`slow_down` with `retryAfter` in ms). Sends `watch.state` and `watch.notice`. Feature `watch` |
| `watch.join` | | | Anyone in a voice channel with a session (`not_found` otherwise). Joins its viewers, at the end of the order; repeating it changes nothing. Sends `watch.state` |
| `watch.leave` | | | Leaves the viewers (when not one, or with no session, nothing changes). The controller's control passes to the earliest remaining viewer; with no viewers left the session ends. Leaving or changing voice channel, or disconnecting, is the same, though someone stays a viewer while any of their devices is in the channel. Sends `watch.state` |
| `watch.play` / `watch.pause` / `watch.seek` | `positionMs` | | The controller. `positionMs` is a whole number from 0 to 86400000 (24 h), else `invalid`; with nothing current, `invalid`. Play sets `playing` true, pause false, seek keeps it; each sets the position to `positionMs` now. Sends `watch.state` |
| `watch.skip` | | | The controller. The next queued item becomes current from 0, playing; with none queued, nothing is current and `playing` is false. The session stays. Sends `watch.state` |
| `watch.ended` | `itemId` | | Any viewer (`forbidden` otherwise), since the controller's player can lag. If `itemId` is current, the same as `watch.skip`; otherwise nothing changes |
| `watch.remove` | `itemId` | | The controller. Removes it from the queue (`not_found` if not there); removing the current item is the same as `watch.skip`. Sends `watch.state` |
| `watch.move` | `itemId`, `index` | | The controller. Moves a queued item (`not_found` if not queued) to `index` in the queue, clamped to it; `index` must be a whole number (`invalid`). Sends `watch.state` |
| `watch.handover` | `userId` | | The controller, even one who no longer has `watch.start`. Hands control to a viewer; anyone else is `invalid`. Sends `watch.state` |
| `watch.take` | | | `watch.start` in the channel and `member.mute`. You become the controller, joining the viewers if you were not one. Sends `watch.state` |
| `watch.stop` | | | The controller, even one who no longer has `watch.start`. Ends the session for everyone at once: nothing plays, the queue is gone, and nobody is a viewer. With no session, `not_found`. Sends `watch.state` with `session: null`. Feature `watch.stop` |
| `share.watch` | `userId`, `watching` (boolean) | | Anyone in the same voice channel as `userId`; otherwise `not_found`, which an app ignores. Watching yourself is `invalid`. Starts or stops counting you as watching their screen share; repeating it changes nothing. The server does not know who is sharing: stop watching when a share ends. Leaving or changing channel, or disconnecting, stops it too. Sends `share.viewers`. Feature `share.viewers` |
| `channel.leave` | | | Anyone |
| `voice.state` | `muted`, `deafened`, `away?`, `awayMessage?` (up to 80 characters) | | Anyone; not counted as activity |
| `typing` | `channelId` | | Anyone who can view it; passed on at most every 2 seconds per connection, and again at once after they send. Ignored without `text.send` or while timed out |
| `text.history` | `channelId`, at most one of `before?`, `after?`, `around?` (message ids), `limit?` (1 to 100, default 50) | `messages` (oldest first), `hasBefore`, `hasAfter`, `hasMore` | Anyone who can view it. No cursor: the latest page. `before`/`after`: messages before or after that id. `around`: up to `floor(limit / 2)` before that id and the rest from it on. `hasBefore`/`hasAfter`: whether there are more messages either side of the page. `hasMore` equals `hasBefore`, for older apps. Two cursors, or a `limit` out of range, is `invalid` |
| `text.send` | `channelId`, `sealed`, `attachmentIds?` (up to 4, kept in this order), `replyTo?` (a message id in the same channel), `mentions?` | `message` | `text.send` (and `text.attach` with attachments). `body` must be absent or empty: a plain message is refused (`invalid`, "This server only takes encrypted messages"). See Mentions, and Slow mode and anti-spam. Posting in an archived thread unarchives it; a locked thread takes messages only from `text.manage` |
| `reaction.add` / `reaction.remove` | `messageId`, `emoji` | | `text.react` to add (not while timed out); anyone may take theirs back, even one made with a server emoji that has since been deleted. `emoji` is one emoji character or `:name:` of a server emoji. Up to 20 different emoji a message. Broadcasts `message.updated` |
| `text.edit` | `messageId`, `sealed`, `mentions?` | `message` | The author, while they could post there: `text.send` in the channel, not in a locked thread (unless they have `text.manage`), not while timed out, and not while new enough to wait before posting (`slow_down`). An edit counts towards neither the message rate nor slow mode and is never an anti-spam strike; the per-session request budget is its only rate limit. Replaces the text and the mention metadata (an old plain message's `body` goes). A poll can't be edited (`invalid`) |
| `text.delete` | `messageId` | | The author, or `text.manage` in its channel |
| `read.mark` | `channelId`, `messageId` | | Anyone who can view it; `messageId` must be a message of that channel (`not_found`). Moves your read marker there (never backwards), counts your mentions after it again, and sends `read` to all your connections |
| `message.pin` / `message.unpin` | `messageId` | | `text.manage` in its channel. At most 50 pins a channel (`full`). Sends `message.updated` and `pins`. Deleting a message unpins it |
| `pins.list` | `channelId` | `messages` (newest pin first) | Anyone who can view it |
| `thread.create` | `channelId`, `name` (up to 100), `messageId?` | `thread` | `thread.create` and `text.send` in the channel, not while timed out. Counts towards the message rate as a message does (`slow_down` with `retryAfter`, an anti-spam strike when refused), but neither waits for nor starts the channel's slow mode: the thread's messages share their channel's slow mode. `channelId` is a text or voice channel; `messageId` a message in it with no thread yet (`invalid` otherwise). Sends `thread`, and `message.updated` for the origin |
| `thread.update` | `threadId`, any of `name`, `archived`, `locked` | `thread` | Whoever started it may rename and archive or unarchive it (not when locked); `text.manage` may do anything, and only it locks. Threads archive by themselves after 7 days without a message |
| `poll.create` | `channelId`, `question` (1 to 300 characters), `answers` (2 to 10, each 1 to 55 characters), `multi` (boolean: more than one answer may be chosen), `hours` (1, 4, 8, 24, 72, 168 or 336) | `message` | `text.send` and `poll.create` in the channel, under the same rules as `text.send` (not while timed out, slow mode, the message rate, locked threads; posting unarchives an archived thread). Text is trimmed; lengths count UTF-16 units. Sends `message` |
| `poll.vote` | `messageId`, `answers` (answer indexes from 0) | `message` | Anyone who can view the channel, not while timed out, and not in a locked thread (`forbidden`, unless they have `text.manage`). Replaces your votes on that poll; `[]` takes your vote back. Refused (`invalid`) for an index out of range, the same index twice, more than one on a poll without `multi`, a message that is not a poll ("That message is not a poll.") or a poll that has ended ("This poll has ended."). Paced with reactions (20 per 10 seconds per device). Sends `message.updated` |
| `poll.end` | `messageId` | `message` | The poll's author, or `text.manage` in its channel. Ends it now; ending an ended poll changes nothing. Sends `message.updated` |
| `threads.list` | `channelId`, `archived?` | `threads` | Anyone who can view it. Open threads, or with `archived: true` the archived ones; most recently active first |
| `key.redeem` | `key` | | Anyone; gives the Admin role once |
| `channel.create` | `name`, `kind?` (`"voice"`, the default, or `"text"`), `topic?`, `bitrate?`, `screenshare?`, `slowmode?`, `categoryId?`, `description?`, `userLimit?`, `audioMode?`, `password?` | `channel` | `channel.manage`. A non-zero `userLimit` on a text channel is `invalid`, as is one on a voice channel that would become the default (a server without one makes its first voice channel the default); a `categoryId` that is not a category is `not_found`. `password` is as for `channel.update`, and is refused the same way on a channel that would become the default |
| `channel.update` | `channelId`, any of `name`, `topic`, `bitrate`, `screenshare`, `isDefault: true`, `slowmode` (seconds, 0 to 21600), `categoryId` (null for none), `description` (up to 2000 characters, line breaks kept, trimmed), `userLimit` (a whole number, 0 to 99), `audioMode`, `password` (a string of up to 128 characters, counted in UTF-16 units; `null` or `""` removes it; leaving it out changes nothing) | `channel` | `channel.manage`; a different `kind` is refused (`invalid`), as is `isDefault` or a non-zero `userLimit` on a text channel, and any thread (use `thread.update`). The default channel can't have a user limit: a non-zero `userLimit` on it is `invalid` ("The default channel can't have a user limit."), and so is `isDefault: true` on a channel with one unless the same request sets `userLimit: 0`. A `categoryId` that is not a category is `not_found`. Lowering `userLimit` below how many are in the channel removes nobody; it only refuses new joins until there is room. A password only goes on a voice channel ("Text channels can't have a password.") that is not the default, and `isDefault: true` on a channel with one is refused unless the same request removes it; all `invalid`. Adding or changing a password removes nobody already inside |
| `channel.delete` | `channelId` | | `channel.manage`, which deletes its threads too; a thread also with `text.manage` in its channel (sends `thread.deleted`) |
| `channel.reorder` | `ids` | | `channel.manage` |
| `category.create` | `name`, `icon` | `category` | `channel.manage`. It goes last. More than 50 is `full`; a name out of range or an icon not in the list is `invalid`. Sends `categories` to those with `channel.manage` (an empty category holds no channel anyone else can see) |
| `category.update` | `categoryId`, any of `name`, `icon` | `category` | `channel.manage`. A name out of range or an icon not in the list is `invalid`; an unknown `categoryId` is `not_found`. Sends `categories` to those who can see it |
| `category.delete` | `categoryId` | | `channel.manage`. An unknown `categoryId` is `not_found`. Its channels stay, with `categoryId` null. Sends `channels` (to those who can see one of its channels), then `categories` |
| `channel.permissions` | `channelId`, `target` (`"everyone"` or a role id), `allow`, `deny` (channel keys; both empty removes the override) | | `channel.manage`. Not on threads. A key in both lists, a server key, or a list longer than there are channel keys is `invalid`; an unknown target `not_found`. Sends `overrides` |
| `role.create` | `name` (up to 32), `colour?`, `permissions?`, `mentionable?`, `hoist?` | `role` | `role.manage` and a role of your own; it goes in just above everyone |
| `role.update` | `roleId`, any of `name`, `colour`, `permissions`, `mentionable`, `hoist` | `role` | `role.manage` + rank. everyone can't be renamed; Admin's permissions can't change |
| `role.delete` | `roleId` | | `role.manage` + rank; not everyone or Admin. Its holders lose it and its overrides go |
| `role.reorder` | `roleIds` (every role except everyone and Admin, bottom to top) | | `role.manage` + rank: roles at or above your highest must stay where they are |
| `member.roles` | `userId`, `roleIds` (the full set; not `everyone`) | | `role.manage` + rank: the person must be below you, and every role given or taken below your highest |
| `member.admin` | `userId`, `admin` | | A shortcut for adding or removing the Admin role through `member.roles` (so only Admins, and the panel) |
| `member.poke` | `userId`, `sealed?` | | `member.poke`; no rank rule. The person must be connected (`not_found`), not you (`invalid`), and you not timed out (`timed_out`). At most 5 pokes in 30 seconds (`slow_down` with `retryAfter`). `sealed` is checked outside only: addressed from you to them, sealed by a device of yours, `sentAt` within 5 minutes, wrapped only for their devices, at most 32 KB (`invalid`, `too_large`) |
| `member.kick` | `userId`, `reason?` | | `member.kick` + rank |
| `member.leave` | | | Anyone, for themselves. Leaves voice, removes all their roles and registered devices (new text keys are no longer wrapped for them; text epochs they could read are rotated), takes them out of `member.list` (everyone gets `member.forgotten`) and writes an audit entry. After the reply, every connection of theirs gets `left` and closes. Bans, time-outs, messages and files stay. Signing in again makes them a member with no roles, listed again (`member.known`); older encrypted history is readable only once someone online shares keys. Allowed even for the last person with the Admin role: the panel can still administer the server |
| `member.move` | `userId`, `channelId` (null to remove from voice) | | `member.move` + rank; refused (`invalid`) into a text channel, and (`forbidden`) into one the person can't view or join. A user limit and a channel password don't apply, as in TeamSpeak |
| `member.mute` | `userId`, `muted` | | `member.mute` + rank |
| `member.timeout` | `userId`, `minutes` (0 to 10080; 0 lifts it) | | `member.mute` + rank. Sends `me` to them and `presence` |
| `member.ban` / `member.unban` | `userId`, `reason?` | | `member.ban` (+ rank for a ban). Sends `bans` |
| `bans.list` | | `bans` | `member.ban` |
| `member.info` | `userId` | `info` | Anyone |
| `member.list` | `after?` (a user id) | `members`, `more` | Anyone connected, whatever their roles: the server's whole roster is visible to every member, by design (the app's user list shows everyone the server knows). Everyone the server knows (who has ever signed in), banned people and people who left with `member.leave` (until they sign in again) left out, by `userId`, at most 1000 a reply: while `more` is true, ask again with `after` set to the last `userId` you got. Each is `{ userId, name, roleIds, lastSeen }`: `roleIds` their roles, not counting everyone, as in `presence`; `lastSeen` when their last connection closed (a hang-up, a dropped connection, a kick, a ban or the server shutting down; not while another of their connections is still open), in ms, or null if that has never happened. There is no presence here: who is online is `presence`. `member.known`, `member.refresh` and `member.forgotten` keep the list current. Not counted as activity |
| `activity` | | | Anyone; sent while the person talks, so they do not read as idle |
| `stats.report` | `bytesSent`, `bytesReceived`, `rateSent`, `rateReceived`, `lossSent`, `lossReceived`, `voiceBitrate` | | Anyone; the app's own media figures, every second while in a channel |
| `files.list` | `channelId` | `files` (newest first), `limit` | Anyone who can view it |
| `file.delete` | `fileId` | | The uploader, or `text.manage` in its channel |
| `device.register` | `bundle`, `proof` | | Anyone, for their own account; see End-to-end encryption. When the server is too busy to take it, `busy` with `retryAfter` (seconds): the connection stays open, and it can be sent again before the 30 seconds to register run out |
| `device.remove` | `deviceId` | | Your own devices other than the one this connection uses; anyone's that is not connected with `member.ban`. See End-to-end encryption |
| `e2ee.commit` | `commit` | `created`, `stored` | Anyone, from their own device |
| `e2ee.keys` | `channelId` | `latest`, `epochs` | Anyone with a registered device |

**Admin rate limit.** `channel.create`, `channel.update`, `channel.delete`, `channel.reorder`, `channel.permissions` and the `category.*` requests share one budget per person: 10 at once, refilling one a second. Past it they are refused with `slow_down` and `retryAfter` (ms), before anything else is checked. The web panel is not limited.

**Names.** Channel, thread, category and role names lose control characters (tab, line breaks, DEL and U+0080 to U+009F included) and invisible characters (U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF; a zero-width joiner inside an emoji sequence stays) before they are trimmed and their length checked. Topics lose the same invisible characters. Descriptions keep line breaks.

Error codes: `forbidden`, `not_found`, `invalid`, `invalid_key`, `slow_down`, `slow_mode`, `timed_out`, `too_many_devices`, `too_large`, `full`, `files_off`, `signed_out`, `stale`, `unknown_op`, `busy`, `unavailable`, `password_required`, `wrong_password`. `unavailable` means the server could not save the change; nothing was done and the request can be sent again. `password_required` and `wrong_password` are a voice channel's password on `channel.join`. `full` means something has reached its limit: the server (on `POST /api/session`), a voice channel (on `channel.join`), or a count such as pins, reactions, devices, categories or file storage.

`info` is `{ id, username, admin, channelId, connectedMs, idleMs, ping, stats, devices }` (`connectedMs` since their first connection, `idleMs` since the last activity on any of them, the rest from the device in voice, else the most recently active). `ping` is the server's measured round trip to that app in milliseconds (null until measured). `idleMs` is the time since the person last did anything or spoke. `stats` is what that person's app last sent in `stats.report` plus `at`, or null when they are not in a channel: rates are bytes a second, losses are percentages, and none of it is measured by the server.

### Roles and permissions

Server keys: `channel.manage`, `member.poke`, `member.kick`, `member.move`, `member.mute` (also time-outs), `member.ban`, `role.manage`, `server.manage`. Channel keys: `channel.view`, `voice.connect`, `voice.speak`, `voice.screenshare`, `text.send`, `text.attach`, `text.react`, `text.mentionEveryone`, `text.manage`, `text.bypassSlowmode`, `thread.create`, `poll.create`, `watch.start`. `*` is every permission.

Two roles are built in: **everyone** (id `everyone`, position 0, held by everybody, can't be deleted or given; by default `member.poke channel.view voice.connect voice.speak voice.screenshare text.send text.attach text.react thread.create poll.create watch.start`; servers from before pokes gain `member.poke` once, servers from before polls `poll.create`, and servers from before watch together `watch.start`) and **Admin** (id `admin`, `*`, always the top, can't be deleted). Server permissions are the union of everyone's and your roles'. In a channel: start from them (`*` means everything); apply the everyone override (remove `deny`, add `allow`); then all your roles' overrides together (remove the union of their `deny`, add the union of their `allow`). Threads use their channel's.

**Rank.** You can only create, edit, give, take or reorder roles below your highest role, and only grant permissions you hold. Nobody can kick, ban, mute, move, time out or change the roles of someone whose highest role is at or above their own. Admins (and the panel) are exempt.

**Voice.** The relay checks microphone and sharing permissions separately for every datagram. The hub updates grants on role, channel and mute changes. When a voice roster changes, someone who stays in the channel keeps the previous generation's grant (and gets no revocation) until the next generation is confirmed, for at most 20 seconds; then a `voice.grant` for the new `room` replaces it. An app may keep sending and playing the previous generation until that grant arrives. Someone who leaves gets a `voice.grant` with epoch 0 and `expired` naming the held generation, then one naming the generation being negotiated (docs/native-communications.md).

Servers from before roles keep their admins in Admin; permission names they stored (`role.grant`, `message.moderate`, `file.manage`) read as `role.manage`, `text.manage` and `text.manage`.

### Mentions

`text.send` and `text.edit` take `mentions: { users: number[], roles: string[], everyone: boolean, here: boolean }` beside the sealed text (docs/e2ee.md, version 2 messages, carry the same object inside the signed plaintext). At most 20 users and 5 roles (`invalid`), and at most the server's mentions-per-message limit for users and roles together (`invalid`, and it counts towards the automatic time-out); roles must exist (`invalid`). `everyone`, `here` and roles that are not `mentionable` need `text.mentionEveryone` in the channel (`forbidden`).

A message mentions someone who can view the channel (not its author) when their id is in `users`, they hold a listed role, `everyone` is set, or `here` is set and they are connected. Each such person's mention count for that channel goes up by one (`read` event) unless the message is at or before their read marker. An edit counts people it newly mentions; nobody is ever counted twice for one message. Deleting a message takes it off the counts it was on.

### Slow mode and anti-spam

A channel's `slowmode` (and its threads') refuses a message sooner than that many seconds after your last one there with `slow_mode` and `retryAfter`; `text.bypassSlowmode` ignores it. A channel and its threads count as one place: a message in any of them starts the wait for all. Starting a thread is not a message here: it neither waits nor starts the wait. Server-wide, set in the panel: messages per 10 seconds per person (default 8), mentions per message (default 10), attachments per minute (default 10), and how many minutes someone new waits before posting (default 0; people with any role don't wait). New threads count towards the message rate; edits don't. Going over the message or attachment rate refuses with `slow_down` and `retryAfter`; three such refusals inside a minute time the person out of text for 5 minutes (not Admins). A timed-out person can read and be in voice, but posting, editing, reacting, uploading and starting threads are refused with `timed_out` (`timeoutUntil`, `retryAfter`), and their typing is not passed on.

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
| `GET /api/category-icons/{id}` | Sends a category's custom icon the same way, only of a category you are told of (otherwise `not_found`). Take the path, with its `?v=`, from the category's `image` |

All four authenticate with `Authorization: Bearer <token>` or `?token=`.

The largest image, video and sound are set in the panel (**Chat uploads**) and count towards the file storage limit. An attachment can be sent once, by its uploader, in the channel it was uploaded to; one never sent is removed after an hour. Deleting a message or channel deletes its attachments.

**Custom emoji** are added and removed in the panel. Removing one also removes every reaction made with it; the most recent 100 messages that had one are sent to their viewers as `message.updated` (older ones read right whenever history is next loaded). Each has a shortcut name of 2 to 32 lowercase letters, numbers and underscores, typed in messages as `:name:`; the server stores the text and apps draw the picture. Images are PNG, GIF, WebP or JPEG, up to 256 KB. **Category icons** follow the same rules.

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
| `device.register` | `bundle`, `proof` | Checks the shape and the self-signature (`invalid`), that `userId` is yours and the `deviceId` is not someone else's (`forbidden`), and at most 10 devices a person (`full`; re-registering a known device is fine). Another connection of the same device is replaced (`replaced`, 4001); a sixth device connected at once is refused (`too_many_devices`, see Several devices). Stores it, ties this connection to it, and broadcasts `devices`. Replies `{}` |
| `device.remove` | `deviceId` | Removes a device: one of yours that is not the one this connection registered, or with `member.ban` anyone's (audited). A device in use by a connection is refused (`invalid`), an unknown one is `not_found`, someone else's without the permission `forbidden`. Deletes its bundle and every wrap addressed to it, broadcasts `devices`, and asks for a text rekey of every channel that has a text epoch (as after a ban). Devices whose `last_seen` (updated on every `device.register`, and daily for connected ones) is more than 90 days old are removed the same way at startup and once a day. Replies `{}` |
| `devices` event, `hello.devices` | `devices: [bundle]` | Every registered device of everyone not banned. Sent again on every register, removal, ban and unban |
| `history` event, `hello.history` | `history: bundle \| null` | The server's history device (`userId` 0), when the operator has turned it on |
| `e2ee.commit` | `commit` | You must be able to view the channel (`not_found`). The sender must be one of your registered devices (`invalid`) and its signature must verify (`invalid`). **Text** (a channel or a thread): every recipient must be a registered device of someone not banned who can view the channel, or the history device (`invalid`); wraps for the devices of someone kicked and not yet reconnected are dropped (not stored or delivered, and left out of `stored`). `epoch` = latest + 1 makes a new epoch; an existing epoch with `share: true` on the commit (unsigned) is a share and only stores wraps for devices without one; anything else is `stale`. **Voice**: the channel must be a voice channel you are in; `epoch` must be the channel's current + 1 and, while the server has asked a device (`e2ee.rekey`), only that device may commit (`stale` otherwise); every recipient must be the device of someone in the channel. Voice commits are only kept in memory. Replies `{ created, stored }`: whether this commit made the epoch, and the device ids that got a wrap from it. **A commit for an existing epoch without `share: true` is a new epoch that lost a race: nothing of it is stored or delivered, and it replies `created: false`**: the app must then drop its own secret and use the epoch it receives |
| `e2ee.commit` event | `commit` | A delivered commit, to each recipient device's connection |
| `e2ee.keys` | `channelId` | Needs a registered device and `channel.view`. Replies `{ latest, epochs: [delivered commit] }` with every text epoch of the channel this device holds a wrap for (latest is 0 before the first). For epochs it lacks: the history device, if there is one and holds them, shares them at once (each as an `e2ee.commit` event signed by the history device, and also in this reply); for the rest, online devices that hold them (of people who can still view the channel) get `e2ee.need`, at most every 30 seconds per channel and device |
| `e2ee.need` event | `channelId`, `device`, `epochs` | Please share these epochs (the ones you hold) with `device`. `device` may be the history device |
| `e2ee.rekey` event | `scope`, `channelId`, `epoch`, `devices` | Request a new text archive epoch. |

## Voice

The [native protocol](native-communications.md) defines device proof, roster changes, live text and encrypted media.
