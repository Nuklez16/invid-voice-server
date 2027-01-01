# End-to-end encryption

Protocol 2 retains the device identities, signatures, key wraps, files and text archive described below. The v1 voice protocol is historical. [Native communications](native-communications.md) supersedes its media sections and defines the live text group and archive envelope.

Voice, text and attachments are encrypted end to end by the apps. The server relays and stores ciphertext and the public keys and wrapped keys needed to read it; it holds a key that decrypts content in two cases only, both set out under Trust model: text channels that have a webhook, and text history while the operator has the history device on. There is no unencrypted mode: an app that cannot encrypt does not send.

Invid E2EE v1 supplies durable archive and file keys. Protocol 2 uses MLS for live groups and SFrame for media.

| | |
| --- | --- |
| Content cipher | AES-256-GCM (WebCrypto), 96-bit random IV |
| Key exchange | Hybrid: X25519 and ML-KEM-768, both secrets fed to HKDF-SHA-384 |
| Key derivation | HKDF-SHA-384 |
| Signatures | Ed25519, one key per device |
| Libraries | WebCrypto for AES-GCM, HKDF, SHA; `@noble/curves` (X25519, Ed25519) and `@noble/post-quantum` (ML-KEM-768) |

## Trust model

Who can join a server is decided by the server: its password, if it has one, and its bans. Encryption devices are trusted on first use. A new device for anyone, yourself included, joins voice and text groups straight away, with a "security keys changed" notice; people who want certainty compare security codes. There is no step where someone approves a new device. That is a deliberate choice, to keep joining and adding a computer easy; the cost is that a server that adds a device for someone is only caught by comparing codes. The server enforces the rest: it refuses a changed key for a registered device, a device registered for someone else, and devices of banned people.

The server's operator can read text in two cases, and apps say so in the channel header:

- **A channel that has a webhook.** What a webhook posts reaches the server as plain text, and the server seals it with the channel's own text key, so it has to hold that key. From the epoch that was newest when it was first given one, the server can therefore read everything said in that channel, people's messages and files included, and not only what the webhook posted. Epochs from before that, the channel's threads (they have keys of their own) and channels without a webhook stay closed to it. The server keeps only the newest of these keys, but could have copied the others. When the last webhook leaves the channel, deleted or moved, the server deletes its keys and asks for a new epoch without it; what was sent under the epochs it held could have been read. The **webhook device** that holds these keys only ever receives them: it never signs a commit, so it can't bring in an epoch or a recipient.
- **History for newcomers**, when the operator turned it on (below).

## Encoding

Binary values in JSON are base64url without padding (`b64`). `bytes(text)` is UTF-8. `‖` is concatenation. Labels are ASCII; numbers in labels are plain decimal. JSON arrays used as signed input are serialised with `JSON.stringify` exactly as written (no spaces), so both sides produce identical bytes. Device ids are sorted by plain code-unit order of their b64 strings.

HKDF-SHA-384 is RFC 5869 built on HMAC-SHA-384 (an empty salt means 48 zero bytes). Implementations must not rely on a platform HKDF that limits `info` to 1024 bytes, because the wrap step's `info` is about 1.2 KB.

## Devices

Each app install has a **device**: a random 16-byte `deviceId` and three key pairs (X25519, ML-KEM-768, Ed25519), created once and kept on that computer (see Local storage). A person may have several devices (multi-device), up to five connected at once; each is a separate recipient of keys, and voice keys go to the one device a person is in voice on.

A **device bundle**:

```json
{ "v": 1, "userId": 12, "deviceId": "b64", "x25519": "b64(32)", "mlkem": "b64(1184)", "ed25519": "b64(32)", "createdAt": 1765500000000, "sig": "b64(64)" }
```

`sig` = Ed25519(device key, `bytes("invid-e2ee-device-v1\n") ‖ bytes(JSON.stringify([v, userId, deviceId, x25519, mlkem, ed25519, createdAt]))`).

Apps check every bundle's signature, and **pin** each person's devices the first time they see them (trust on first use). A new or changed device for someone already pinned is shown in the server log and in that person's Client info, where both people can compare a **security code**: the first 30 bytes of SHA-384 over that person's device public keys (sorted by `deviceId`, each `ed25519 ‖ x25519 ‖ mlkem`), shown as 12 groups of 5 digits (each group: 20 bits as a number mod 100000). Binding devices to Invid accounts with a signature from Invid.au is planned; until then the server could add a device for someone, which the pinning and security codes reveal.

The native server rejects changes to any of the three registered public keys for a device ID. Desktop keeps original pins and stores explicit security code confirmations per local account and server. A changed verified set requires renewed comparison. An invalid signature from a known device fails closed. An unavailable historical key can leave a readable archive with an unverified sender warning. Only authenticated live text can trigger message notifications.

## Epochs and keys

Keys belong to a **scope** and a channel: `text` (one per channel, for messages, attachments and channel files) or `voice` (one per voice channel, for its media). Each scope has numbered **epochs**, starting at 1. An epoch has a random 32-byte **epoch secret**, from which the keys are derived:

`key(purpose) = HKDF-SHA-384(ikm = secret, salt = empty, info = bytes("invid-e2ee-v1 " + purpose + "\0" + channelId + "\0" + epoch), length = 32)`

| Purpose | Scope | Used for |
| --- | --- | --- |
| `voice` | legacy voice | Retired in protocol 2 |
| `text` | text | Message bodies and their attachment keys |
| `files` | text | Channel file names and file keys |

Attachments and channel files each have their own random 256-bit key, carried inside the encrypted message or file record, so every file has an independent key.

## Wrapping a secret for a device

To give a secret `s` (32 bytes) to device `R`, the sender:

1. Makes an ephemeral X25519 pair `e`; `ss1 = X25519(e.private, R.x25519)`.
2. `(kem, ss2) = ML-KEM-768.encapsulate(R.mlkem)` (`kem` is 1088 bytes).
3. `ctx = bytes("invid-e2ee-wrap-v1\0" + JSON.stringify([scope, channelId, epoch, senderDeviceId, R.deviceId])) ‖ e.public ‖ kem`
4. `k = HKDF-SHA-384(ikm = ss1 ‖ ss2, salt = empty, info = ctx, length = 32)`
5. `ct = AES-256-GCM(k, iv = random 12, plaintext = s, aad = ctx)`

A **wrap** is `{ "device": R.deviceId, "eph": b64(e.public), "kem": b64(kem), "iv": b64, "ct": b64 }`. Both secrets must be broken to recover `s`.

## Commits

A **commit** starts a new epoch, or adds wraps to an existing one (a **share**):

```json
{ "scope": "text", "channelId": "ch_x", "epoch": 4, "sender": "deviceId", "createdAt": 1765500000000,
  "pairs": [["deviceId", "b64(sha256)"], ...], "wraps": [ ... ], "sig": "b64" }
```

`pairs` is `[[device, b64(SHA-256(eph ‖ kem ‖ iv ‖ ct))], ...]` for every wrap, sorted by `device`, and `sig` = Ed25519(sender, `bytes("invid-e2ee-commit-v1\n") ‖ bytes(JSON.stringify([scope, channelId, epoch, sender, createdAt, pairs]))`). The sender includes `pairs`; the server checks every wrap against it and keeps it, and passes it on when it delivers a commit trimmed to one recipient's wrap, so each recipient can check the signature and that its wrap is the one that was signed.

Apps accept a commit only if the signature verifies against a pinned device of someone currently on the server (or the server's history device, below), and their own wrap decrypts. The server also checks the signature, as a sanity check, and the ordering.

### Rules

- **Text.** A new epoch is made when someone is banned or kicked or a device is removed, and for one channel when who can view it changes (a role, a channel override or a role being deleted) (the server asks with `e2ee.rekey`), and by a sender whose current epoch is older than 24 hours (rotation). The new secret is wrapped for every registered device of everyone not banned who can view the channel (`channel.view`), plus the history device, plus the webhook device in a channel that has a webhook. Older epochs stay readable: history persists.
- **Threads.** A thread has its own text epochs, with the thread's id as `channelId`, and the same recipients as its channel, except the webhook device, which gets no thread's key.
- **Kicked people.** A kick's rekey leaves out the kicked person's devices, and until they reconnect the server keeps no new wraps for them (it drops any a commit carries). Once back, they ask with `e2ee.keys` and members share what they missed, as for newcomers.
- **Leaving the server.** `member.leave` removes all of the leaver's devices as below (their wraps go and every channel with a text epoch is rekeyed without them), along with their roles. If they come back they register a new device and, like any newcomer, read older history only once a member shares keys.
- **Removed devices.** A person may remove their own devices other than the one in use, and an admin (`member.ban`) any device that is not connected; the server also removes devices unseen for 90 days. A removed device's bundle and wraps are deleted and every channel with a text epoch is rekeyed, so it gets no later keys. It can register again later as a fresh device.
- **Unresponsive devices.** A device asked with `e2ee.rekey` that is still connected but has not committed the epoch within 10 seconds (voice) or 30 seconds (text) is passed over: the server asks the next candidate, and after every one has been tried, starts over. A late commit from a device passed over is still taken for text (the first commit of an epoch wins) and refused as `stale` for voice.
- **Newcomers to text.** A device with no wrap for some epochs asks with `e2ee.keys`; the server sends `e2ee.need` to online devices holding those epochs, and the first to answer shares them (commit with the same `epoch`, one wrap). Until then the app shows "Waiting for a member to share the keys".
- **First message.** A channel with no text epoch gets epoch 1 from whoever sends first.
- **Voice.** The hub refuses v1 voice commits. A new MLS group replaces the prior group on membership changes.

## Messages

A message's text is sent **sealed**:

```json
"sealed": { "epoch": 4, "device": "deviceId", "iv": "b64", "ct": "b64" }
```

`ct` = AES-256-GCM(`key(text)`, iv, plaintext, aad = `bytes("invid-e2ee-msg-v1\0" + channelId + "\0" + epoch + "\0" + authorUserId + "\0" + device)`), plaintext being:

```json
{ "v": 1, "uid": "b64(16)", "body": "text", "sentAt": 1765500000000,
  "attachments": [{ "id": "att id", "key": "b64(32)", "iv": "b64", "name": "clip.mp4", "type": "video/mp4", "kind": "video", "size": 123 }],
  "sig": "b64" }
```

`sig` = Ed25519(device, `bytes("invid-e2ee-msg-sig-v1\0" + channelId + "\0" + epoch + "\0" + authorUserId + "\0" + uid + "\0") ‖ SHA-256(bytes(JSON.stringify([body, attachments, sentAt])))`), so the sending device is authenticated, not just membership.

**Version 2: mentions.** A message that mentions people, roles, `@everyone` or `@here` is sent with `v: 2` and a `mentions` field in the plaintext, `{ "users": [12, 40], "roles": ["role_x"], "everyone": false, "here": false }`, and its signature covers it: `SHA-256(bytes(JSON.stringify([body, attachments, sentAt, mentions])))` in place of the three-element array above (the label and the rest are unchanged). The app sends the same `mentions` object beside the sealed message in `text.send` / `text.edit`, because the server needs it to count mentions and check who may mention whom, and cannot read the plaintext. Receivers open the message, check the signature, and notify only when the plaintext's `mentions` equals the metadata the server passed on (`message.mentions`) and names them; a mismatch is shown as a normal message without a notification. Version 1 messages (no `mentions`) keep the three-element signature input and never notify. Apps accept both versions.

**Replay protection:** the AAD binds a message to its channel, epoch, author and device; apps also hide any message whose `uid` was already seen under a different message id. An edit keeps its `uid` and is accepted only for the same message id.

A message a webhook posted has a `sealed` of its own, version 3: see Webhook messages.

The server stores `sealed` and an empty `body`. A reply carries the original's `sealed` in `replyTo` so the app can show the quote. Reactions (emoji), typing, presence, sizes and times are metadata the server sees.

Messages sent before encryption existed keep their plain `body` and are labelled as not encrypted. New plain messages are refused.

## Webhook messages

A webhook (feature `webhook`) is posted to by a program outside, in plain text. The server seals the post like this. `native/control/tests/webhook-v3.json` is one such message with every input and every step between; an implementation should reproduce its `sealed` from its inputs, byte for byte, and open it.

### The webhook device

The server holds one **webhook device**: a bundle like any other (Devices), signed by itself, whose `userId` is 9007199254740991 (2^53 - 1). That number is nobody's: a voice pass can't name an id from 2^52 up, webhooks are numbered from 2^52 and stop before it, and the history device is 0. It is made with the server's first webhook and kept for the server's life, with or without webhooks, because apps check old webhook messages by it: it is never rotated, and nobody can register, replace or remove it. It is not in `devices`. Its private keys are in the server's database, as the history device's are.

The `webhooks` event brings its bundle and the ids of the channels that have a webhook, only those the person told can view. Apps check the bundle's signature and its `userId`, pin it for the server the first time they see it, and warn if it ever changes.

- Apps wrap every new text epoch of a listed channel for it, and of no other channel or thread; the server refuses a commit that does.
- They answer `e2ee.need` for it, for a listed channel. The server asks for the newest epoch only, and keeps no older one it is sent.
- They never accept it as the sender of a commit or a share. The server never sends one.
- An app that does this says so by declaring `webhook` in `client.caps`. For a listed channel, the server asks such an app first when an epoch is due (`e2ee.rekey`); one that knows nothing of the device leaves it out of the epochs it makes, and the server then asks for the key. Only apps that declared `webhook` get `e2ee.need` for the device, and one at a time: the next is asked if the key hasn't come after 5 seconds, there are at least 5 seconds between two requests for a channel, and once every app has been asked, 30 seconds pass before it starts over.

**One key a channel.** The server seals with the newest epoch only, so when a wrap for a newer one is stored it deletes the older ones it held for that channel.

**Wrong keys.** Whoever answers first could wrap a made-up secret, and then nobody else could read what webhooks post. So the server tries a secret on what people wrote under that epoch: the newest two messages of each person among the channel's newest 500. But it stores messages without being able to tell whether they open, so anyone could also write one that no key opens to make a good key look bad. The rule is:

- The messages of whoever gave the secret don't count: they could be sealed with the same made-up secret. When someone offers another secret than the one held, theirs don't count against the held one either.
- A secret that opens one of the messages that count is **right**.
- One that opens none of them is **wrong** if they include one by the person who made the epoch, or are by two people or more. The maker of an epoch made its key, and could spoil it for everyone in other ways.
- Anything else shows nothing: nobody else wrote, or only one person who didn't make the epoch. A message in a version the server doesn't know, or a damaged one, never counts.

**Bots** aren't more people: whoever made one can have it write. Where a bot has a part in it:

- A bot's messages don't count, but for those of a bot that made the epoch, and these can only show a secret to be wrong.
- A secret that a bot gave is right only if it opens messages of two people.
- A bot's secret never takes the place of one that is held. While neither is shown to be right, a person's takes the place of a bot's. A person who gives the same secret counts as who gave it from then on.
- Bots are asked for keys (`e2ee.rekey`, and `e2ee.need` for the webhook device) after everyone else who is connected.

A wrong secret is refused, or dropped if it was held, and another app is asked. A held secret gives way to another only if it is wrong itself, or if the other is right and it isn't. So while nobody else has written, the first wrap stays, and when someone gives a different secret, the audit log records it. It records who gave each key that was stored, too.

What this leaves:

- A made-up key stays while only one other person, who didn't make the epoch, has written, until someone offers one that opens their message, a second person writes, or a newer epoch comes. One that a bot gave also makes way for a person's. The server only asks for another key once it dropped the one it held.
- The maker of an epoch alone, or two accounts together, can have a good key dropped or refused by writing what it doesn't open, as long as nobody has written what it does open. Two accounts together can also put one of their own in its place.
- Someone who is the only one to have written in the channel can give any key.

**Rotation.** People's apps make a new epoch when they write under one older than 24 hours, but where only webhooks post, nobody writes. So when a webhook posts and the channel's newest epoch is over 24 hours old, the server asks for a new one (`e2ee.rekey`), at most once an hour for a channel. The epoch owed when the last webhook leaves a channel is remembered through a restart until it is made.

The server seals with the newest epoch the device holds. While a newer one is on its way that is an older one, so someone who lost access since, and still has the older key, could open what webhooks post until the newer key arrives, if they also got hold of the ciphertext. The server does not send it to them.

### Sealed

```json
"sealed": { "v": 3, "epoch": 4, "device": "webhook deviceId", "iv": "b64(12)", "ct": "b64" }
```

This is the archive layer alone: there is no `generation` and no `mls`, because the server is in no MLS group. `ct` = AES-256-GCM(`key(text)` of that channel and epoch, iv = random 12, plaintext, aad = `bytes(JSON.stringify(["invid-webhook-v1", channelId, epoch, authorId, device]))`), with the 16-byte tag at its end. `authorId` is the webhook's id, the message's `author.id`, and like `epoch` it is a number. `ct` is at most 12,288 bytes, tag included, so the plaintext is at most 12,272 bytes of UTF-8.

The plaintext is compact JSON, its fields in this order:

```json
{ "v": 3, "uid": "b64(16)", "body": "text", "sentAt": 1765500000000,
  "webhook": { "name": "CI", "avatar": "picture id" },
  "embeds": [{ "title": "Build passed", "color": 3066993 }],
  "pictures": [{ "id": "picture id", "key": "b64(32)", "iv": "b64(12)", "type": "image/png", "size": 5120 }],
  "sig": "b64(64)" }
```

- `body` is Discord's `content`, and may be empty when there are embeds.
- `webhook.name` is the name this one message goes under (Discord's `username`), or null for the webhook's own, which is `author.username`. `webhook.avatar` is the `id` of one of `pictures`, or null.
- `embeds` are Discord's embed objects, `[]` for none. Numbers in them are whole and from -(2^53 - 1) to 2^53 - 1, member names are one or more of `A-Z a-z 0-9 _` and never digits alone (JavaScript would order those by value), and they nest at most 8 deep, counting `embeds` itself as 0. Nothing else is sealed. From a post the server keeps only the members Discord documents and the app shows (docs/protocol.md, Posting to a webhook).
- `pictures` are those the server fetched for this message, `[]` for none (see Pictures below). Each is stored encrypted like an attachment, with AES-256-GCM over the whole file under its own `key` and `iv`; `size` is its size before that. Inside an embed a picture is named by its `id`: `picture` beside `url` in `image` and `thumbnail`, and `icon_picture` beside `icon_url` in `author` and `footer`. Apps never load a `url` or `icon_url` themselves; a picture without an `id` here is not shown. The server signs no message whose `webhook.avatar`, `picture` or `icon_picture` names a picture that is not in `pictures`; null is none. `size` is below 2^53.

`sig` = Ed25519(webhook device, `bytes("invid-webhook-sig-v1\0" + channelId + "\0" + epoch + "\0" + authorId + "\0" + uid + "\0") ‖ SHA-256(bytes(fields)))`, where `fields` is the compact JSON of

`[3, body, sentAt, [webhook.name, webhook.avatar], embeds, [[id, key, iv, type, size], ...]]`

with one inner array for each picture, in order. `embeds` is written here, and in the plaintext, with the members of every object sorted by name; arrays keep their order. To check a signature, sort the members again: don't rely on the order a parser gives. Text is escaped as `JSON.stringify` does: `"`, `\` and U+0000 to U+001F only (`\b \f \n \r \t` where there is one, else `\u00xx` in lower case).

### Pictures

A post names pictures by address (`avatar_url`, and those in embeds). Apps never load them, because that would show each reader's network address, and when they read, to whoever chose the picture. The server fetches them instead, once, before it seals the message. **The picture's host sees the server's address and that it asked, and nothing of the readers.** Like the rest of the post the picture reaches the server in the clear, and the server keeps up to 32 MB of recent ones in memory and uses each for up to an hour (none once the operator turns pictures off), so that an avatar that comes with every post is fetched once.

Each is encrypted for each message anew, exactly as an app encrypts an attachment: a fresh random 256-bit key and 12-byte IV, AES-256-GCM over the whole file, no additional data, the tag at the end. The ciphertext is stored as an attachment of the channel and fetched with `GET /api/attachments/{id}`; it is `size` + 16 bytes. The key is only in the sealed message. The `type` is what the picture's first bytes prove, one of `image/png`, `image/jpeg`, `image/gif` and `image/webp`, whatever its host called it. The server does not decode the picture: apps must hold what they decode to a size of their own.

At most 6 different pictures are fetched for a message, of up to 2 MB each. One that can't be had, or whose key no longer fits in the 12,288 bytes, is left out of `pictures`, and nothing names it; its `url` or `icon_url` stays. The message record lists the ids outside the seal too, in its own `pictures` (docs/protocol.md). Apps go by the sealed list, which is signed, and show no picture that is only in the record.

### What apps check

An app shows a version 3 message as a webhook's only if all of this holds, and otherwise as one it can't verify:

1. The message's `author.kind` is `webhook`.
2. `sealed.device` is the pinned webhook device of this server.
3. `ct` opens with the epoch's key and the AAD above, and `v` in the plaintext is 3.
4. `sig` verifies with the webhook device's Ed25519 key.
5. Its `uid` was not already seen under a different message id, as for every message. A version 3 message is never edited, so an edit of one is not accepted.
6. When it arrives live (a `message` event), its channel is one the server lists as having a webhook. The two come on different streams in no fixed order, so look again when the next `webhooks` arrives. A message read from history needs no listing: its webhook may have been deleted since.

The other way round, a message of version 1 or 2, or one with no `kind`, is never taken as a webhook's, and the webhook device never signs one. What the signature says is that the server posted it, not who sent it to the server: whoever has the webhook's token can. A webhook message never notifies as a mention, whatever its text says.

## Bots

A bot (feature `bot`) is an ordinary encrypted member. The program that runs it makes a device of its own, as an app does, keeps the private keys itself and registers only the bundle, with the bot's id as `userId`. It takes wraps, makes and shares epochs, and seals and signs its messages by the same rules as everyone, and apps check them the same way. **The server holds no keys for a bot**, unlike for webhooks, and can't read a channel because a bot is in it.

Whoever runs the bot can read every channel the bot can view, as a person with its roles could. A bot has at most two devices. A leaked token lets someone register another device as the bot, which apps show as they show any new device, and then ask for the keys of what it can view. A new token (`bot.token`) shuts them out; the device they registered stays until it is removed (`device.remove`, or `bot.token` with `removeDevices`), which has the keys remade. `bot.list` shows a bot's devices. Deleting a bot removes its devices and wraps and has the keys of the channels remade without it. As with a ban, it may have kept what it could read until then.

## Slash commands

Asking a bot for something (feature `command`) is an ordinary sealed message in the format above, with nothing new in its envelope. Beside it the app tells the server which bot and which command it is for (`command: { bot, name }` in `text.send`), and the server passes that on with the message. So **the server sees that a message uses a command, which one and of which bot, but not what was chosen for its options**: those are part of the plaintext, for the app and the program that runs the bot to agree on.

The `command` beside a message is the server's word: that the sender may use commands in that channel. It isn't signed by the sender, and a dishonest server could add or change it. So the plaintext says as well which bot and command it is for, and with what arguments, in a record under a signature of the sender's device, and whoever runs the bot acts only when the two agree and the time the sender signed (`sentAt`) is within 5 minutes of its own clock, however the message arrived. The record is read strictly: JSON objects with each field once and no others, and whole numbers in plain digits; anything else is no command. An edit carries neither the record nor its signature, so an edited command is plain text to everyone, whatever `command` the server still has beside it: nothing signed says that a plaintext is an edit, and a server could otherwise serve the correction of an old command as a new one. The same is true of ordinary text, which has no such protection. A device's owner is the server's word when the device is first seen (trust on first use), so a dishonest server could add a device of its own to someone and sign commands with it; a bot is told when a device is new, and refuses other keys for one it knows. Apps from before slash commands, which don't know of the record, show the message's text.

The plaintext of such a message has two more fields after `sig` (and after `preview` and `previewSig`, if it has them): `command: { bot, name, args }`, where `args` is up to 10 of `{ name, type, value }` with `type` one of `string`, `integer`, `boolean`, `user`, `channel` and `role`, and `commandSig` = Ed25519(device, `bytes("invid-e2ee-command-sig-v1\0" + channelId + "\0" + epoch + "\0" + authorId + "\0" + uid + "\0") ‖ SHA-256(bytes(JSON of [sig, command]))`), with `command` hashed as the bytes that stand in the plaintext. The limits and a test vector are in the desktop app's docs/native/slash-commands.md.

## Attachments and channel files

The app encrypts the file with a fresh 256-bit key and 12-byte IV (AES-256-GCM over the whole file) and uploads the ciphertext as `application/octet-stream`, declaring `kind` (`image`, `video`, `audio`) for the server's size limits. The server cannot check what it is and only serves it as a download (`application/octet-stream`, `nosniff`, sandboxing CSP). The app decrypts it into a local `blob:` URL with the type from the sealed message.

Channel files work the same way; their name, type, key and IV travel in a record `{ name, type, key, iv, sig }` sealed with `key(files)` of the channel's current text epoch (`meta: { epoch, device, iv, ct }`, AAD `bytes("invid-e2ee-file-v1\0" + channelId + "\0" + epoch + "\0" + device)`), where `sig` = Ed25519(device, `bytes("invid-e2ee-file-sig-v1\0" + channelId + "\0" + epoch + "\0") ‖ SHA-256(bytes(JSON.stringify([name, type, key, iv])))`).

Server emoji are public server assets and are not encrypted.

## Pokes

A poke's note (1 to 100 characters) is for one person: their devices only, with no epoch. The sender, with device `D`, poking user `to` whose devices (as `devices` lists them) are `R1…Rn`:

1. Makes a fresh 32-byte secret `s` and wraps it for each `Ri` as above, with scope `poke`, `channelId = "poke:" + to`, `epoch = 1`.
2. `outside = bytes("invid-e2ee-poke-v1\0" + JSON.stringify([from, to, D.deviceId, sentAt]))`
3. `sig = Ed25519(D, outside ‖ bytes("\0" + JSON.stringify([text])))`
4. `k = HKDF-SHA-384(ikm = s, salt = empty, info = bytes("invid-e2ee-poke-v1 note"), length = 32)`; `ct = AES-256-GCM(k, iv = random 12, plaintext = bytes(JSON.stringify({ text, sig })), aad = outside)`

The **sealed poke** is `{ v: 1, from, to, device, sentAt, wraps, iv, ct }`. The recipient unwraps its own wrap, decrypts, and shows the note only if `sig` verifies against the pinned bundle of `device`, which must be one of `from`'s. Anything else shows "a note came but couldn't be opened". The server checks only the outside (see `member.poke` in protocol.md). A poke without a note carries no `sealed`; that it happened, who to whom and when are visible to the server, as for every message.

## Whispers

A whisper (feature `voice.whisper`) is live speech to chosen people in voice, whatever channel they are in. It has one speaker and must be ready before the key is pressed, so it uses device wraps and not an MLS group. For whisper `w` (the `id` from `whisper.targets`), the whisperer's device `D`:

1. Makes a fresh 32-byte secret `s`.
2. Wraps it for each target device `Ri` as above, with scope `whisper`, `channelId = "whisper:" + w`, `epoch = n` (1, then one more for each new key of this whisper).
3. Signs a commit exactly as a text commit: `{ scope: "whisper", channelId, epoch, sender: D.deviceId, createdAt, pairs, wraps, sig }`, and sends it with `whisper.open`, which answers with `mediaEpoch`.
4. Media key: `HKDF-SHA-384(ikm = s, salt = empty, info = bytes("invid/2/whisper/media\0") ‖ u64be(sender) ‖ u32be(mediaEpoch), length = 32)`, `sender` being `D`'s media sender number. It is the SFrame base key for that sender, as a voice key is, and seals datagrams of kind 4 (docs/native-communications.md).

A target's app accepts the commit in `whisper.key` only if the signature verifies against a pinned device of `from`, `scope` and `channelId` are this whisper's, and its own wrap opens. Anything else is ignored.

A new key is made when the set of target devices changes (`whisper.changed`), when the whisperer reconnects (as a new whisper), and after 30 minutes. A device that stops being a target gets no later key, and the relay stops sending to it at once, before there is one. The server keeps no whisper commit. It sees who can whisper to whom, and when they do, but not what is said.

Limits: the same key is used until the next one is made, so there is no forward secrecy within that time, and someone who later obtains a target device's long-term wrap keys can open any whisper they captured together with its key messages. Every target holds the same key, so a target working with the relay could pose as the whisperer to another target. Apps remember the whisper keys they have taken only while connected, so a malicious server could replay an old whisper to a device that has reconnected. The independent cryptographic audit, still pending, covers whispers too.

## History for newcomers

Someone who was away reads what they missed without help: every epoch made while they were offline was wrapped for their devices. A **newcomer** (or a new install) has no wraps for older epochs. By default another member's app shares them (`e2ee.need`), so a newcomer waits only if nobody else is online.

An operator can choose, per server, **Let newcomers read history straight away** (web panel, off by default). The server then has a **history device**: a bundle like any other, with `userId` 0, whose private keys the server holds (made when the option is turned on, deleted when it is turned off). `hello.history` and the `history` event carry its bundle, or null. While it exists:

- Apps wrap every new text epoch for it too, and answer `e2ee.need` for it like for anyone, so older epochs reach it.
- When a device asks `e2ee.keys` and lacks epochs the history device holds, the server unwraps them and sends shares signed by the history device.
- Apps accept commits and shares signed by the history device, and show "History on this server can be read by its operator" in the channel header. The server's operator could read text history (not voice); everything is still encrypted in transit and on disk.

Turning it off deletes the history device's keys and its wraps. Shares it already made stay valid.

## Protocol additions

| Op / event | Fields | Notes |
| --- | --- | --- |
| `device.register` | `bundle` | On every connect. `userId` must be yours; up to 10 devices a person. Replies `{}`. |
| `device.remove` | `deviceId` | Your own device other than the one you are using, or (with `member.ban`) anyone's that is not connected. Replies `{}`; `devices` is sent again |
| `hello.devices`, `devices` event | `devices: [bundle]` | Every registered device of everyone who has been on the server and is not banned |
| `e2ee.commit` | `commit` | Server checks: scope, channel, `epoch` = latest + 1 for a new epoch (or an existing epoch for a share), recipients registered (and, for voice, in the channel), sender is a device of the caller. Refused with `stale` if someone else's commit won. |
| `e2ee.commit` event | `commit` with only the recipient's wrap | Sent to each recipient device's connection |
| `e2ee.keys` | `channelId` | Replies `{ epochs: [commit with my wrap] , latest }` for text |
| `e2ee.need` event | `channelId`, `device`, `epochs` | Asks holders to share |
| `e2ee.commit` `share: true` | unsigned flag on a share | Marks a commit that adds wraps to an existing epoch. Without it, a commit for an existing epoch is a new epoch that lost a race: the server stores and delivers none of it |
| `e2ee.commit` reply | `created`, `stored` | `created` is false when another device made that epoch first; the sender then drops its secret and waits for the other commit, which it receives as an `e2ee.commit` event |
| `e2ee.rekey` event | `scope`, `channelId`, `epoch`, `devices` | Asks this device to commit epoch `epoch` for `devices` (text rekeys include the history device when there is one, and leave out people kicked and not yet back) |
| `webhooks` event | `device: bundle \| null`, `channels: [id]`, `integrationsPort` | The server's webhook device, once there is one, and the channels you can view that have a webhook. Sent before `device.register` is answered and whenever any of the three changes for you |
| `hello.history`, `history` event | `history: bundle \| null` | The server's history device, when the operator has turned it on |
| `text.send`, `text.edit` | `sealed` instead of `body`, `mentions?` | `body` must be absent or empty. `mentions` is the plaintext's v2 `mentions`, as metadata |
| `POST /api/attachments` | `kind` query parameter | Body is ciphertext |
| `text.send` | `previewIds?` | A link preview's thumbnail: an encrypted image upload like an attachment, stored and served as one but listed in the message's `previews`, apart from the `attachments` checked against the plaintext. The card's text is only in the sealed plaintext |
| `whisper.open`, `whisper.key` event | `commit` | A whisper's commit (see Whispers); the server checks its signature and recipients and passes each its own wrap |
| `member.poke`, `poke` event | `sealed?` | A sealed poke (see Pokes); the server checks its outside and relays it to the recipient's connections |

## Local storage

Windows desktop stores a current-user DPAPI credential in encrypted IndexedDB. Device key generation, signing, hybrid decapsulation and MLS credential use run in Rust. Legacy identities are imported once and checked against the signed public bundle before storage changes. The WebView can request device operations and sees derived wrapping keys and decrypted text. Epoch secrets retain the existing AES-GCM protection under a non-extractable WebCrypto key. A database backup alone cannot restore a Windows device identity to a different profile.
