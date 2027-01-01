# Community features: design contract

> **Shipped on the server** (2026-12-13): sections 1–4 and 6–9 (roles and channel permissions, bans in the app, several devices, read markers and mentions, pins, threads, slow mode and anti-spam, history paging). Their ops, events and shapes are now in [protocol.md](../protocol.md) and the message signature change in [e2ee.md](../e2ee.md); sections 5 and 10 are app-only.

Mentions and notifications, roles and channel permissions, bans in the app, several devices at once, search, pins, threads, slow mode and anti-spam, and Discord-style history paging. Shapes here are what the server and the app build against. When a feature ships, its ops and events move into [protocol.md](../protocol.md); this file keeps the reasoning.

Everything stays end-to-end encrypted. Where the server needs to know something about a message to enforce a rule (who it mentions), the app sends it as **metadata** beside the sealed message. The metadata is also inside the signed plaintext, so receivers check that the two agree.

## 1. Permissions and roles

### Permission keys

| Key | Scope | Meaning |
| --- | --- | --- |
| `channel.view` | channel | See the channel, its history, typing and files. Without it the channel does not exist for you. |
| `voice.connect` | channel | Join the voice channel |
| `voice.speak` | channel | Publish audio (the relay requires a microphone grant) |
| `voice.screenshare` | channel | Share a screen (also needs the channel's own `screenshare` switch) |
| `text.send` | channel | Post messages |
| `text.attach` | channel | Attach files and use channel files |
| `text.react` | channel | Add reactions |
| `text.mentionEveryone` | channel | Use @everyone, @here and mention roles that are not mentionable |
| `text.manage` | channel | Delete others' messages, pin and unpin, manage threads |
| `text.bypassSlowmode` | channel | Not limited by slow mode |
| `thread.create` | channel | Start threads |
| `poll.create` | channel | Post polls. Everyone has it by default |
| `watch.start` | channel | Start Watch together in the voice channel and control it. Everyone has it by default |
| `command.use` | channel | Use the slash commands of bots. Everyone has it by default |
| `channel.manage` | server | Create, edit, reorder and delete channels, edit channel permissions, set slow mode |
| `member.poke` | server | Poke people (a pop-up with a sound and an optional sealed note). No rank rule |
| `member.kick`, `member.move`, `member.mute`, `member.ban` | server | As today; `member.mute` also covers time-outs |
| `role.manage` | server | Create, edit, reorder and delete roles below your highest role, and give them to people |
| `server.manage` | server | Anti-spam settings |

`*` is every permission (the Admin role).

### Roles

`role = { id, name, colour, position, permissions: string[], mentionable, hoist }`. Higher `position` is higher. Two built-in roles: **everyone** (id `everyone`, position 0, cannot be deleted or given; defaults `member.poke channel.view voice.connect voice.speak voice.screenshare text.send text.attach text.react thread.create`) and **Admin** (id `admin`, `*`, cannot be deleted). A person's server permissions are the union of everyone's and their roles'.

Rank rule: you can only create, edit, give, take or reorder roles whose position is below your highest role, and only grant permissions you hold yourself. Admins are exempt. Nobody can act (kick, ban, mute, move, time out, change roles) on someone whose highest role is at or above their own, unless they are Admin.

### Channel overrides

`override = { channelId, target: "everyone" | roleId, allow: string[], deny: string[] }`, channel-scope keys only. Resolution for a person in a channel, Discord's order:

1. Start from their server permissions. `*` means everything; stop.
2. Apply the `everyone` override: remove `deny`, add `allow`.
3. Apply all their roles' overrides together: remove the union of `deny`, then add the union of `allow`.

Threads use their parent channel's permissions.

### Effects

- A channel you can't view is left out of `channels` and every event about it (messages, typing, reactions, presence of who is in it is still shown in the member list as "in a channel you can't see" when it is a voice channel).
- **Encryption:** a text epoch's recipients are the devices of people who can view the channel (plus the history device). When who can view a channel changes (role change, override change, role deleted), the server asks for a text rekey of that channel, as after a ban.
- Voice: joining without `voice.connect` is refused; without `voice.speak` the microphone grant is disabled; losing `channel.view` or `voice.connect` while in the channel removes you from it.
- `me.permissions` becomes the server permissions; `hello.channelPermissions` and a `permissions` event give your effective permissions per channel `{ [channelId]: string[] }`, re-sent when anything that affects them changes.

### Ops

| Op | Fields | Replies | Needs |
| --- | --- | --- | --- |
| `role.create` | `name`, `colour?`, `permissions?`, `mentionable?`, `hoist?` | `role` | `role.manage` |
| `role.update` | `roleId`, any of the above | `role` | `role.manage` + rank |
| `role.delete` | `roleId` | | `role.manage` + rank |
| `role.reorder` | `roleIds` (bottom to top, excluding everyone) | | `role.manage` + rank |
| `member.roles` | `userId`, `roleIds` (the full set) | | `role.manage` + rank; `member.admin` stays as a shortcut for the Admin role |
| `channel.permissions` | `channelId`, `target`, `allow`, `deny` (both empty removes the override) | | `channel.manage` |

Events: `roles { roles }` (all roles, sorted) and `overrides { channelId, overrides }`. `hello` gains `roles`, `overrides` (all, for channels you can view) and `channelPermissions`. A member in `presence` gains `roles: roleId[]` (Admin keeps `admin: true`).

## 2. Bans in the app

Uses the existing `bans.list` and `member.unban`. A `bans` event `{ bans }` goes to everyone with `member.ban` when the list changes.

## 3. Several devices at once

- One person may have up to **5** live connections, one per device (`device.register` ties a connection to its device). A sixth is refused with `too_many_devices`. A connection from a device that already has one replaces only that one (`replaced`, as today).
- Presence lists the person once; `member.devices` is how many are connected.
- **Voice is on one device at a time.** Joining voice from another device takes it over: the device that had it gets a `voice.elsewhere` event, its media grant ends and its state shows "Voice is on your other device" with a button to take it back.
- Every connection of a person gets the same text events, reactions, read markers and notifications state.
- Typing, away and mute are per connection; the member shows typing if any connection types, away only if all are away, muted/deafened as the voice connection reports.

## 4. Read state and mentions

### Read markers

`read.mark { channelId, messageId }` records the newest message you have read in a channel (never moves backwards). `hello.reads` and a `read` event (to all your connections) carry `{ channelId, lastReadId, mentions }` where `mentions` is how many messages after `lastReadId` mention you. Unread counts are worked out by the app from history; the server keeps the mention count because the app can't count what it hasn't loaded.

### Mention metadata

`text.send` and `text.edit` gain `mentions: { users: number[], roles: string[], everyone: boolean, here: boolean }`. Rules on the server:

- At most 20 users and 5 roles per message (`invalid`).
- `everyone`, `here`, and roles with `mentionable: false` need `text.mentionEveryone` in that channel (`forbidden`).
- A message counts as mentioning someone who can view the channel when their id is in `users`, they hold a listed role, `everyone` is set, or `here` is set and they are connected.
- An edit can add mentions (counted) but never re-notifies anyone already mentioned.

In the sealed plaintext the app adds `mentions` with the same value, inside the signature input (the message signature covers `JSON.stringify([body, attachments, sentAt, mentions])` for messages that carry it; `v: 2`). Receivers notify only when the opened plaintext's mentions match the metadata and their mention is in it.

Message objects gain `mentions` (the metadata).

### Pings in text

The body keeps mentions as `<@123>`, `<@&roleId>`, `@everyone`, `@here`, rendered as names. Unknown ids render as `@unknown`.

## 5. Notifications (app only)

Voice-server notifications are **separate from Invid.au**: they never touch the Invid.au unread summary, the bell, DM counts or the tray/taskbar DM badge, and Invid.au's own notification settings don't affect them.

- Per server: **All messages**, **Only @mentions** (default), **Nothing**; switches for **Suppress @everyone and @here** and **Suppress role mentions**. Per channel: Default (follow the server), All, Mentions, Nothing, plus **Mute channel** (no unread highlight). Stored per server in the app.
- A desktop notification shows the server and channel name, the author and the decrypted text (trimmed); clicking it opens Voice mode at that message. Not shown when that channel is on screen and the window is focused, while you are in Do Not Disturb (the app's own status), or when the channel/server is muted.
- Its own sound (a voice mention sound in the sound pack), separate from the DM sound, with its own volume switch.
- The Voice title-bar button shows a red badge with unread mentions across the connected server; the sidebar shows per-channel mention counts and bold unread channels.

## 6. Pins

| Op | Fields | Replies | Needs |
| --- | --- | --- | --- |
| `message.pin` / `message.unpin` | `messageId` | | `text.manage` |
| `pins.list` | `channelId` | `messages` (newest pin first) | `channel.view` |

At most 50 pins a channel (`full`). Messages gain `pinnedAt` (null) and `pinnedBy`. Pinning emits `message.updated` and a `pins { channelId }` event.

## 7. Threads

- A thread is a channel with `kind: "thread"`, `parentId` (its text or voice channel) and `originId` (the message it started from, or null). It is not listed in the sidebar; it opens in a panel beside its channel.
- `thread.create { messageId?, channelId, name }` (needs `thread.create` and `text.send`); `threads.list { channelId, archived? }` → `threads`. `thread.update { threadId, name?, archived?, locked? }` (the creator can rename and archive; `text.manage` can do anything). Threads archive after 7 days without a message and unarchive when someone posts (locked threads don't).
- The origin message gains `thread: { id, name, count, lastAt }`, kept up to date with `message.updated`.
- A thread has its own text epochs (`channelId` = the thread id) and the same recipients as its parent.
- Permissions, slow mode and anti-spam come from the parent channel.

## 8. Slow mode and anti-spam

- `channel.update` takes `slowmode` (seconds, 0 to 21600); channels and threads carry it. A message sooner than that after your last one in that channel is refused with `slow_mode` and `retryAfter` (ms). `text.bypassSlowmode` ignores it.
- Server-wide settings (panel, `server.manage`): messages per 10 seconds per person (default 8), mentions per message (default 10), attachments per minute (default 10), new members' wait before posting (minutes, default 0).
- Going over the message or attachment rate refuses with `slow_down` and `retryAfter`; three refusals inside a minute time the person out of text for 5 minutes. `member.timeout { userId, minutes }` (0 lifts it, max 10080, needs `member.mute` + rank) does it by hand. Timed-out people can read and talk in voice but not post, react or start threads; `presence` carries `timeoutUntil`.

## 9. History paging (Discord-style)

`text.history { channelId, before? | after? | around?, limit? }` (one cursor at most; `limit` 1 to 100, default 50) → `{ messages (oldest first), hasBefore, hasAfter }`. `around` returns up to `limit/2` before the message and the rest from it on.

The app keeps a **window** of the channel rather than everything:

- Opening a channel loads around your read marker when you have unread messages (with a **New messages** divider and a "N new messages since …  Mark as read" bar), otherwise the latest page.
- Scrolling up loads older pages and keeps your place; scrolling down loads newer ones when you're not at the present. The window keeps at most about 250 messages, dropping pages from the far end.
- When the window isn't at the present, a bar reads **You're viewing older messages · Jump to present**; new messages raise a count on it instead of moving you.
- Jumping to a message (from search, pins, a reply or a notification) loads around it and highlights it.
- Reading at the bottom while the window is focused calls `read.mark` (throttled).

## 10. Search (app only)

The server can't search encrypted text. The app pages backwards through the history of the channels you can view, decrypts and matches locally, and shows results as they come, newest first, with **Stop**. Filters: `from:`, `in:`, `has:image|video|file|link`, `mentions:`, `before:`, `after:`, `pinned:true`. Decrypted text stays in memory for the session (never written to disk). Results jump to the message with `around`.
