# Invid Voice Server 1.7.0

Works with Invid Desktop 1.10.0. Older desktop apps keep working as before and ignore the new features.

- **Nicknames.** People can give themselves a name on this server, up to 32 characters. No permission is needed for your own, except that someone who is timed out can't change it. Changing or removing someone else's takes **Manage nicknames** and a higher role than theirs, and is recorded in **Logs**. The panel shows the nickname with the account name after it.
- **Custom status.** People can show a short text, an emoji or both, and have it end at a time up to 7 days ahead. No permission is needed, but someone who is timed out can't set one.
- **Invite links.** A link lets someone in without the server password. It does not get anyone past a ban, the device limit or a full server. A link can lead to a channel, expire after between 1 hour and 30 days or never, and be limited to 1 to 1000 accounts. Someone who is a member already spends no use when they open one. The link to share is short, such as `https://voice.invid.au/invite/hT7kQm4x`, and opens a page with a button that opens Invid Desktop. The longer `invid://` link behind it also works and leaves the website out. Links are made in the desktop app or in the panel. A link keeps working after the person who made it leaves the server or is removed as inactive. It stops while they are banned or may no longer create invites; if that changes back, the link works again, unless it was revoked or ended meanwhile. Someone who had already lost the permission does not get their links back by leaving. Links made in the panel belong to the panel, not to a person, so nobody's leaving or ban affects them. In the panel, **People**, **Invites** lists all of them, gives the short link of each with **Get link** and the other with **Direct link**, makes new ones, changes when one ends and how often it can be used, says why one is not working, and can revoke them. A new end counts from the moment of the change, and makes a link that had expired work again; a revoked link stays revoked. Check the address the panel puts in its links: the server can't know how it is reached from outside. One person can change invites 10 times a minute in the app.
- **Recording.** Someone with **Record** can record a voice channel from their app, and everyone in the channel is shown who is recording. Recording refuses to start while anyone else in the channel runs an app that can't show that notice, and stops if such a person joins. It is never allowed in the AFK channel. Starting and stopping are recorded in **Logs**, and one person can start 5 recordings a minute.
- **Priority speaker.** Someone with **Priority speaker** can turn it on, and apps then turn everyone else in the channel down while that person speaks.
- **Whisper.** Someone with **Whisper** can hold a key and talk only to chosen people, a role or a channel, up to 32 people at once, whatever voice channel they are in. People who are not in voice, are in the AFK channel, or run an app that can't receive whispers are not reached.

## After updating

You don't have to do anything unless you want people to use the features that need a new permission. Nicknames of your own and custom statuses work straight away.

No role is given any of the new permissions, on new servers or existing ones. Until you grant them, only Admins have them.

| Permission | Applies to | Where to grant it in the panel |
| --- | --- | --- |
| **Manage nicknames** (`nickname.manage`) | The server | **Roles**, **Edit** a role |
| **Create invites** (`invite.create`) | The server | **Roles**, **Edit** a role |
| **Record** (`voice.record`) | Channels | **Roles**, **Edit** a role; or for one channel under **Channels**, **Edit**, **Permissions in this channel** |
| **Priority speaker** (`voice.priority`) | Channels | As for Record |
| **Whisper** (`voice.whisper`) | Channels | As for Record |

One existing permission does more than before: people with **Manage server** can see, change and revoke everyone's invites.

## Limits to know about

- **Recording** is made by the recorder's own app. The server decides who may start it and tells everyone in the channel; it can't stop someone recording by other means.
- **Whispers** are end-to-end encrypted, with the key wrapped for each person's device. A new key is made when the set of people reached changes, when the person whispering reconnects, and after 30 minutes. Between those changes the same key is used, so a whisper has no forward secrecy beyond that re-keying. The server sees who whispers to whom and when, but not what is said.
- **Invite links** let in whoever holds them, while they last. Revoking one stops it from working; people it already let in stay. An account that has used an invite, or is a member already, can use it after its uses run out, until it is revoked or expires, or its maker is banned or may no longer create invites. Someone who leaves while they may still create invites keeps their links working; if you don't trust them, revoke the links.
- **Short invite links** give the Invid website your server's address, its certificate fingerprint and the invite, which it keeps while the link lasts. Someone who broke into the website could join as a guest with those invites until they end or are revoked. Use direct links if you don't want that; emptying **Website for short links** under **Settings** (`inviteSite`, by default `https://voice.invid.au`) makes the panel use only those. Another site is tried with a test link when you save it, and has to give out links under exactly the address you entered. Revoking an invite takes down the short links the panel made for it. Giving one an earlier end doesn't shorten its link on the website: the server refuses the invite once it has ended, and takes the link down a day later.

## Other changes

- **Last seen.** People who were still connected when the server stopped, restarted or updated are now recorded as having left when it starts again. Before, the member list showed an older time or none.

## Database and going back

The database moves from schema 13 to schema 17 when the new server first starts:

| Step | Change |
| --- | --- |
| 14 | New table `nicknames` |
| 15 | New tables `invites` and `invite_uses` |
| 16 | New column `kept` in `invites`: whether an invite goes on working without its maker |
| 17 | New table `invite_links`: the short links the panel made |

Existing tables and roles are not changed.

Server 1.6.0 can't open a schema 17 database, and the installer refuses to install an older version over a newer one. Going back therefore needs the data folder as it was before the update. The installer saves a copy of it before updating, in the `data` folder inside `/var/lib/invid-voice-before-upgrade.*` on Linux and `C:\ProgramData\InvidVoice-before-upgrade-*` on Windows. To go back, uninstall without removing the data, move the data folder aside, put that copy in its place, and install 1.6.0. Then switch off automatic updates under **Settings**, **Updates** straight away, or the server will update again. Everything written since the update is lost, invites included.

These steps were rehearsed on Linux with the 1.6.0 package: the server started with exactly the data it had before the update. They were not rehearsed on Windows.

## Protocol additions

Protocol stays 2. Each addition is an optional feature that the server lists in `GET /api/info`, and an app should use it only when it is listed.

| Feature | Adds |
| --- | --- |
| `member.nickname` | `nickname` on members and the `nickname.set` request |
| `member.status` | `status` in `voice.state` and on members |
| `invite` | The `invite.create`, `invite.list`, `invite.update` and `invite.revoke` requests, `invite` in `POST /api/session` and `inviteChannel` in its reply |
| `invite.member` | A member who signs in with an invite spends no use of it, and may send one whose uses ran out |
| `voice.record` | `recording` in `voice.state` and on members, the `recording.stopped` event and the `record.notice` capability |
| `voice.priority` | The `voice.priority` request and `priority` on members |
| `voice.whisper` | The `whisper.targets`, `whisper.open` and `whisper.close` requests, the `whisper.key`, `whisper.closed` and `whisper.changed` events, media datagrams of kind 4 and the `whisper` capability |

New error codes are `limit`, `invite_invalid` and `unsupported`. Requests, events and limits are in `docs/protocol.md`, the whisper keys in `docs/e2ee.md` under Whispers, and the media format in `docs/native-communications.md`.

## What was checked

- **Updating from 1.0.0**, the version older servers pass through, was rehearsed with a small set of made-up records on Debian 12 and 13, Windows Server 2022 and Windows Server 2025. That covers the installer, going back by itself when the new server fails to start, and the signed automatic update.
- **Updating from 1.6.0** (schema 13 to 17) was rehearsed on Linux only, by running the installer over a 1.6.0 server with made-up channels, roles, members, a ban, messages and files. Everything was kept. The one change to it was the leave time described under Last seen. This ran with a stand-in for systemd.
- **Invites, nicknames, statuses, recording, priority speaker and whispers** worked between a Windows 10 app and two Linux apps, with test tones in place of voices. Whispers reached people in the same channel and in another one, and a third person heard nothing. That was an earlier build, before short links, `invite.member` and the last fixes.
- **Short links** were run from end to end with the development website. On `voice.invid.au`, one link was made, opened and deleted.

## Not yet checked

- `invite.member` and the last changes to short links have only automated tests. They have not been tried with the desktop app.
- Nobody has listened to recording, priority speaker or whispers with a real microphone.
- Whispers have not been tested under packet loss or to 32 people, and their performance has not been measured.
- Of the panel's new screens, only **People**, **Invites** was opened in a browser (headless Chromium).
- Updating from 1.6.0 on Windows was not rehearsed.
- On Windows servers, only installing, updating and starting were checked. The new features were not tried there.
- The rehearsals use small, made-up databases, and don't use the new features after the update.
