# Invid Voice Server 1.8.0

Works with Invid Desktop 1.11.0. Older desktop apps keep working as before, but can't play Twitch.

- **Twitch in Watch together.** The people in a voice channel can now watch a Twitch channel's live stream or a past broadcast together, as they already can with YouTube and SoundCloud. Everyone watching needs Invid Desktop 1.11.0. Links such as `https://www.twitch.tv/some_channel` and `https://www.twitch.tv/videos/123456789` work. Twitch clips do not.
- **Live streams.** A live stream can be played, paused and stopped, but has no position to move to. When it goes offline, the next item in the queue plays.

## After updating

You don't have to do anything. Twitch uses the existing **Watch together** permission, so whoever may start YouTube and SoundCloud sessions may start Twitch ones.

## Limits to know about

- **Older apps are kept out of sessions with Twitch in them.** Someone whose app can't play Twitch can't start, join or take control of a session while a Twitch link is playing or queued in it. The server's answer tells them to update, but Desktop 1.10.0 and earlier only show "The server refused that."
- **One older app holds up Twitch for its session.** While anyone watching has an app that can't play Twitch, nobody can add a Twitch link to that session. It works once they update or stop watching. YouTube and SoundCloud links are not affected.
- **Moving to an older app stops the watching.** Someone watching a session with Twitch in it who switches voice to a device with an older app is taken out of the session. If they were in control, control passes to whoever has watched longest.
- **A live stream counts the channel as busy.** While Watch together is playing, nobody in the channel is moved to the AFK channel. A live stream can go on for hours, so people who left it playing stay where they are until it ends or is paused. A YouTube live stream already did the same.
- **Some channel names can't be used.** 39 names are read as pages of the Twitch site, such as `directory`, `settings` and `friends`. A Twitch channel with one of those names can't be added.

## Database and going back

The database stays on schema 17, the same as 1.7.0. The installer still refuses to install an older version over a newer one, and an older server updates itself again while automatic updates are on.

## Protocol additions

Protocol stays 2. The addition is an optional feature that the server lists in `GET /api/info`, and an app should use it only when it is listed.

| Feature | Adds |
| --- | --- |
| `watch.twitch` | The `twitch` provider in `watch.add` and in items, for apps that declare the `watch.twitch` capability with `client.caps` |

`watch.add`, `watch.join` and `watch.take` can now be refused with `unsupported`, with `userIds` naming whose app can't play what is in the session. The link forms and the rules for live streams are in `docs/protocol.md`.

## What was checked

- **Automated tests** of the server passed on Debian 13: 186 tests of the server and relay, 142 of the Node tests, and all 20 scripts that drive the built server, which cover sign-in, voice, Watch together, feedback, the AFK channel, nicknames, invites, recording, whispers, link previews, channel access, the panel, chat history, hostile input, certificates and signed updates. One Node test was skipped, because the desktop code it compares against has moved.
- **Watch together with Twitch** was run between test clients connected to a real server: adding a link, refusing older apps, pausing a live stream, an app that stops declaring Twitch, and moving to an older device.
- **The Linux installer** was rehearsed with a 1.8.0 package: a fresh install, installing again over it, going back by itself when the new server fails to start, uninstalling, and upgrading data from 1.0.0. This ran with a stand-in for systemd.

## Not yet checked

- The server only checks the form of a Twitch link. It never contacts Twitch, so it can't tell whether a channel or recording exists, and nothing was tried against Twitch itself in the server's tests.
- Updating from 1.7.0 was not rehearsed.
- Nothing about Twitch was tried on a Windows server.
- The panel's new wording for the **Watch together** permission was not looked at in a browser.
