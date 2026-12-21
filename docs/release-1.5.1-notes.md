# Invid Voice Server 1.5.1

Fixes for roles, chat, sign-in and the panel.

- **Roles and channel permissions.** A role can hold every permission, and a channel can override every channel permission. Both were refused before when the list was full.
- **Sign-in.** The server keeps the last sign-in keys it fetched from Invid.au in its data folder. People can still sign in after a server restart while Invid.au can't be reached.
- **Threads and slow mode.** Threads share their channel's slow mode. Starting a thread counts toward the limit of 8 messages in 10 seconds. Nobody can vote on a poll in a locked thread.
- **Editing.** Editing a message needs permission to send messages, and is refused in a locked thread. Edits don't count toward the message limit or slow mode.
- **Custom emoji.** Deleting a custom emoji removes its reactions too, and a reaction can always be taken back.
- **Watch together.** A person in control who loses the Watch together permission can still stop the session or hand it over.
- **Newer desktop apps.** A request this server doesn't know is answered with an error. Before, it closed the connection.
- **Busy servers.** A session can have at most 16 requests waiting. A device that registers while the server is full is told it is busy.
- **Panel.** Unbanning someone, removing an emoji and revoking a key ask first. A password over 128 characters gets a clear message.
- **Audit log.** It now records key revokes, removals from voice, moderators' thread changes, pins, channel reorders, and channel passwords being set or removed (never the password). An unban names the person.

The database stays on schema 13, so going back to 1.5.0 needs no restore.
