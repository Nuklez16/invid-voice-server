# Invid Voice Server 1.14.0

Works with Invid Desktop 1.20.0, which is needed to make bots and to use their commands. Programs take part as bots through `invid-bot`, a download that comes with Desktop 1.20.0. Older desktop apps keep working as before, with the limits under Older apps.

- **Bots.** A bot is a program that takes part in the server as a member: it reads and writes in the channels it can see, and with roles it can moderate. People with **Manage server** make bots in the app, which shows a bot's token once. Whoever has the token is the bot, with all its roles, so treat it as a password. The panel lists every bot under **Settings**, **Bots**, and can delete one or remove a device of one.
- **Slash commands.** A bot can offer commands, which people use by typing `/` in a channel. The new permission **Use bot commands** decides who may and where.

## After updating

You don't have to do anything. There is no new port and no new setting: a bot connects to the app port as the apps do. No bot exists until someone with **Manage server** makes one.

Everyone gets **Use bot commands** (`command.use`) when the server updates, on **@everyone**. It does nothing until a bot offers a command. Take it from a role in the panel under **Roles**, **Edit**, or from a channel in the channel's permissions.

`docs/operating.md`, under Bots, has what a bot can do, who holds its token, and what to do when a token leaks.

## What a bot can read

Messages stay encrypted, and the server gets no keys because of a bot. The program that runs the bot does: it is a member with devices and keys of its own, like a person's app.

- **Whoever runs a bot can read every channel the bot can see,** from the moment it is let in. Hide a channel from a bot with the channel's permissions.
- A bot needs neither an Invid account nor the server password, and doesn't count towards the user limit. It can't join voice.
- Not even with **Admin** can a bot manage bots or webhooks, or use a privilege key. It can't be kicked, banned or muted; delete it instead.

## Who holds a bot's token

Whoever was told a bot's token may have kept it, so the server treats the token as theirs: the person who made the bot, or who last asked for a new token. **Settings**, **Bots** in the panel shows who that is.

**A token stops working by itself** when the bot could otherwise do more than that person:

- someone else gives the bot a role, a permission or a channel that this person doesn't have;
- someone else brings the bot's highest role level with this person's or above it; or
- this person is banned, leaves the server or loses **Manage server**.

The bot stays, with its roles, and is disconnected until someone who may asks for a new token. Whoever made the change is told, and **Logs** says why. The bots of an Admin are not affected while they are an Admin.

What a person changes themselves doesn't end the token of their own bot. Someone who gives up a role that their bot has too keeps what it allows through the bot, until someone else asks for a new token. Before you take someone's rights away, look at which bots they hold the token of.

To ask for a new token, a person needs **Manage server**, a role above the bot's, and everything the bot may do. An Admin always can.

## Commands

- A bot says which commands it offers, up to about 32 KB of them, and may change them while it runs.
- **Everyone on the server can see every bot's commands and their descriptions,** also those of a bot that works only in hidden channels. Don't put anything private in them.
- Someone who uses a command sends an ordinary encrypted message. **The server can tell who used which command of which bot, but not what they wrote with it.**
- The bot's program acts on a command only when the sender's own app signed it, and within 5 minutes of signing. If the clock of the machine that runs the bot, or of the sender, is more than 5 minutes off, commands do nothing.

## Older apps

Invid Desktop 1.19.0 and older, and the phone app, don't know bots:

- They show a bot as a member like any other, without a mark, and a command as the text the sender's app wrote for it.
- They can't make bots or use commands.
- They don't know **Use bot commands**. Once it is set for a role in one channel's permissions, they can't change that role's permissions in that channel, as with **Watch together**. Use the panel or Desktop 1.20.0 for that.

## Limits to know about

- A server can have 50 bots, and a bot two devices.
- A bot can't be given the name of someone who is on the server, nor of what acts by itself in **Logs** ("panel", "anti-spam", "AFK timeout"). What a bot did is marked there with "(bot)".
- After eight different wrong bot tokens from one address in ten minutes, that address has to wait. People's sign-ins are counted apart from that. Every bot behind that address waits too, also one with a good token.
- A bot's picture can't be set yet.
- Bots write text. They can't send files or join voice.
- Discord's libraries, such as discord.js, can't connect: `invid-bot` has an interface of its own, described with Desktop 1.20.0.
- A command's answer is an ordinary message that everyone in the channel sees.
- Someone who writes at the very moment a bot is deleted may have that one message refused, and has to send it again.

## Database and going back

The database moves from schema 18 to schema 19 when the new server first starts:

| Step | Change |
| --- | --- |
| 19 | New table `bots`; new column `command` in `messages`, which says which command a message used; `command.use` added to **@everyone** |

Existing channels and messages are not changed. Other roles are not changed either.

Server 1.13.0 refuses to open a schema 19 database, and the installer refuses to install an older version over a newer one. The installer copies the data folder before it updates. If the new server doesn't start properly, the installer puts the old program and that copy back by itself.

To go back later, you need that copy: the `data` folder inside `/var/lib/invid-voice-before-upgrade.*` on Linux and `C:\ProgramData\InvidVoice-before-upgrade-*` on Windows. Uninstall without removing the data, move the data folder aside, put the copy in its place, and install 1.13.0. Then switch off automatic updates under **Settings**, **Updates** straight away, or the server will update itself again. What was written after the update is not in the copy.

## Protocol additions

Protocol stays 2. The additions are optional features that the server lists in `GET /api/info`, and an app should use one only when it is listed.

| Feature | Adds |
| --- | --- |
| `bot` | Signing in with `bot` in `POST /api/session`; the `bot.create`, `bot.list`, `bot.update`, `bot.delete` and `bot.token` requests; `kind: "bot"` on members and on a message's author; `botsNeedToken` in the answer to a change that ended a token; the `bot_deleted` and `bot_token` kinds of `closing` |
| `command` | The `command.set` request, the `commands` event, `command` beside `text.send` and on a message, and the `command.use` permission |

Requests and limits are in `docs/protocol.md` under Bots and Commands, and what is signed in a command in `docs/e2ee.md` under Slash commands.

## What was checked

All of this was on Debian 13, before the version number was changed.

- **Automated tests**: those of the server and relay, the Node tests, and every script that drives the built server except the one for signed updates (`update.mjs`). They cover signing in with a token, the limits, every way a token ends, moderation by and of bots, and commands with and without the permission.
- **The database step** from schema 18 to 19, with made-up records, and from a 1.0.0 database through every step, with the stored records unchanged.
- **The release rehearsal**: this version installed over 1.0.0 on Debian 12 and 13 and Windows Server 2022 and 2025, after a failed start was put back, with the stored records unchanged.
- **The core of Invid Desktop 1.20.0 and `invid-bot`**, run without a window: one app made a bot, `invid-bot` connected with its token, read and wrote encrypted messages in both directions, answered a command, and moderated through a role. All of the app's other server checks (voice, screen share, moderation, webhooks and the rest) passed against this server.

## Not yet checked

- The panel's new parts were not opened in a browser.
- On Windows only the release rehearsal ran: it installs this version over 1.0.0 on Windows Server 2022 and 2025 and checks that it starts and keeps its records. Bots themselves were not tried against a server on Windows.
- A real 1.13.0 data folder was not updated through the installer, and going back was not rehearsed for this version.
- Desktop 1.19.0 and the phone app were not tried against a server with bots.
- No bot has run for long, or on a server with many channels. From reading the app's code, a bot that sees more than about 30 text channels in use is slow to start writing in a further one.
- Signed automatic updates (`update.mjs`) were not run on the development machine for this change.
