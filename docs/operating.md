# Operating guide

## What runs

One program, `invid-voice`, with the relay built in. It serves the app on one TLS port and the web panel on another. On Linux systemd runs it as the unit `invid-voice`; on Windows it runs as a service or from the tray (see [Windows: service or tray](#windows-service-or-tray)).

| | Linux | Windows |
| --- | --- | --- |
| Program files | `/opt/invid-voice` | `C:\Program Files\Invid Voice Server` |
| Data | `/var/lib/invid-voice` | `C:\ProgramData\InvidVoice` |
| Logs | `journalctl -u invid-voice` | `C:\ProgramData\InvidVoice\logs` |
| Command | `invid-voice` | `invid-voice.cmd` in the program folder |

Back up the entire data folder including voice.db, files, configuration and certificates. The folder also holds `invid-voice-keys.json`, the Invid.au sign-in keys last fetched, so people can still sign in after a restart while Invid.au can't be reached; the server writes it again by itself, so losing it does no harm. Server 0.5.0 speaks protocol 2 only and needs Invid Desktop 0.6.0 or later.

Messages, attachments and channel files are encrypted end to end by the apps, so `voice.db` and `files/` hold ciphertext, public keys and wrapped keys, not anything readable (messages from before encryption excepted). There is one exception to know about: a channel that has a webhook. The server seals what webhooks post, so it holds that channel's text keys, in `voice.db`, from when it got its first webhook until its last is deleted or moved to another channel. It keeps only the newest key of each channel. Whoever has the database can read what was written there under the keys in it. The audit log says whose app gave the server each key (`webhook.key`), and when one was refused or dropped because it opens nothing that others wrote. The database runs with `secure_delete`, so deleted messages, keys and secrets are overwritten rather than left in free space in the file. The panel's setup code and the first privilege key are removed from it once setup is done (the key is shown on the Overview until it is used or the server restarts) or once any privilege key is redeemed. The panel password is an scrypt hash (N=2^17); older hashes keep working.

**Encryption** under Settings has one switch, **Let newcomers read history straight away**, off by default. Normally someone new to a channel gets the keys to its history from another member who is online. With the switch on, the server keeps a history device of its own whose keys can read text history (not voice), so newcomers read it at once; you, or anyone who gets the data folder, could read it too, and apps say so in the channel header. Turning it off deletes that key.

App sessions last only as long as the connection: a session ends when the app disconnects normally, when the person connects from somewhere else, or two minutes after a dropped connection (long enough to reconnect). After that the app signs in again with a fresh voice pass from Invid.au, which it does by itself. To move a server, install on the new machine, stop the service, copy the folder across and start it.

## The web panel

The panel listens on `127.0.0.1:9988`, so only the server itself can open it. From your own computer use an SSH tunnel:

```sh
ssh -L 9988:127.0.0.1:9988 you@your-server
```

and open `http://127.0.0.1:9988`. To reach it over the network instead, set **Listen address** to `0.0.0.0` under Settings and restart; it is then served over HTTPS with the server's certificate, and your browser warns once if that certificate is self-signed. `invid-voice panel-url` prints where the panel is. Use a long panel password and restrict the port in your firewall.

**Start, Stop and Restart** on the Overview act on voice only. Stopping it drops everyone from their channel; they stay connected and text keeps working. **Restart server** under Settings restarts everything and is needed after changing ports, the certificate or the panel address.

**Roles** lists the server's roles, highest first. Everybody has **@everyone**, whose permissions are what people get by default; **Admin** is always at the top and has every permission. Add a role, then **Edit** it to choose its colour, whether it shows apart in the member list, whether anyone can mention it, and its permissions, grouped into server permissions (managing channels, kicking, moving, muting and timing out, banning, managing roles, anti-spam settings) and channel permissions (seeing a channel, joining, speaking and sharing a screen in voice, sending, attaching, reacting, mentioning @everyone, managing messages, bypassing slow mode, starting threads). **Up** and **Down** set the order: someone can only manage roles, and kick, ban, mute, move or time out people, below their own highest role. Deleting a role takes it from everyone who had it, with its channel permissions. Give people roles under **People** with **Roles** (Admin is one of them). **Remove inactive members**, also under **People**, takes a number of days (90 by default, at least 7): **Check how many** counts the people not connected now and not seen for that long, and removing them drops their roles and devices and takes them off the member list, as if each had left. Banned people are not affected, anyone removed comes back as a new member when they next connect, and **Logs** records one entry with the count.

**Channels**, **Edit** sets a channel's **Description** (shown in the app's channel info, line breaks kept), its **Category**, and for a voice channel its **User limit**: the most people in it at once, 0 for no limit. A full channel turns newcomers away, but people who can manage channels (and so Admins) still get in, as does anyone moved there, and someone whose connection dropped gets back in to their seat. The same fields are there when you add a channel. **Categories**, below the channel list, holds the headings the app groups channels under: add one with a name and an icon, change either and **Save**, or delete it (its channels stay, without a category). Under **Custom icon**, **Upload** gives a category your own picture (PNG, GIF, WebP or JPEG, up to 256 KB, square looks best) that the app shows in place of the icon; **Replace** swaps it and **Remove** goes back to the icon. Apps that predate custom icons keep showing the icon. **Edit** also sets **Slow mode** (how long each person waits between messages, in the channel and its threads) and **Permissions in this channel**: pick @everyone or a role and set each permission to *From roles*, *Allow* or *Deny*, then **Save channel permissions**. A role's setting wins over @everyone's. Denying **View channel** to @everyone and allowing it to a role makes a private channel: nobody else sees it, its messages or its files, and its encryption keys are changed so people who lose access can't read what comes next. Admins always see everything.

**Default name colour** under Settings colours the names of people whose roles have no colour, such as guests, in the app's chat. Switched off, those names use the app's normal text colour. Connected apps update at once.

**Anti-spam** under Settings sets how many messages a person may send in 10 seconds (default 8), how many people and roles one message may mention (default 10), how many attachments a person may send in a minute (default 10), and how many minutes someone new waits before posting (default 0; people with a role don't wait). 0 switches a limit off. Three refusals for going too fast within a minute time someone out of text for 5 minutes; they can still read and talk. Automatic time-outs are listed under **Logs** as by `anti-spam`.

**Invites**, under **People**, lists the invite links made in the app and in the panel: who made each, the channel it leads to, how often it was used and when it ends. A link lets someone in without the server password, but not past a ban or onto a full server. **Create invite** makes one that leads to the server or a channel, ends after between 1 hour and 30 days or never, and can be used by up to 1000 accounts or any number. People who are members already don't count. It belongs to the panel rather than to a person. **Change** sets a new end, counted from now, or another number of uses, and makes a link that has expired work again. **Revoke** stops one for good; people it already let in stay.

**Get link** makes the short link to share, such as `https://voice.invid.au/invite/hT7kQm4x`; an invite made here gets one at once. Opening it shows this server's address and a button that opens Invid Desktop. **Direct link** shows the longer `invid://` link behind it, which works without the website. When the website can't be reached the panel says so and shows the direct link instead. Revoking an invite, here or in the app, also takes down the short links this panel made for it, within a minute or once the website can be reached. That includes a link whose answer from the website was lost, so that the panel never showed it: the server keeps what it needs to delete a link before it asks for one. If the invite is still good, it asks again by itself, and the link then appears in the list. While the website fails for one link, the server tries that one again after a minute, then after longer each time up to an hour, and goes on with the others. It stops trying when the link has passed its own end, or when the invite is forgotten 30 days after it was revoked.

If you give an invite a later end, its short links last longer too. The server tells the website of a later end at most about once an hour for each link, and always before the link would end. An earlier end is not sent, because the website never shortens a link: the page stays, but this server refuses the invite once it has ended. A day after that the server takes the link down. If you extend the invite after that, use **Get link** again for a new one.

A short link gives the Invid website this server's address, its certificate fingerprint and the invite itself, and the website keeps them while the link lasts. Someone who broke into the website could therefore join as a guest with those invites until they end or you revoke them. Bans and the user limit still hold. Only invites you get a link for here, or copy a short link of in the app, are sent. **Website for short links** under **Settings** names the site (`inviteSite`, by default `https://voice.invid.au`). Enter exactly the address its links begin with: `https://voice.invid.au`, not `https://invid.au`, which makes the same links but doesn't open them. When you save another site, the server asks it for a test link that leads nowhere and takes it down again. If the site's links begin with another address, the panel tells you which one to enter. If the site can't be reached, the setting is saved without that check, and **Get link** says what is wrong. `http://` is accepted only for a site on the server's own machine (`localhost`, `127.0.0.1` or `[::1]`). Empty the setting to have the panel use direct links only; people can still make short links in the app. The server itself asks the site, over HTTPS, so the panel works the same on a private network address.

The server can't find out the address people reach it at from outside, and asks no other service for it. Enter it as **Public address** under **Settings**, **Network**: an IP address or a domain name, with a port if your router forwards one other than the app port, such as `voice.example.org:9000` (`publicIp` on the command line). It needs no restart and works with a self-signed certificate too. Apps that know about it put it in the invite links people make there. With a certificate for a domain, links use that domain, with the port from **Public address** if it has one. When neither is set, those links keep the address the person's own app connects to, which may only work on your network.

In its own links the panel puts in that same address, else the address you opened the panel at, else the server's own network address. Check **Address in these links** and enter another there if that is wrong. It is kept in your browser and changes nothing on the server.

A link keeps working after the person who made it leaves the server or is removed as inactive. It stops while they are banned or may not create invites, and the list says which; it works again once that changes, so revoke it if it should not. Someone who may no longer create invites does not get their links back by leaving. Someone who leaves while they still may does keep them, so if you don't trust a person who left, revoke their links. Only Admins can make invites until a role is given **Create invites**, and changing other people's nicknames takes **Manage nicknames** in the same way. Invites that were revoked or ended more than 30 days ago are removed.

People can be connected from up to five devices at once (the People tab says how many); voice follows whichever device joined last.

**Emoji** holds the server's custom emoji: give each a shortcut such as `gg` and an image, and everyone can type `:gg:` in chat. **Chat uploads** under Settings sets the largest image, video and sound people can send in chat (0 refuses that kind); they share the file storage limit with channel files.

Forgot the panel password: run `invid-voice reset-panel-password` on the server, restart the service and set up again with the code it prints. Channels and history are untouched.

### Server name and name colour

**Server name** and **Default name colour** under Settings are what apps call your server, and the colour of people's names when none of their roles has one. Connected apps follow as soon as you save. People with **Manage server**, and Admins, can also change both from the app, on versions that offer it. **Logs** records who changed them, and to what when it was done from the app.

### Server icon

**Server icon** under Settings, below the server's name, is the picture Invid Desktop shows for your server on its server rail, in place of the server's initials. **Upload** sets it, **Replace** swaps it and **Remove** goes back to the initials. It changes at once, without **Save settings**, and connected apps follow. People with **Manage server**, and Admins, can also change it from the app. **Logs** records who set or removed it. Apps that predate server icons keep showing the initials.

- **Shape and size**: square. 512 × 512 pixels is recommended; use at least 128 × 128.
- **Composition**: the rail shows it 44 pixels wide with rounded corners, so keep the subject centred with a little margin and avoid small text.
- **Format**: PNG for flat art and logos, or when you want transparency (transparent areas show the app's dark background). JPEG or WebP for photos, which would be too large as PNG. GIF is accepted too.
- **File size**: up to 256 KB.

Everyone who connects to the server can see it, so don't use a picture you wouldn't show them. It is kept in the data folder with the other files and is part of its backup.

## Addresses and certificates

- **By IP address** (default): people type the IP. The server makes its own certificate and the app shows its fingerprint the first time; compare it with the one on the panel's Overview. Reinstalling without the data folder makes a new certificate, and apps that connected before will warn that the server's identity changed.
- **By domain with Let's Encrypt**: point the domain at the server, open port 80, choose **Let's Encrypt** under Settings, enter the domain and restart. The certificate renews itself 30 days before it expires.
- **Your own certificate**: choose **My own certificate files** and give the full-chain and key paths. The service account needs to read them.

If a certificate cannot be loaded the server falls back to the self-signed one, logs it at error level (`CERTIFICATE PROBLEM`), and the Overview shows a warning saying why (`warnings` in the overview data). If a Let's Encrypt renewal fails while the current certificate is still valid, that certificate stays in use, the failure is logged (`CERTIFICATE RENEWAL FAILED`) and shown on the Overview, and renewal is tried again every hour. A renewed certificate is applied to the app's port, the QUIC relay, the webhook port and the panel (when it is on HTTPS) without a restart and without disconnecting anyone.

The app's port (and the panel, when it is on HTTPS) accepts only TLS 1.3 with the post-quantum hybrid key exchange X25519MLKEM768. Invid Desktop and current Chrome, Edge and Firefox support it; older browsers, `curl` built against older OpenSSL, and TLS-inspecting proxies or load balancers that cannot do it will fail the handshake. Put nothing that terminates TLS in front of the server. The server's own outbound connections (Let's Encrypt, fetching keys from invid.au, updates) use TLS 1.2 or 1.3 and trust the certificate authorities built into the program, not the operating system's.

Forward TCP and UDP on the same app port (default 9987). HTTPS handles bootstrap and files. Control, text and media require UDP. A successful HTTPS probe alone does not prove UDP connectivity.

## Webhooks

A webhook lets another program, such as a build server or a monitor, post in one channel. People with **Manage webhooks** make them in the app, which shows the webhook's address once. The address works like a Discord webhook's: anything that can post Discord's JSON can post here. Whoever has it can post, so treat it as a password.

**The server can read a channel that has a webhook**, including what people write there (see [What runs](#what-runs)), and apps say so in the channel.

### Turning them on

The port programs post to is off until you choose one:

1. Under **Settings**, **Webhooks**, set **Webhook port (TCP)** to a free port, such as 9989, and save. On the command line: `invid-voice set integrationsPort 9989`. It takes effect within a second or so, without a restart; 0 turns it off again. It can't be the app port or the panel port, nor 80 while Let's Encrypt is in use. If something else has the port, the Overview and the log say so, and the server tries again every 30 seconds.
2. Open that port for TCP in your firewall, and forward it on your router. The installers don't: they open or name the app port only. On Linux for example `sudo ufw allow 9989/tcp`, or `sudo firewall-cmd --permanent --add-port=9989/tcp` and `sudo firewall-cmd --reload`. On Windows the rule the installer makes for `invid-voice.exe` already lets it listen on any port, so Windows Firewall needs nothing more; without that rule, in an elevated PowerShell: `New-NetFirewallRule -DisplayName 'Invid Voice Server (webhooks, TCP 9989)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9989` (the uninstaller removes rules with names like this).
3. Programs reach it at the address your apps connect to: `https://voice.example.org:9989/api/webhooks/...`.

The port listens on every address of the machine, as the app port does, and answers posts to webhooks only: not the app, the panel or files. The service may also use a port below 1024, such as 443.

**Certificate.** The port has the server's own certificate. Services such as GitHub Actions or a hosted Grafana check it and refuse a self-signed one, so for webhooks use Let's Encrypt or your own certificate (above). Unlike the app port, this one takes ordinary TLS 1.3. A program that knows only TLS 1.2 can't connect.

A program you run yourself can be told to trust the self-signed certificate, `tls/self-signed.crt` in the data folder, but it must also reach the server by a name in it. The certificate is made once, on the first start, for `localhost`, the machine's own addresses, and the **Public address** and domain if they were set by then, which they rarely are. So on the same machine or network it works, and by a public address or domain set later the program reports that the name doesn't match. To make the certificate again, set **Public address**, stop the service, delete `self-signed.crt` and `self-signed.key` from `tls` in the data folder, and start it. **This changes the fingerprint that apps trust**: everyone who connected before is warned that the server's certificate changed and has to accept the new one. A real certificate avoids all of this.

### Trying one

```sh
curl -H "Content-Type: application/json" \
  -d '{"username": "CI", "content": "Build 42 passed", "embeds": [{"title": "Build 42", "url": "https://ci.example.org/42", "color": 3066993}]}' \
  "https://voice.example.org:9989/api/webhooks/4503599627370496/<token>"
```

No output means it was posted. Add `?wait=true` to the address to get the message's id back, and `--cacert self-signed.crt` for a self-signed certificate, with an address that is in it, such as `https://localhost:9989` on the server itself (see **Certificate** above). The message is in Discord's format; GitHub's own webhook payloads and Slack's are not understood, so from GitHub post with a workflow step that sends Discord's JSON. It can't be posted in a thread (`thread_id`, `thread_name`). Files can't be sent. Pictures are named by address (`avatar_url`, and those in embeds); see **Pictures** below.

A webhook takes 5 posts in 2 seconds, and a post up to 64 KB, of which the message itself may be about 12 KB. Twenty different wrong webhook addresses from one network address in 10 minutes shut it out of the webhook port, but not out of signing in, for up to 10 minutes. **A sender that is shut out sees its connections closed**, before TLS and without an answer or a status code, which programs report as a connection reset or a failed handshake. **Logs** then has a line with its network address (`is shut out of the webhook port`), once each time it is shut out and not for each connection. The same wrong one again doesn't count, so one program left with an old address does no harm. A network address can have 8 connections open at once, and more are closed in the same way.

**Behind a proxy or NAT, all senders share these limits**, because the server sees one address for all of them.

When a post is refused the answer says why:

| Answer | Meaning |
| --- | --- |
| 400 | Something in the message is wrong, missing or too long, or it was sent as a form with files |
| 401 | The address is wrong, or was replaced, or the webhook was deleted |
| 413 | The post is over 64 KB |
| 415 | It was not sent as `application/json` |
| 429 | Too many posts, or this network address was just shut out. `Retry-After` says how many seconds to wait |
| 503 | Try again after `Retry-After` seconds: the server is stopped or busy, no longer takes webhooks on this port, or doesn't have the channel's key yet. The key comes from an app of someone who can see the channel, so it needs one of them to connect with a version that knows webhooks. **Ready** in the panel's list says whether it has arrived |

[protocol.md](protocol.md#posting-to-a-webhook) has every limit and code.

### Pictures

A post can name pictures by their address. **The server then makes HTTP and HTTPS requests to addresses that whoever has the webhook's address chooses**, so that your members' apps never have to: the picture's host sees the server's address, not theirs. It stores each picture encrypted, in `files/`, where it counts towards the storage limit and is deleted with its message.

The server only asks on ports 80 and 443, follows no redirects, uses no proxy, and refuses anything that isn't on the public internet: private and local networks, loopback, cloud metadata services, reserved ranges, every network the machine itself is on, its own domain and **Public address**, and the address the post was sent to. Names that belong to a local network (without a dot, or ending in `.local`, `.lan`, `.home`, `.internal` and the like) are not even looked up, and the machine's search domains are never tried.

**Set this server's public address (or a domain) to let webhooks show pictures.** Behind a router the server can't tell what its public address is, and a post could have it fetch from that address, which on many routers leads back inside, to the router's own admin page. So it fetches only over the kinds of address, IPv4 and IPv6, of which it knows a public one of its own: from the machine's network, or from its domain or **Public address**. A domain that leads only to private addresses, as it may inside your network, doesn't count.

- **It knows neither:** it fetches nothing. The log says so once, and the panel says so above the list of webhooks.
- **It knows only its IPv6 address,** as on a machine with IPv6 whose IPv4 address is the router's: it uses only the IPv6 addresses of sites, and pictures from the many sites that have only IPv4 are left out. The panel says so. Set **Public address** to the public IPv4 address.
- **It knows only its IPv4 address:** it uses only the IPv4 addresses of sites. Only the few sites that have nothing but IPv6 are left out, so the panel doesn't warn of this. A domain that leads to both of the server's addresses makes both known.

It also fetches nothing for as long as its domain or **Public address** is a name that has never been found; after that the addresses last found are used.

In a container the server sees only the container's own network, not the host's or the networks the host is on. Private ranges are refused all the same, but set **Public address**, and if the host or its neighbours have public addresses that should not be reached, block them in your firewall.

A name on the internet can still have another answer inside your network, if your DNS server gives one (split-horizon DNS). It is refused if that is a private address, but whoever posts may be able to tell from the time it takes that the name exists. If you use a NAT64 gateway with a prefix other than `64:ff9b::/96`, or have machines with public addresses on other networks that trust this server, block it from reaching them in your firewall, or turn pictures off. The same goes for your router: with IPv6, the server refuses the /56 around its own address, but a router usually has another IPv6 address outside it, towards the provider. A post could name that address, and the server would then send it a plain GET. If your router answers on it from inside, for its admin page say, block it.

A picture that is refused, is over 2 MB, takes over 5 seconds or isn't a PNG, JPEG, GIF or WebP is left out, and the message is posted without it. The log says so once an hour for each webhook, with the reason of the first and never the address. What keeps the pictures of every webhook away is said once, until the settings change. [protocol.md](protocol.md#posting-to-a-webhook) has the other limits.

To turn this off, clear **Show pictures in webhook messages** under **Settings**, **Webhooks**, or run `invid-voice set webhookPictures 0`. It takes effect within a second or so. The server then starts no new fetches and forgets the pictures it held in memory; fetches already under way may go on for up to 5 seconds. Messages then come without pictures; those already stored stay.

### The list

**Settings**, **Webhooks** in the panel lists every webhook, with its channel, who made it and when it was last used, and can delete one. Deleting stops it at once and keeps its messages. **Logs** records who made, changed and deleted them, never their addresses.

## Bots

A bot is a program that takes part in the server as a member: it reads and writes in the channels it can see, and with roles it can moderate. It can't join voice. People with **Manage server** make bots in the app, which shows a bot's token once. Whoever has the token is the bot, with all its roles, so treat it as a password.

- **Nothing to set up on the server.** A bot connects to the app port as the apps do, and needs neither an Invid account nor the server password. It doesn't count towards the user limit. A server can have 50.
- **What it can read.** Messages stay encrypted, and the server gets no keys because of a bot. The program that runs the bot does: whoever runs it can read every channel the bot can see. Hide a channel from the bot with the channel's permissions.
- **Names.** A bot can't be given the name of someone who is on the server then, nor of what acts by itself in **Logs** ("panel", "anti-spam", "AFK timeout"). A person can still join under a bot's name later, or take it as a nickname. What a bot did is marked in **Logs** with "(bot)", which tells the two apart.
- **Roles.** Give a bot only the roles it needs, under **People**, **Roles** or in the app. Not even with **Admin** can it manage bots or webhooks, or use a privilege key.
- **Who has the token.** Whoever was told a bot's token may have kept it, so the server treats it as theirs. **Settings**, **Bots** shows who that is. The token stops working by itself, and the bot needs a new one, when
  - someone else has the bot do more than this person may: with a role, a permission or a channel that this person doesn't have, or by taking one of theirs away that the bot has;
  - someone else brings the bot's highest role level with this person's or above it, also by moving roles about; or
  - this person is banned, leaves the server or loses **Manage server**.

  The bot stays, with its roles. Whoever made the change is told, and **Logs** says why. An Admin's bots are not affected while they are an Admin.
- **Channel permissions end tokens too.** Someone who hides a channel from everyone but a role the bot has, or takes a permission from **@everyone** that the bot has through a role, ends the token of that bot if whoever has it isn't in on it. **Manage channels** is enough to do that. It doesn't happen to the bots of an Admin, and channels make no difference to those of someone with **Manage channels**, who could let themselves in anyway. So have an Admin ask for the token of a bot that works in hidden channels.
- **Getting a new token.** An Admin always can, or someone with **Manage server** who may do everything the bot may, sees every channel it sees (or has **Manage channels**) and has a role above the bot's.
- **Before you take someone's rights away,** look at which bots they have the token of. A person who may manage roles can give their own bot any role that they may give to others. And if they give up a role themselves that their bot has too, they keep what it allows through the bot, until someone else asks for a new token. If in doubt, ask for one.
- **If a token leaks,**
  1. Ask for a new one in the app. The old one stops working at once and whoever used it is disconnected.
  2. Remove the bot's devices that aren't yours: with the new token, in the app, or one by one under **Settings**, **Bots** in the panel, where a device can be removed once it isn't connected. Until then, whoever has one may still open what they got hold of.
  3. Check **Invites** for ones the bot made, and **Roles** and **People** for roles it gave. Both stay as they are, and so do the bot's invites, which keep working after a new token.

  If you aren't sure, delete the bot and make another. That also ends its invites, but not what it changed.
- **Commands.** A bot can offer slash commands, which people use in the chat. **Use bot commands** under **Roles** decides who may, and a channel's permissions decide where; at first everyone may, everywhere the bot can see. Invid Desktop 1.19.0 and older don't know this permission: once it is set for a role in a channel, they can't change that role's permissions in that channel, as with **Watch together**. Use the panel or a newer app for that. The server can tell who used which command, but not what they wrote with it.
- **To remove one,** delete it, in the app or under **Settings**, **Bots** in the panel. A bot can't be kicked, banned or muted. It is disconnected at once, and its messages stay.

**Logs** records who made, renamed and deleted bots or asked for a new token, and when a token stopped working and why, never the token.

## Admins

Enter a privilege key in the app (right-click the server name, **Use privilege key**) to become an admin. The first key is shown on the panel's Overview until it is used. Make more under **Privilege keys**, or on the command line with `invid-voice privilege-key "for Sam"`. The Admin role can also be given and taken under **People**, **Roles**.

Admins create, rename, reorder and delete channels and categories, move, kick, server-mute, time out and ban people, manage roles and channel permissions, and delete or pin any message, from the app or the panel. Other roles can be given some of these (see **Roles** above). Every such action is listed under **Logs**. Anyone can also leave the server from the app (**Leave server** in a channel's More menu): their roles and devices go, they drop out of the member list until they connect again, and **Logs** records it. Bans and time-outs stay. The last person with **Admin** can leave too; the panel can still give the role to someone else.

## Windows: where it is installed

Setup (or `install.ps1 -InstallDir <folder>`) installs to `C:\Program Files\Invid Voice Server` unless you choose another folder. The data is always in `C:\ProgramData\InvidVoice`.

The program runs as SYSTEM in service mode and from the update task, so nobody but administrators may change it. Program Files is already like that. A folder elsewhere becomes a container that everyone can read and only administrators and SYSTEM can change, with the program in `program` inside it; the installer's and updater's working folders (`program.new`, `program.old`, `program.update`) sit beside it, so they are covered too. Setup and `install.ps1` refuse a folder:

- on a network share, a removable drive or a drive that isn't NTFS;
- in Windows, `Users`, ProgramData or `Program Files (x86)`;
- that already exists, unless it is empty and already only administrators may change it (pick a new folder: the installer makes it, and any missing folders above it, for administrators only, and stops if someone else made one first);
- below a folder that someone other than administrators, SYSTEM or TrustedInstaller owns or may delete, rename or re-permission (a folder a user made on `D:\`, for example). An update checks the container is still administrators-only and stops if it isn't.

The folder is kept in `HKLM\SOFTWARE\Invid\Voice Server` (`InstallDir`), which updates, Setup and the uninstaller read. An update stays in the same folder; to move an install, uninstall it (the data is kept) and install again. The install also adds **Invid Voice Server** to **Installed apps**: uninstalling there runs `uninstall.ps1 -Pause`, which asks for administrator rights and leaves its window open until Enter.

## Windows: service or tray

The server runs in one of two modes, chosen when you install (`install.ps1 -Mode Service` or `-Mode Tray`; without `-Mode` a new install asks):

- **Service** (default): the Windows service **Invid Voice Server** (`InvidVoiceServer`). It starts with the machine and runs whether or not anyone is signed in. It runs as LocalSystem, as in earlier versions.
- **Tray**: the tray icon runs the server itself, hidden, as the signed-in account, and only while that account is signed in. Signing out, or **Quit tray**, stops it. Use it on a desktop PC you sit at; use the service on a machine that should serve around the clock.

Both modes use the same data folder, `C:\ProgramData\InvidVoice`, so switching keeps everything. Only SYSTEM (which runs the service) and administrators may open it. In tray mode the tray's account is added; switching back to the service, or uninstalling, takes it off again, and switching back also gives administrators back ownership of what that account created. Before it changes ownership the switch checks the folder for links and junctions and stops, changing nothing, if it finds any (the recursive repair would follow them out of the folder).

**The tray icon** starts at every sign-in (hidden: from Windows 10 1809 / Server 2019, build 17763, through `conhost.exe --headless`, so no window flashes; on older builds PowerShell hides its own window, which may flash for a moment) for the account the installer set it up for (`-User`; by default whoever is signed in to the desktop the installer ran on, also when an administrator elevated the window for them). It is also in the Start menu as **Invid Voice Server**, to bring it back after **Quit tray**. Its menu shows the state (Running, Starting, Stopped) and version, and has **Open panel**, **Start**, **Stop**, **Restart**, **Start when I sign in** (per account), **Open logs folder**, a switch to the other mode, and **Quit tray**. The icon's dot is green while the server runs, amber while it starts or stops, grey when it is stopped. **Open panel** opens the address the panel listens on, also after you move it and restart, and in tray mode the icon tells Running from Starting by whether that address answers. The tray does not open the database; the server writes the address to `state\panel.json` in the program folder when it runs as a service, and to `panel.json` in the data folder when the tray runs it. Without that file the tray uses `http://127.0.0.1:9988`. In tray mode that is also what other accounts' trays use, as they can't read the data folder.

- In service mode the icon controls the service. The installer gives the tray's account the right to start, stop and query this one service (an entry in the service's permissions, `sc sdshow InvidVoiceServer`), so the buttons work without a UAC prompt each time and the account gets no other administrator rights. If Windows refuses that change the installer only warns, and Start and Stop in the tray then need administrator rights. Other accounts that open the tray from the Start menu see the state, but Windows refuses their Start and Stop.
- In tray mode the icon runs the server and restarts it if it stops by itself (after 5, 10, 20 seconds and so on); after 5 stops in 10 minutes it leaves it stopped and says so. Its output goes to `logs\server.log` in the data folder.

**Switching** keeps the server running in the old mode if anything goes wrong:

- **From the panel**, under Settings, **Service**: when the server runs as a service, **Run from the tray instead** asks a helper (the scheduled task `\Invid Voice Server\Switch mode`, which runs as SYSTEM and which only SYSTEM and administrators may see or start) to do it. The helper checks that the tray's account is signed in, stops the service, starts that account's tray and waits for the server to answer; only then does it remove the service. If the server does not come up, it starts the service again. The panel stops answering for a few seconds and then asks you to sign in again. The result is shown on the panel and as a notification from the tray icon. No password is typed into the panel and the panel sends only the mode's name.
- When the server runs from the tray, it has no administrator rights, so the panel cannot install a service. Use **Run as a Windows service** in the tray menu (Windows asks for administrator rights), or run in an elevated PowerShell:

  ```powershell
  & "C:\Program Files\Invid Voice Server\invid-voice.cmd" service mode service
  ```

- From the command line, in an elevated PowerShell: `service mode tray` (add `--user <account>` to change whose tray runs it) or `service mode service`.

`invid-voice service status` shows the mode, the account and the service's state; In service mode, `service start`, `stop` and `restart` control the service (the tray's account may run these unelevated), and `service enable` and `disable` (elevated) choose whether it starts with the machine. In tray mode they refuse and point to the tray menu. On Linux the same `status`, `start`, `stop`, `restart`, `enable` and `disable` act on the systemd unit (as root), and the panel's Settings show the unit's state and whether it starts at boot, with the `systemctl` command to change that.

## Updating and removing

### Automatic updates

From 0.5.2 the server updates itself. Every 6 hours, and 15 minutes after the machine starts, a privileged check reads `https://updates.invid.au/voice-server/stable-v1.json` (servers before 1.1.0 read `latest.json`):

- On Linux, the systemd timer `invid-voice-update.timer` starts `invid-voice-update.service`, which runs `invid-voice update run` as root.
- On Windows, the scheduled task `\Invid Voice Server\Update` runs `update.ps1` from the program folder as SYSTEM.

The feed is signed with an Ed25519 key whose public half is built into the server (`KEY` in `native/control/src/update.rs`). The check refuses a feed whose signature doesn't match, a version that isn't newer than the one running, and a package that isn't under `voice-server/<version>/`. It downloads the package for this platform, checks its size and SHA-256 against the signed feed, unpacks it and checks the `VERSION` inside. Only then does it run that package's own installer, as you would by hand (below). The installer stops the server, swaps the program files, starts the new version, and puts the old one back if the new one doesn't answer. Everyone connected drops for a moment while it restarts.

| | Linux | Windows |
| --- | --- | --- |
| Status | `/var/lib/invid-voice/update-status.json` | `state\update.json` in the program folder |
| Log | `journalctl -u invid-voice-update` | `C:\ProgramData\InvidVoice\logs\update.log` |
| Check by hand | `sudo invid-voice update run` | the tray's **Check for updates…** |

**Settings > Updates** in the web panel shows the version, what the last check found, and **Install updates automatically** (on by default). With it off, a newer version is only offered: **Install** there, or the tray's menu, installs it. **Check now** checks at once: on Linux through the path unit `invid-voice-update.path`, which watches `update-request.json` in the data folder, and on Windows in service mode by starting the task. In tray mode the panel's server runs without administrator rights, so use the tray's **Check for updates…**, which asks Windows for them. An update that fails is tried again a day later, or straight away when you ask. `invid-voice update check` says whether there is a newer version without installing it.

Servers before 0.5.2 don't update themselves: install 0.5.2 by hand once.

### By hand

Run the new package's installer; it replaces the program files and keeps the data, and on Windows keeps the mode and the tray's account unless you pass `-Mode` or `-User`. On Windows it first checks that it runs in 64-bit PowerShell, that the package is complete, that its `invid-voice.exe` runs and may replace the installed version, that the data folder passes its checks, and that `-User` names a real account, and only then stops the server. The new files are staged in `Invid Voice Server.new` (`program.new` in a chosen folder) and the old ones kept as `Invid Voice Server.old` until the new server answers; if anything fails after the stop, the old files go back and the server runs again as a service (whatever mode it had), and the installer says why. The firewall gets port rules and a program rule for `invid-voice.exe` (rules an older install made for `node.exe` and `invid-relay.exe` are removed); the shortcut, sign-in entry, firewall rules, the tray's service rights, the panel's switch task and the update task only warn if they fail. The update task is made once and kept by later installs, because replacing it would stop an update that is running it. To remove: `sudo /opt/invid-voice/uninstall.sh` (which also removes the update timer and units), or on Windows **Installed apps** or `uninstall.ps1` in the program folder, which removes the service, the tray (its sign-in entry, Start menu shortcut and scheduled tasks, the update task among them), the firewall rules, the program files (and a chosen folder's container once it is empty) and the Installed apps entry. Add `--purge` (`-Purge` on Windows) to delete the data too.

## Capacity

Voice at 64 kbps costs roughly 64 kbps up per speaker and 64 kbps down per listener per speaker. A 1080p screen share is up to about 4 Mbps per viewer. The relay forwards encrypted streams. Account for packet overhead and the number of viewers.
