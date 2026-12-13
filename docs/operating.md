# Operating guide

## What runs

One service, `invid-voice` (Linux) or **Invid Voice Server** (Windows). It keeps `livekit-server` running as a child process, serves the app on one TLS port and the web panel on another.

| | Linux | Windows |
| --- | --- | --- |
| Program files | `/opt/invid-voice` | `C:\Program Files\Invid Voice Server` |
| Data | `/var/lib/invid-voice` | `C:\ProgramData\InvidVoice` |
| Logs | `journalctl -u invid-voice` | `C:\ProgramData\InvidVoice\logs` |
| Command | `invid-voice` | `invid-voice.cmd` in the program folder |

The data folder holds `voice.db` (channels, text, people, settings), the certificate in `tls/` and the generated `livekit.yaml`. Back up the whole folder.

Messages, attachments and channel files are encrypted end to end by the apps, so `voice.db` and `files/` hold ciphertext, public keys and wrapped keys, not anything readable (messages from before encryption excepted). The database runs with `secure_delete`, so deleted messages, keys and secrets are overwritten rather than left in free space in the file. The panel's setup code and the first privilege key are removed from it once setup is done (the key is shown on the Overview until it is used or the server restarts) or once any privilege key is redeemed. The panel password is an scrypt hash (N=2^17); older hashes keep working.

**Encryption** under Settings has one switch, **Let newcomers read history straight away**, off by default. Normally someone new to a channel gets the keys to its history from another member who is online. With the switch on, the server keeps a history device of its own whose keys can read text history (not voice), so newcomers read it at once; you, or anyone who gets the data folder, could read it too, and apps say so in the channel header. Turning it off deletes that key.

App sessions last only as long as the connection: a session ends when the app disconnects normally, when the person connects from somewhere else, or two minutes after a dropped connection (long enough to reconnect). After that the app signs in again with a fresh voice pass from Invid.au, which it does by itself. To move a server, install on the new machine, stop the service, copy the folder across and start it.

## The web panel

The panel listens on `127.0.0.1:9988`, so only the server itself can open it. From your own computer use an SSH tunnel:

```sh
ssh -L 9988:127.0.0.1:9988 you@your-server
```

and open `http://127.0.0.1:9988`. To reach it over the network instead, set **Listen address** to `0.0.0.0` under Settings and restart; it is then served over HTTPS with the server's certificate, and your browser warns once if that certificate is self-signed. Use a long panel password and restrict the port in your firewall.

**Start, Stop and Restart** on the Overview act on voice only. Stopping it drops everyone from their channel; they stay connected and text keeps working. **Restart server** under Settings restarts everything and is needed after changing ports, the certificate or the panel address.

**Roles** lists the server's roles, highest first. Everybody has **@everyone**, whose permissions are what people get by default; **Admin** is always at the top and has every permission. Add a role, then **Edit** it to choose its colour, whether it shows apart in the member list, whether anyone can mention it, and its permissions, grouped into server permissions (managing channels, kicking, moving, muting and timing out, banning, managing roles, anti-spam settings) and channel permissions (seeing a channel, joining, speaking and sharing a screen in voice, sending, attaching, reacting, mentioning @everyone, managing messages, bypassing slow mode, starting threads). **Up** and **Down** set the order: someone can only manage roles, and kick, ban, mute, move or time out people, below their own highest role. Deleting a role takes it from everyone who had it, with its channel permissions. Give people roles under **People** with **Roles** (Admin is one of them).

**Channels**, **Edit** sets a channel's **Description** (shown in the app's channel info, line breaks kept), its **Category**, and for a voice channel its **User limit**: the most people in it at once, 0 for no limit. A full channel turns newcomers away, but people who can manage channels (and so Admins) still get in, as does anyone moved there, and someone whose connection dropped gets back in to their seat. The same fields are there when you add a channel. **Categories**, below the channel list, holds the headings the app groups channels under: add one with a name and an icon, change either and **Save**, or delete it (its channels stay, without a category). **Edit** also sets **Slow mode** (how long each person waits between messages, in the channel and its threads) and **Permissions in this channel**: pick @everyone or a role and set each permission to *From roles*, *Allow* or *Deny*, then **Save channel permissions**. A role's setting wins over @everyone's. Denying **View channel** to @everyone and allowing it to a role makes a private channel: nobody else sees it, its messages or its files, and its encryption keys are changed so people who lose access can't read what comes next. Admins always see everything.

**Anti-spam** under Settings sets how many messages a person may send in 10 seconds (default 8), how many people and roles one message may mention (default 10), how many attachments a person may send in a minute (default 10), and how many minutes someone new waits before posting (default 0; people with a role don't wait). 0 switches a limit off. Three refusals for going too fast within a minute time someone out of text for 5 minutes; they can still read and talk. Automatic time-outs are listed under **Logs** as by `anti-spam`.

People can be connected from up to five devices at once (the People tab says how many); voice follows whichever device joined last.

**Emoji** holds the server's custom emoji: give each a shortcut such as `gg` and an image, and everyone can type `:gg:` in chat. **Chat uploads** under Settings sets the largest image, video and sound people can send in chat (0 refuses that kind); they share the file storage limit with channel files.

Forgot the panel password: run `invid-voice reset-panel-password` on the server, restart the service and set up again with the code it prints. Channels and history are untouched.

## Addresses and certificates

- **By IP address** (default): people type the IP. The server makes its own certificate and the app shows its fingerprint the first time; compare it with the one on the panel's Overview. Reinstalling without the data folder makes a new certificate, and apps that connected before will warn that the server's identity changed.
- **By domain with Let's Encrypt**: point the domain at the server, open port 80, choose **Let's Encrypt** under Settings, enter the domain and restart. The certificate renews itself 30 days before it expires.
- **Your own certificate**: choose **My own certificate files** and give the full-chain and key paths. The service account needs to read them.

If a certificate cannot be loaded the server falls back to the self-signed one, logs it at error level (`CERTIFICATE PROBLEM`), and the Overview shows a warning saying why (`warnings` in the overview data). If a Let's Encrypt renewal fails while the current certificate is still valid, that certificate stays in use, the failure is logged (`CERTIFICATE RENEWAL FAILED`) and shown on the Overview, and renewal is tried again every hour. A renewed certificate is applied to both the app's port and the panel (when it is on HTTPS) without a restart.

The app's port (and the panel, when it is on HTTPS) accepts only TLS 1.3 with the post-quantum hybrid key exchange X25519MLKEM768. Invid Desktop and current Chrome, Edge and Firefox support it; older browsers, `curl` built against older OpenSSL, and TLS-inspecting proxies or load balancers that cannot do it will fail the handshake. Put nothing that terminates TLS in front of the server. The server's own outbound connections (Let's Encrypt, fetching keys from invid.au) use Node's defaults.

If the server is behind NAT, forward 9987/tcp, 7882/udp and 7881/tcp. LiveKit finds the public address by itself; when people connect but hear nothing, set **Public IP address** under Settings and restart.

## Admins

Enter a privilege key in the app (right-click the server name, **Use privilege key**) to become an admin. The first key is shown on the panel's Overview until it is used. Make more under **Privilege keys**, or on the command line with `invid-voice privilege-key "for Sam"`. The Admin role can also be given and taken under **People**, **Roles**.

Admins create, rename, reorder and delete channels and categories, move, kick, server-mute, time out and ban people, manage roles and channel permissions, and delete or pin any message, from the app or the panel. Other roles can be given some of these (see **Roles** above). Every such action is listed under **Logs**.

## Updating and removing

Run the new package's installer; it replaces the program files and keeps the data. To remove: `sudo /opt/invid-voice/uninstall.sh` or `uninstall.ps1` in the program folder. Add `--purge` (`-Purge` on Windows) to delete the data too.

## Capacity

Voice at 64 kbps costs roughly 64 kbps up per speaker and 64 kbps down per listener per speaker. A 1080p screen share is up to about 4 Mbps per viewer. LiveKit forwards streams rather than mixing them, so CPU use is low; bandwidth is the limit to plan for.
