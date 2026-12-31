# Invid Voice Server 1.13.0

Works with Invid Desktop 1.19.0, which is needed to make webhooks and to read their messages. Older desktop apps keep working as before, with the limits under Older apps.

- **Webhooks.** A webhook lets another program, such as a build server or a monitor, post in one channel. People with the new permission **Manage webhooks** make them in the app, which shows the webhook's address once. The address takes messages in Discord's format: text, a name for the message, and embeds. Whoever has the address can post, so treat it as a password. The panel lists every webhook and can delete one.
- **Pictures in webhook messages.** The server fetches the pictures a post names, so that members' apps don't have to and the sites never see members' addresses.

## After updating

You don't have to do anything if you don't want webhooks. The port they need is off until you choose one, and nobody but Admins gets **Manage webhooks** (`webhook.manage`), on new servers or existing ones. Give it to a role in the panel under **Roles**, **Edit**.

To use webhooks:

1. **Choose a port.** Under **Settings**, **Webhooks**, set **Webhook port (TCP)**, for example to 9989, and save. It works without a restart. 0 turns it off again.
2. **Open that port** for TCP in your firewall, and forward it on your router. The installers don't do this.
3. **Use a real certificate.** Most outside services refuse the server's self-signed certificate. Choose Let's Encrypt or your own certificate, which this port then uses too. The port takes TLS 1.3 only.
4. **Set your Public address or a domain** if you want pictures and the server is behind a router. See Pictures below.

`docs/operating.md` has every step, an example to try, and what each refusal means.

## The server can read a channel that has a webhook

Messages between people are encrypted by their apps, and the server can't read them. What a webhook posts reaches the server unencrypted, and the server encrypts it for the channel. For that it holds the channel's current text key, on a device of its own, the webhook device.

- **While a channel has a webhook, the server, and anyone who gets its data folder, can read what people write there** under the key it holds. Channels without a webhook are not affected.
- The key comes from the app of someone who can see the channel. Until one has given it, posts are answered with 503 and the panel shows the webhook as not ready.
- **Logs** records who gave the server each key, and when one was refused or dropped (`webhook.key`).
- When a channel's last webhook is deleted or moved away, the server deletes its key and asks apps to make a new one that it doesn't get.

## Pictures

**Show pictures in webhook messages** under **Settings**, **Webhooks** (`webhookPictures`) is on by default, but the server fetches nothing until it knows a public address of its own: one on the machine's network, or the one your domain or **Public address** leads to. Otherwise it could be sent to your own router by mistake. The panel says when the address is missing.

After that, **the server makes HTTP and HTTPS requests, on ports 80 and 443, to addresses that whoever posts to the webhook chooses.** It refuses private addresses and its own, but read **Pictures** in `docs/operating.md` if other machines trust this server, or your router answers on a public IPv6 address. To turn it off, clear the setting, or run `invid-voice set webhookPictures 0`.

Pictures are PNG, JPEG, GIF or WebP, up to 2 MB, six for each message. They are stored encrypted and count towards the file storage limit. Redirects are not followed, so addresses such as `https://github.com/name.png` give no picture.

## Older apps

Invid Desktop 1.18.0 and the phone app don't know webhook messages:

- They show them as unreadable, and don't count them as unread.
- When they make a new key for a channel, they leave the server's webhook device out. The server then asks an app that knows webhooks, and until one is connected, posts use the older key the server has, or wait if it has none.

## Other changes

These apply to every server, with or without webhooks.

- **New keys after changes in the panel.** When a change in the web panel takes a channel from someone (a role's or channel's permissions, or removing people), the server now asks apps for a new text key for it. Before, it did so only for changes made in the app.
- **Stopping is quicker.** The server waits about a second at most for background work when it stops or restarts. Before, a name lookup that hung could hold it up for longer.
- **Signing in after a restart.** When several people sign in at the same moment and the server has to load the signing key first, all of them now wait for it. Before, all but the first could be refused, which ended their session.

## Limits to know about

- A webhook has no picture of its own yet. A post can name one for its own message (`avatar_url`).
- GitHub's and Slack's own payload formats are not understood, only Discord's. From GitHub, post with a workflow step that sends Discord's JSON.
- Programs that know only TLS 1.2 can't connect.
- Files can't be sent, and webhooks can't post in threads.
- A webhook takes 5 posts in 2 seconds. A message, with its embeds, can be about 12 KB.
- The server checks a key it is given against what people wrote, but can't always tell a wrong one. `docs/e2ee.md`, under Wrong keys, says what is left. If webhook messages can't be read by anyone, look for `webhook.key` in **Logs**.

## Database and going back

The database moves from schema 17 to schema 18 when the new server first starts:

| Step | Change |
| --- | --- |
| 18 | New table `webhooks`; new column `kind` in `members`, which tells webhooks from people; new table `text_rekeys`, the channels a new text key was asked for |

Existing channels, roles and messages are not changed.

Server 1.12.0 refuses to open a schema 18 database, and the installer refuses to install an older version over a newer one. The installer copies the data folder before it updates. If the new server doesn't start properly, the installer puts the old program and that copy back by itself.

To go back later, you need that copy: the `data` folder inside `/var/lib/invid-voice-before-upgrade.*` on Linux and `C:\ProgramData\InvidVoice-before-upgrade-*` on Windows. Uninstall without removing the data, move the data folder aside, put the copy in its place, and install 1.12.0. Then switch off automatic updates under **Settings**, **Updates** straight away, or the server will update itself again. What was written after the update is not in the copy.

## Protocol additions

Protocol stays 2. The addition is an optional feature that the server lists in `GET /api/info`, and an app should use it only when it is listed.

| Feature | Adds |
| --- | --- |
| `webhook` | The `webhook.create`, `webhook.list`, `webhook.update`, `webhook.delete` and `webhook.token` requests, the `webhooks` event, the `webhook.manage` permission, the `webhook` capability, `kind: "webhook"` on a message's author, `pictures` on a message, and sealed messages of version 3 |

Requests, limits and what programs post are in `docs/protocol.md` under Webhooks, and the keys and the format of a sealed message in `docs/e2ee.md` under Webhook messages.

## What was checked

All of this was on Debian 13, before the version number was changed.

- **Automated tests**: those of the server and relay, the Node tests, and every script that drives the built server except the one for signed updates (`update.mjs`). They cover posting over HTTPS, also with `curl`, the limits, keys that are late, wrong or missing, and pictures from a host on the same machine.
- **The database step** from schema 17 to 18, with made-up records.
- **The release rehearsal**: this version installed over 1.0.0 on Debian 12 and 13 and Windows Server 2022 and 2025, after a failed start was put back, with the stored records unchanged.
- **Pictures from the internet**: a PNG from python.org was fetched over IPv4, stored, and opened again with the message's key. An SVG, a GitHub avatar link that redirects, and a name that leads to the machine itself were left out.
- **The core of Invid Desktop 1.19.0**, run without its window: one made a webhook and built its address as the app's Server settings page does, `curl` posted to that address, and another opened and checked the message, its name, an embed and two pictures. This also passed in a channel where two people had already written, and all of the app's other server checks (voice, screen share, moderation and the rest) passed against this server.
- **The core of Invid Desktop 1.18.0**, run without its window on a server with webhook messages in the channel: two of them connected, talked in voice and text, and came back after a restart.

## Not yet checked

- The panel's new parts were not opened in a browser.
- On Windows only the release rehearsal ran: it installs this version over 1.0.0 on Windows Server 2022 and 2025 and checks that it starts and keeps its records. Webhooks themselves were not tried on Windows.
- A real 1.12.0 data folder was not updated through the installer, and going back was not rehearsed for this version.
- Desktop 1.18.0 was tried only as described above, and the phone app not at all against this server.
- No outside service, such as GitHub Actions or Grafana, has posted to it over the internet, and the webhook port was not tried with a Let's Encrypt certificate from the real service.
- Signed automatic updates (`update.mjs`) were not run on the development machine for this change.
