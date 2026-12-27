# Invid Voice Server 1.9.0

Works with Invid Desktop 1.12.0. Older desktop apps keep working as before.

- **The tray menu opens the right panel address.** After the web panel's address or port changed, the tray icon, the installer and the setup scripts still opened the old one. The server now records where its panel is listening, and they read that. `invid-voice panel-url` prints it.
- **Invites carry the public address.** Under **Settings**, **Public address** now takes an IP address or a domain name, with a port if your router uses one other than the app port. Invites made in Invid Desktop 1.12.0 and in the panel use it in place of the address the person happened to connect through.
- **Opening an invite while connected.** Someone already connected who opens an invite to this server is taken to the invite's channel. This spends no use of the invite.
- **Status emoji from another server.** A status that uses a server emoji this server doesn't have is shown without the emoji, and is left out if the emoji was all it had.

## After updating

If people connect from outside your network, enter the server's public address under **Settings**. The server can't find it out by itself. Until you do, invites work as before: they carry the address their maker connected through, and the panel warns when that address only works on the server's own network.

## Database and going back

The database stays on schema 17, the same as 1.7.0 and 1.8.0. The installer still refuses to install an older version over a newer one, and an older server updates itself again while automatic updates are on.

## Protocol additions

Protocol stays 2. Both additions are optional features that the server lists in `GET /api/info`, and an app should use one only when it is listed.

| Feature | Adds |
| --- | --- |
| `server.address` | `address: { host, port }` on the `server` object in `hello` and in the `server` event, when a domain or public address is set |
| `invite.open` | The `invite.open` request, which answers with the invite's channel for someone already connected |

`invite.open` can be refused with `invite_invalid` or `slow_down` (ten a minute for each person). The details are in `docs/protocol.md`.

## What was checked

- **Automated tests** of the server passed on Debian 13: the server and relay tests, the Node tests (142 passed, 2 skipped), and the scripts that drive the built server.
- **The Linux installer** was rehearsed with a package assembled by hand from this code.
- **The tray's address lookup** was run under PowerShell 7 on Linux against sample files.

## Not yet checked

- Nothing here was run on a Windows server by hand: the tray menu after a panel address change, and the installer opening the panel.
- The panel's changed **Settings** and invite screens were not looked at in a browser.
- `invite.open` and the public address were tried between test clients and local servers only, not with a released Invid Desktop against a server on the internet.
- Updating from 1.8.0 on a live server was not rehearsed.
