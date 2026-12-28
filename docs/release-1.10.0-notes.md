# Invid Voice Server 1.10.0

Works with Invid Desktop 1.13.0. Older desktop apps keep working as before, and keep showing a server's initials.

- **Server icon.** A server can have its own picture, which Invid Desktop 1.13.0 shows on its server rail in place of the server's initials. Set it under **Settings**, below the server's name: **Upload**, **Replace** and **Remove**. It changes at once and connected apps follow. People with **Manage server**, and Admins, can also change it from the app. **Logs** records who set or removed it.
- **App version and operating system.** Invid Desktop 1.13.0 tells the server its version and operating system, such as `1.13.0` and `Windows 11 24H2`, and the server passes them on in **Client info** to everyone who can open it. They are kept in memory while the app is connected, and are not stored.

## Icon sizes and ideal settings

| | |
| --- | --- |
| Shape | Square |
| Size | 512 × 512 pixels works best. Use at least 128 × 128 |
| File type | PNG, JPEG, WebP or GIF |
| File size | Up to 256 KB |

The app shows the icon at 44 pixels a side on the rail, with rounded corners. Keep the subject in the middle with some space around it, and avoid small text and thin lines. Use PNG for flat art and transparency; the app's dark background shows through transparent parts. Use JPEG or WebP for photos. The server keeps the picture as it is given: it does not resize or crop it. The icon counts towards the storage limit, as category icons do.

## After updating

You don't have to do anything. Until you set an icon, apps show the server's initials as before.

## Database and going back

The database stays on schema 17, the same as 1.7.0 to 1.9.0. The icon is one settings row and one file in the data folder, so a copy of the data folder includes it. The installer still refuses to install an older version over a newer one, and an older server updates itself again while automatic updates are on.

## Protocol additions

Protocol stays 2. Both additions are optional features that the server lists in `GET /api/info`, and an app should use one only when it is listed.

| Feature | Adds |
| --- | --- |
| `server.icon` | `icon` on the `server` object in `hello` and the `server` event, and `GET`, `PUT` and `DELETE /api/server-icon` |
| `client.info` | The `client.info` request, and `version` and `os` in what `member.info` answers |

Changing the icon from an app needs `server.manage`, and is limited to ten changes a minute for each person. The details are in `docs/protocol.md`.

## What was checked

- **Automated tests** of the server passed on Debian 13: 198 tests of the server and relay, the Node tests (142 passed, 2 skipped), and all 20 scripts that drive the built server.
- **The icon end to end** between test clients and a real server: someone with **Manage server** set it, everyone connected was told and fetched it, an Admin replaced it, someone without the permission was refused, and it was removed.
- **The panel's icon control** was tried in a headless browser: upload, replace, remove, a file that is too large and one that is not a picture.

## Not yet checked

- Nothing here was run on a Windows server by hand.
- A server going back to 1.9.0 with an icon set was not run; from the code, 1.9.0 ignores it.
- One of the scripts that drive the built server, `panel-manage.mjs`, fails now and then, with and without these changes. The cause is not known.
- Updating from 1.9.0 on a live server was not watched.
