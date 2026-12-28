# Invid Voice Server 1.11.0

Works with Invid Desktop 1.14.0. Older desktop apps keep working as before.

- **Rename the server from the app.** People with **Manage server**, and Admins, can change the server's name and its default name colour from the new **Server settings** page in Invid Desktop 1.14.0. Connected apps follow at once, as they do when you save them in the panel. **Logs** records who changed them, and to what.
- **Server names are cleaned as other names are.** A name saved in the panel, from the app or with `invid-voice set serverName` loses control characters and invisible characters before it is trimmed and its length is checked, as channel and role names already do. A name with nothing else in it is refused. Names already saved stay as they are until they are next saved.

## After updating

You don't have to do anything. The panel's **Settings** still changes the name and name colour, and is still the only place for the server's password, the user limit, upload limits, anti-spam, network settings and encryption.

## Database and going back

The database stays on schema 17, the same as 1.7.0 to 1.10.0, and nothing new is stored. The installer still refuses to install an older version over a newer one, and an older server updates itself again while automatic updates are on.

## Protocol additions

Protocol stays 2. The addition is an optional feature that the server lists in `GET /api/info`, and an app should use it only when it is listed.

| Feature | Adds |
| --- | --- |
| `server.update` | The `server.update` request: `name`, `nameColour` or both, answered with the whole `server` object |

It needs `server.manage`, and is limited to ten requests a minute for each person. A change sends the existing `server` event to everyone connected. The details are in `docs/protocol.md`.

## What was checked

- **Automated tests** of the server passed on Debian 13: the tests of the server and relay, the Node tests (142 passed, 2 skipped), and 19 of the scripts that drive the built server.
- **Renaming end to end** between Invid Desktop's test clients and a real server: someone with **Manage server** changed the name and the name colour and three connected apps followed, the colour was cleared, a name that is too long and someone without the permission were refused, and so was asking too often.

## Not yet checked

- Nothing here was run on a Windows server by hand.
- The script that tests signed updates, `update.mjs`, was not run on the development machine for this change; the release's own rehearsals install and update the built packages.
- One of the scripts that drive the built server, `panel-manage.mjs`, fails now and then, with and without these changes. The cause is not known.
- Updating from 1.10.0 on a live server was not watched.
