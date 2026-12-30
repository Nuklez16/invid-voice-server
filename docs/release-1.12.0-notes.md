# Invid Voice Server 1.12.0

Works with Invid Desktop 1.17.0. Older desktop apps keep working as before.

- **The right mute for people on two devices.** Someone connected from two devices was shown with the mute and deafen of whichever device they used last, so they could look unmuted while muted in voice, or the other way round. Everyone now sees those of the device that is in voice. Someone in voice on no device is still shown as the device they used last.

## After updating

You don't have to do anything. Voice was already on one device at a time, and still is.

## Database and going back

The database stays on schema 17, the same as 1.7.0 to 1.11.0, and nothing new is stored. The installer still refuses to install an older version over a newer one, and an older server updates itself again while automatic updates are on.

## Protocol additions

Protocol stays 2. The addition is an optional feature that the server lists in `GET /api/info`.

| Feature | Adds |
| --- | --- |
| `voice.device` | With several devices connected, `muted` and `deafened` in `presence` are those of the device in voice |

## What was checked

- **Automated tests** on Debian 13, before the version number was changed: the tests of the server and relay, and 18 of the scripts that drive the built server.
- **Two devices end to end** with Invid Desktop's test clients and a real server: voice moved from a muted device to one that wasn't, and stayed muted for everyone.

## Not yet checked

- Nothing here was run on a Windows server by hand.
- The scripts that test certificates (`acme.mjs`) and signed updates (`update.mjs`), and the Node tests, were not run on the development machine for this change.
- Updating from 1.11.0 on a live server was not watched.
