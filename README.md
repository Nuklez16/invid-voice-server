# Invid Voice Server

A self-hosted voice server for [Invid Desktop](https://invid.au). Node manages channels, encrypted history, permissions and the web panel. A Rust relay handles QUIC streams and encrypted media. Protocol 2 requires Invid Desktop 0.6.0 or later; older apps cannot connect, and Invid Desktop 0.6.0 cannot connect to older servers. The hybrid post-quantum MLS suite comes from pinned release-candidate libraries and has not yet had an independent cryptographic audit.

People connect from Invid Desktop under **Connections**, then **Connect**. They appear under their Invid account name: the app shows the server a short-lived pass signed by Invid.au, so nobody can pose as someone else and your server never sees their Invid session.

## Install

Download a package from the releases page.

**Debian 12 or 13 (x64)**

```sh
tar -xzf invid-voice-server-<version>-linux-x64.tar.gz
cd invid-voice-server-<version>-linux-x64
sudo ./install.sh
```

**Windows 10/11 or Windows Server 2019 or later (x64)**: run `invid-voice-server-<version>-win-x64-setup.exe`. It asks where to install (Program Files by default) and how the server runs, installs it, and ends with the setup code and a button to open the web panel. It also updates an existing install, keeping its folder and mode. Remove it from **Settings > Apps > Installed apps**.

Or, without the wizard, unpack the zip and in an elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1              # asks how to run it
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Tray   # or -Mode Service
powershell -ExecutionPolicy Bypass -File .\install.ps1 -InstallDir 'D:\Invid Voice Server'
```

On Windows the server runs either as a **service** (the default: it runs whether or not anyone is signed in) or from the **tray** icon, as you, only while you are signed in. Either way a tray icon shows whether it is running and starts, stops and restarts it; you can switch modes later from the panel's Settings or the tray menu.

The installer registers a service (or sets up the tray), starts the server and prints a **setup code**. Open the web panel (`http://127.0.0.1:9988` on the server), enter the code and choose a panel password. The panel then shows the address to give people and a **privilege key** that makes you an admin when you enter it in the app.

Open these ports to the internet:

| Port | Use |
| --- | --- |
| 9987/tcp | The app connects here (TLS) |
| 9987/udp | QUIC control, text, voice and screen sharing |

See the [operating guide](docs/operating.md) for domains and certificates, updates, backups and troubleshooting.

## Channel audio

Channel managers can choose **Voice** (mono speech) or **Music** (stereo) and the Opus bitrate for each voice channel in the desktop channel editor or server panel. The mode applies when each person next joins; bitrate changes apply immediately. People already connected should rejoin after a mode change. Existing channels start in Voice mode.

The server announces the mode but cannot enforce it on end-to-end encrypted audio. Older desktop apps may keep their own audio profile and may not follow the channel mode. A new desktop connected to an older server uses mono Voice. Microphone processing and devices remain individual settings.

## Channel passwords

A voice channel other than the default can have a password, set or removed in the desktop channel editor or the server panel. Joining it then needs the password, except for people who can manage channels, people already inside, people returning to the place kept for a dropped connection, and people moved in by someone allowed to move them. Adding or changing a password removes nobody. The server keeps only a scrypt hash and never sends it out. Desktop apps that predate 1.4.0 can't enter a password, so their users can only be moved in.

## Development

Development requires Node.js 24 or newer, a Rust toolchain with Cargo, CMake and a C compiler.

```sh
npm ci
npm run build:relay          # builds the pinned Rust relay into bin/
npm run build:panel
npm run dev                  # data in ./.data, panel on http://127.0.0.1:9988
npm test
npm run typecheck
npm run package              # dist/*.tar.gz and dist/*.zip
```

`npm run dev:panel` serves the panel with hot reload on port 1430 against a running server.

## Releasing

The Release packages workflow builds the native packages for review. Promotion runs on the release machine. See the [release checklist](docs/release-prompt.md) for the package and upgrade checks. The local publisher uses the AWS CLI and a release env file at `/root/.config/invid/release.env` by default. Set `INVID_RELEASE_ENV` to use another file and keep it readable only by its owner.

| Name | Value |
| --- | --- |
| `R2_ACCOUNT_ID` | Cloudflare account of the `invid-desktop-updates` bucket |
| `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | The Access Key ID and Secret Access Key of an R2 API token with Object Read & Write on that bucket. R2 takes the S3 protocol, so uploads go through the AWS CLI pointed at R2; nothing goes to Amazon. |
| `INVID_SERVER_UPDATE_KEY` | The update signing key: Ed25519, PKCS#8 PEM, base64 on one line |

Keep a backup of the signing key. Installed servers accept only updates it signs, and its public half is `UPDATE_PUBLIC_KEY` in `src/updater.ts`.

`publish:update` verifies the reviewed artifact and signed envelope before uploading. It verifies each package through the public origin before publishing the GitHub release and promoting `voice-server/stable-v1.json`. The publisher verifies that `voice-server/latest.json` still serves the same signed 1.0.0 bridge. See [Automatic updates](docs/operating.md#automatic-updates).

To connect without Invid.au, point the server at a key you control: `node src/main.ts --data ./.data --keys ./my-keys.json`, where the file is a JWKS like the one `test/helpers.ts` writes.

## Layout

```text
src/
  main.ts          Command line: run, setup-code, privilege-key, reset-panel-password, service
  service.ts       Service or tray mode, systemd status, and switching between them
  app.ts           Wires everything together; restarts in place
  store.ts         SQLite: settings, channels, categories, text, members, roles, bans, keys, audit log
  auth.ts          Voice pass verification, password hashing, permissions
  hub.ts           Live state and every action: sessions, presence, text, admin
  nativeRelay.ts   Supervises the relay and binds device sessions
  nativeRooms.ts   Coordinates MLS rosters and media permissions
native/            Rust QUIC relay
  clientServer.ts  The app's port: /api/info, /api/session, /api/ws, /rtc proxy
  panelServer.ts   The web panel's API and static files
  tls.ts           Self-signed, Let's Encrypt or supplied certificate
panel/             Web panel (Preact + Vite)
packaging/         Package builder, pinned downloads, installer scripts, tray script and icons
test/              Node fixtures including the QUIC peer in native/examples/
docs/protocol.md   What the app and server say to each other
```
