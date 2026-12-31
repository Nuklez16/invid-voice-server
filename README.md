# Invid Voice Server

A self-hosted voice server for [Invid Desktop](https://invid.au). It is one Rust program, `invid-voice`, that manages channels, encrypted history, permissions and the web panel, and relays QUIC streams and encrypted media. Protocol 2 requires Invid Desktop 0.6.0 or later; older apps cannot connect, and Invid Desktop 0.6.0 cannot connect to older servers. The hybrid post-quantum MLS suite comes from pinned release-candidate libraries and has not yet had an independent cryptographic audit.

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

The installer registers a service (or sets up the tray), starts the server and prints a **setup code**. Open the web panel (`http://127.0.0.1:9988` on the server), enter the code and choose a panel password. The panel then shows the address to give people (set the one that works from outside as **Public address** under Settings) and a **privilege key** that makes you an admin when you enter it in the app.

Open these ports to the internet:

| Port | Use |
| --- | --- |
| 9987/tcp | The app connects here (TLS) |
| 9987/udp | QUIC control, text, voice and screen sharing |

If you turn on webhooks, also open the TCP port you chose for them ([operating guide](docs/operating.md#webhooks)).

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
npm run build:panel
# run the server: data in ./.data, panel on http://127.0.0.1:9988
cargo run --manifest-path native/Cargo.toml -p invid-control --bin invid-voice -- --data ./.data
cargo test --manifest-path native/Cargo.toml --locked --workspace
npm run typecheck
npm run package              # dist/*.tar.gz, dist/*.zip and the Windows setup
```

`invid-voice --help` lists the commands (`setup-code`, `privilege-key`, `panel-url`, `settings`, `set` and the rest); pass them after `--data ./.data`. `npm run dev:panel` serves the panel with hot reload on port 1430 against a running server.

The Node and TypeScript code in `src/` is the 1.0.0 server. It no longer ships; `test/` and `native/control/tests/*.mjs` use it as fixtures, so keep it. `npm start` and `npm run dev` still start that old server. `npm run build:relay` builds the standalone relay into `bin/`, which the Node tests in `test/` use, so run it before `npm test`. The checks CI runs, including the tests that drive the built programs, are in `.github/workflows/ci.yml`.

## Releasing

The Release packages workflow builds the native packages for review. Promotion runs on the release machine. See the [release checklist](docs/release-prompt.md) for the package and upgrade checks. The local publisher uses the AWS CLI and a release env file at `/root/.config/invid/release.env` by default. Set `INVID_RELEASE_ENV` to use another file and keep it readable only by its owner.

| Name | Value |
| --- | --- |
| `R2_ACCOUNT_ID` | Cloudflare account of the `invid-desktop-updates` bucket |
| `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | The Access Key ID and Secret Access Key of an R2 API token with Object Read & Write on that bucket. R2 takes the S3 protocol, so uploads go through the AWS CLI pointed at R2; nothing goes to Amazon. |
| `INVID_SERVER_UPDATE_KEY` | The update signing key: Ed25519, PKCS#8 PEM, base64 on one line |

Keep a backup of the signing key. Installed servers accept only updates it signs, and its public half is `KEY` in `native/control/src/update.rs`.

`publish:update` verifies the reviewed artifact and signed envelope before uploading. It verifies each package through the public origin before publishing the GitHub release and promoting `voice-server/stable-v1.json`. The publisher verifies that `voice-server/latest.json` still serves the same signed 1.0.0 bridge. See [Automatic updates](docs/operating.md#automatic-updates).

To connect without Invid.au, point the server at a key you control: `invid-voice --data ./.data --keys ./my-keys.json` (or the `cargo run` line above with `--keys ./my-keys.json` added), where the file is a JWKS like the one `test/helpers.ts` writes.

## Layout

```text
native/
  src/             The QUIC relay (crate invid-relay), linked into the server
  examples/peer.rs A QUIC test peer the tests drive
  control/         The server (crate invid-control)
    src/bin/invid-voice.rs  Command line: run, setup-code, privilege-key, reset-panel-password, panel-url, settings, set, service, update
    src/runtime.rs   Starts everything: storage, the certificate, the app's port, the relay and the panel
    src/sessions.rs  Connected apps: sign-in, presence and requests
    src/messages.rs  Text, reactions, pins, threads and polls
    src/structure.rs Roles, channels and categories
    src/panel.rs     The web panel's API and static files
    src/store.rs     The database: settings, audit log, privilege keys
    tests/           Tests that drive the built programs (see .github/workflows/ci.yml)
panel/             Web panel (Preact + Vite)
packaging/         Package builder, pinned downloads, installer scripts, tray script and icons
keys/              Voice pass keys built into the program as a fallback (empty here)
src/               The 1.0.0 Node server, kept as test fixtures
test/              Node tests and fixtures
docs/protocol.md   What the app and server say to each other
```
