# Invid Voice Server

A self-hosted voice server for [Invid Desktop](https://invid.au): channels that live on your server, low-latency Opus voice, a text chat with every channel, screen sharing up to 1080p and a web panel to run it. Media runs on [LiveKit](https://livekit.io), which the server starts and supervises for you.

People connect from Invid Desktop under **Connections**, then **Connect**. They appear under their Invid account name: the app shows the server a short-lived pass signed by Invid.au, so nobody can pose as someone else and your server never sees their Invid session.

## Install

Download a package from the releases page.

**Debian 12 or 13 (x64)**

```sh
tar -xzf invid-voice-server-<version>-linux-x64.tar.gz
cd invid-voice-server-<version>-linux-x64
sudo ./install.sh
```

**Windows 10/11 or Windows Server 2019 or later (x64)**: unpack the zip, then in an elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1              # asks how to run it
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Mode Tray   # or -Mode Service
```

On Windows the server runs either as a **service** (the default: it runs whether or not anyone is signed in) or from the **tray** icon, as you, only while you are signed in. Either way a tray icon shows whether it is running and starts, stops and restarts it; you can switch modes later from the panel's Settings or the tray menu.

The installer registers a service (or sets up the tray), starts the server and prints a **setup code**. Open the web panel (`http://127.0.0.1:9988` on the server), enter the code and choose a panel password. The panel then shows the address to give people and a **privilege key** that makes you an admin when you enter it in the app.

Open these ports to the internet:

| Port | Use |
| --- | --- |
| 9987/tcp | The app connects here (TLS) |
| 7882/udp | Voice and screen sharing |
| 7881/tcp | Media fallback when UDP is blocked |

See the [operating guide](docs/operating.md) for domains and certificates, updates, backups and troubleshooting.

## Development

Needs Node.js 24 or newer. The server runs its TypeScript directly; there is no build step for it.

```sh
npm ci
npm run fetch:livekit        # livekit-server for this machine, into bin/
npm run build:panel
npm run dev                  # data in ./.data, panel on http://127.0.0.1:9988
npm test
npm run typecheck
npm run package              # dist/*.tar.gz and dist/*.zip
```

`npm run dev:panel` serves the panel with hot reload on port 1430 against a running server.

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
  livekit.ts       Starts and watches livekit-server; join tokens; room control
  clientServer.ts  The app's port: /api/info, /api/session, /api/ws, /rtc proxy
  panelServer.ts   The web panel's API and static files
  tls.ts           Self-signed, Let's Encrypt or supplied certificate
panel/             Web panel (Preact + Vite)
packaging/         Package builder, pinned downloads, installer scripts, tray script and icons
test/              node --test; server.test.ts runs against a real livekit-server
docs/protocol.md   What the app and server say to each other
```
