# Operating guide

## What runs

One service, `invid-voice` (Linux) or **Invid Voice Server** (Windows). It keeps `livekit-server` running as a child process, serves the app on one TLS port and the web panel on another.

| | Linux | Windows |
| --- | --- | --- |
| Program files | `/opt/invid-voice` | `C:\Program Files\Invid Voice Server` |
| Data | `/var/lib/invid-voice` | `C:\ProgramData\InvidVoice` |
| Logs | `journalctl -u invid-voice` | `C:\ProgramData\InvidVoice\logs` |
| Command | `invid-voice` | `invid-voice.cmd` in the program folder |

The data folder holds `voice.db` (channels, text, people, settings), the certificate in `tls/` and the generated `livekit.yaml`. Back up the whole folder. To move a server, install on the new machine, stop the service, copy the folder across and start it.

## The web panel

The panel listens on `127.0.0.1:9988`, so only the server itself can open it. From your own computer use an SSH tunnel:

```sh
ssh -L 9988:127.0.0.1:9988 you@your-server
```

and open `http://127.0.0.1:9988`. To reach it over the network instead, set **Listen address** to `0.0.0.0` under Settings and restart; it is then served over HTTPS with the server's certificate, and your browser warns once if that certificate is self-signed. Use a long panel password and restrict the port in your firewall.

**Start, Stop and Restart** on the Overview act on voice only. Stopping it drops everyone from their channel; they stay connected and text keeps working. **Restart server** under Settings restarts everything and is needed after changing ports, the certificate or the panel address.

**Emoji** holds the server's custom emoji: give each a shortcut such as `gg` and an image, and everyone can type `:gg:` in chat. **Chat uploads** under Settings sets the largest image, video and sound people can send in chat (0 refuses that kind); they share the file storage limit with channel files.

Forgot the panel password: run `invid-voice reset-panel-password` on the server, restart the service and set up again with the code it prints. Channels and history are untouched.

## Addresses and certificates

- **By IP address** (default): people type the IP. The server makes its own certificate and the app shows its fingerprint the first time; compare it with the one on the panel's Overview. Reinstalling without the data folder makes a new certificate, and apps that connected before will warn that the server's identity changed.
- **By domain with Let's Encrypt**: point the domain at the server, open port 80, choose **Let's Encrypt** under Settings, enter the domain and restart. The certificate renews itself 30 days before it expires.
- **Your own certificate**: choose **My own certificate files** and give the full-chain and key paths. The service account needs to read them.

If a certificate cannot be loaded the server falls back to the self-signed one and the Overview says why.

The app's port (and the panel, when it is on HTTPS) accepts only TLS 1.3 with the post-quantum hybrid key exchange X25519MLKEM768. Invid Desktop and current Chrome, Edge and Firefox support it; older browsers, `curl` built against older OpenSSL, and TLS-inspecting proxies or load balancers that cannot do it will fail the handshake. Put nothing that terminates TLS in front of the server. The server's own outbound connections (Let's Encrypt, fetching keys from invid.au) use Node's defaults.

If the server is behind NAT, forward 9987/tcp, 7882/udp and 7881/tcp. LiveKit finds the public address by itself; when people connect but hear nothing, set **Public IP address** under Settings and restart.

## Admins

Enter a privilege key in the app (right-click the server name, **Use privilege key**) to become an admin. The first key is shown on the panel's Overview until it is used. Make more under **Privilege keys**, or on the command line with `invid-voice privilege-key "for Sam"`. Admins can also be granted and removed under **People**.

Admins create, rename, reorder and delete channels, move, kick, server-mute and ban people, and delete any message, from the app or the panel. Every such action is listed under **Logs**.

## Updating and removing

Run the new package's installer; it replaces the program files and keeps the data. To remove: `sudo /opt/invid-voice/uninstall.sh` or `uninstall.ps1` in the program folder. Add `--purge` (`-Purge` on Windows) to delete the data too.

## Capacity

Voice at 64 kbps costs roughly 64 kbps up per speaker and 64 kbps down per listener per speaker. A 1080p screen share is up to about 4 Mbps per viewer. LiveKit forwards streams rather than mixing them, so CPU use is low; bandwidth is the limit to plan for.
