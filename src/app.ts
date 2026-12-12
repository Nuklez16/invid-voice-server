// Puts the pieces together: storage, the voice service, the port the app
// connects to and the web panel. `restart` rebuilds all of it in place so
// changed ports and certificates take effect without the service manager.

import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassKeys, randomToken } from "./auth.ts";
import { startClientServer, type ClientServer } from "./clientServer.ts";
import { Hub } from "./hub.ts";
import { Voice } from "./livekit.ts";
import { log } from "./log.ts";
import { FIRST_KEY_LABEL, startPanelServer, type PanelServer } from "./panelServer.ts";
import { Store } from "./store.ts";
import { loadCertificate, renewIn, type Certificate } from "./tls.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
export const VERSION: string = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;

export interface AppOptions {
  dataDir: string;
  /** Where Invid's public keys come from: a URL, or a JWKS file in development. */
  keysSource?: string;
  livekitBinary?: string;
  /** LiveKit's loopback API port. */
  livekitPort?: number;
}

export class App {
  store!: Store;
  hub!: Hub;
  voice!: Voice;
  client!: ClientServer;
  panel!: PanelServer;
  certificate!: Certificate & { problem: string };
  private renewTimer?: NodeJS.Timeout;
  private restarting = false;
  private readonly options: AppOptions;

  constructor(options: AppOptions) {
    this.options = options;
  }

  async start(): Promise<void> {
    const { dataDir } = this.options;
    mkdirSync(dataDir, { recursive: true });
    const store = (this.store = new Store(join(dataDir, "voice.db")));
    const setting = store.setting.bind(store);

    this.voice = new Voice({
      dataDir,
      apiKey: store.secret("livekitKey", () => `API${randomToken(9)}`),
      apiSecret: store.secret("livekitSecret", () => randomToken(36)),
      apiPort: this.options.livekitPort ?? 7880,
      rtcUdpPort: Number(setting("rtcUdpPort")),
      rtcTcpPort: Number(setting("rtcTcpPort")),
      publicIp: setting("publicIp"),
      binary: this.options.livekitBinary,
    }, {
      joined: (room, identity) => this.hub.mediaJoined(room, identity),
      state: (state) => this.hub.voiceChanged(state),
    });
    this.hub = new Hub(store, this.voice, VERSION, join(dataDir, "files"));

    await this.loadCertificate();
    this.client = await startClientServer({
      port: Number(setting("clientPort")),
      certificate: this.certificate,
      hub: this.hub,
      voice: this.voice,
      keys: new PassKeys(this.options.keysSource, join(root, "keys", "invid-voice-keys.json")),
      serverId: store.serverId,
    });
    this.panel = await startPanelServer({
      store,
      hub: this.hub,
      voice: this.voice,
      version: VERSION,
      assets: join(root, "panel", "dist"),
      certificate: () => this.certificate,
      restart: () => void this.restart(),
    });

    log.info("server", `Invid Voice Server ${VERSION}: "${setting("serverName")}" (${store.serverId})`);
    log.info("server", `Apps connect on port ${setting("clientPort")} (TLS, ${this.certificate.mode})`);
    if (this.certificate.mode === "self-signed") log.info("server", `Certificate fingerprint: ${this.certificate.fingerprint}`);
    log.info("server", `Web panel: ${this.panel.url}`);
    this.firstRun();

    if (setting("voiceEnabled") === "1") await this.voice.start();
  }

  /** Before the panel has a password, print what the operator needs to set it. */
  private firstRun(): void {
    const { store } = this;
    if (store.setting("panelPassword")) return;
    const code = store.secret("setupCode", () => randomToken(9));
    const key = store.secret("initialPrivilegeKey", () => store.createPrivilegeKey(FIRST_KEY_LABEL).key);
    log.info("server", "First start. Open the web panel and finish setup with this code:");
    log.info("server", `  Setup code:     ${code}`);
    if (key) log.info("server", `  Privilege key:  ${key}  (redeem in the app to become admin)`);
  }

  private async loadCertificate(): Promise<void> {
    const { store } = this;
    this.certificate = await loadCertificate(this.options.dataDir, {
      mode: store.setting("tlsMode"),
      domain: store.setting("domain"),
      acmeEmail: store.setting("acmeEmail"),
      certFile: store.setting("certFile"),
      keyFile: store.setting("keyFile"),
      publicIp: store.setting("publicIp"),
    });
    clearTimeout(this.renewTimer);
    const wait = renewIn(this.certificate);
    if (wait !== null) {
      // setTimeout tops out near 24 days; check again daily until it is due.
      this.renewTimer = setTimeout(() => {
        void this.loadCertificate().then(() => this.client?.setCertificate(this.certificate));
      }, Math.min(wait, 24 * 3600_000));
      this.renewTimer.unref();
    }
  }

  async stop(reason = "The server is shutting down."): Promise<void> {
    clearTimeout(this.renewTimer);
    this.hub?.closeAll(reason);
    await Promise.all([this.client?.close(), this.panel?.close()]);
    await this.voice?.close();
    this.store?.close();
  }

  async restart(): Promise<void> {
    if (this.restarting) return;
    this.restarting = true;
    log.info("server", "Restarting");
    try {
      await this.stop("The server is restarting.");
      await this.start();
    } catch (error) {
      log.error("server", `Restart failed: ${(error as Error).message}`);
      process.exitCode = 1;
      process.kill(process.pid, "SIGTERM");
    } finally {
      this.restarting = false;
    }
  }
}
