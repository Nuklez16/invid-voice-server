// Puts the pieces together: storage, the voice service, the port the app
// connects to and the web panel. `restart` rebuilds all of it in place so
// changed ports and certificates take effect without the service manager.

import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PassKeys, randomToken } from "./auth.ts";
import { startClientServer, type ClientServer } from "./clientServer.ts";
import { NativeRelay, findBinary } from "./nativeRelay.ts";
import { Hub } from "./hub.ts";
import { log } from "./log.ts";
import { FIRST_KEY_LABEL, startPanelServer, type PanelServer } from "./panelServer.ts";
import { Store } from "./store.ts";
import { loadCertificate, renewIn, type Certificate } from "./tls.ts";
import { syncAutoUpdate } from "./updater.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
/** How soon a failed certificate renewal is tried again. */
const RENEW_RETRY_MS = 3600_000;
export const VERSION: string = JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version;

export interface AppOptions {
  dataDir: string;
  /** Where Invid's public keys come from: a URL, or a JWKS file in development. */
  keysSource?: string;
  nativeBinary?: string;
}

export class App {
  store!: Store;
  hub!: Hub;
  voice!: NativeRelay;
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

    this.hub = new Hub(store, VERSION, join(dataDir, "files"));
    await this.loadCertificate();
    this.voice = new NativeRelay(this.hub, this.options.nativeBinary ?? findBinary(), Number(setting("clientPort")), this.certificate);
    // Keep the panel reachable when the relay can't start (a busy UDP port,
    // a bad certificate) so the port can be changed. The relay keeps retrying.
    try {
      await this.voice.online();
    } catch (error) {
      log.error("server", `The QUIC relay did not start: ${error instanceof Error ? error.message : error}`);
    }
    this.client = await startClientServer({
      port: Number(setting("clientPort")),
      certificate: this.certificate,
      hub: this.hub,
      relay: this.voice,
      keys: new PassKeys(this.options.keysSource, join(root, "keys", "invid-voice-keys.json")),
      serverId: store.serverId,
    });
    // The privileged update side reads the panel's setting from a file.
    syncAutoUpdate(dataDir, setting("autoUpdate") === "1");
    this.panel = await startPanelServer({
      store,
      dataDir,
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
    // The first privilege key is made once. Its readable copy is dropped at
    // setup or when any key is redeemed, and is not made again after that.
    const made = store.privilegeKeys().some((key) => key.label === FIRST_KEY_LABEL);
    const key = made ? store.peekSecret("initialPrivilegeKey") : store.secret("initialPrivilegeKey", () => store.createPrivilegeKey(FIRST_KEY_LABEL).key);
    log.info("server", "First start. Open the web panel and finish setup with this code:");
    log.info("server", `  Setup code:     ${code}`);
    if (key) log.info("server", `  Privilege key:  ${key}  (redeem in the app to become admin)`);
  }

  private fetchCertificate(): Promise<Certificate & { problem: string }> {
    const { store } = this;
    return loadCertificate(this.options.dataDir, {
      mode: store.setting("tlsMode"),
      domain: store.setting("domain"),
      acmeEmail: store.setting("acmeEmail"),
      certFile: store.setting("certFile"),
      keyFile: store.setting("keyFile"),
      publicIp: store.setting("publicIp"),
    });
  }

  private async loadCertificate(): Promise<void> {
    this.certificate = await this.fetchCertificate();
    this.scheduleRenewal();
  }

  private scheduleRenewal(wait = renewIn(this.certificate)): void {
    clearTimeout(this.renewTimer);
    if (wait === null) return;
    // setTimeout tops out near 24 days; check again daily until it is due.
    this.renewTimer = setTimeout(() => void this.renewCertificate(), Math.min(wait, 24 * 3600_000));
    this.renewTimer.unref();
  }

  /**
   * Renews an ACME certificate and puts it on both the app's port and the
   * panel. When renewal fails while the current certificate is still valid,
   * that one stays (falling back to self-signed would cut off every app) and
   * renewal is tried again in an hour.
   */
  async renewCertificate(): Promise<void> {
    const current = this.certificate;
    const next = await this.fetchCertificate();
    if (next.problem && current.mode !== "self-signed" && current.expiresAt > Date.now()) {
      this.certificate = { ...current, problem: `Renewing the certificate failed: ${next.problem} The current one is used until ${new Date(current.expiresAt).toISOString()}.` };
      log.error("tls", `CERTIFICATE RENEWAL FAILED: ${next.problem} Keeping the current certificate (valid until ${new Date(current.expiresAt).toISOString()}); trying again in an hour.`);
      this.scheduleRenewal(RENEW_RETRY_MS);
      return;
    }
    this.certificate = next;
    this.applyCertificate();
    this.scheduleRenewal();
  }

  /** Serves the current certificate on every TLS listener. */
  private applyCertificate(): void {
    this.voice?.renew(this.certificate);
    this.client?.setCertificate(this.certificate);
    this.panel?.setCertificate(this.certificate);
  }

  async stop(reason = "The server is shutting down."): Promise<void> {
    clearTimeout(this.renewTimer);
    this.hub?.closeAll(reason);
    // Before the store closes: the old hub's timers must not outlive it.
    this.hub?.stop();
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
