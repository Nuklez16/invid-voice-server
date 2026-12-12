// The voice service: a `livekit-server` process this daemon starts, watches
// and talks to. One LiveKit room per channel. LiveKit's own API port stays on
// the loopback; people reach it through the daemon's /rtc proxy.

import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AccessToken, RoomServiceClient, TrackSource, WebhookReceiver } from "livekit-server-sdk";
import { log } from "./log.ts";
import type { Channel } from "./store.ts";

export type VoiceState = "stopped" | "starting" | "running" | "failed";

export interface VoiceOptions {
  dataDir: string;
  apiKey: string;
  apiSecret: string;
  /** LiveKit's signalling port, loopback only. */
  apiPort: number;
  rtcUdpPort: number;
  rtcTcpPort: number;
  /** Advertised media address; empty lets LiveKit find the public one. */
  publicIp: string;
  /** Path to livekit-server; found beside the package when not given. */
  binary?: string;
}

export interface VoiceEvents {
  /** Someone's media connection reached a room. */
  joined: (room: string, identity: string) => void;
  state: (state: VoiceState) => void;
}

/** How long a join token is good for. LiveKit renews it while connected. */
const TOKEN_TTL_SECONDS = 120;
const READY_TIMEOUT_MS = 15_000;
const RESTART_DELAYS_MS = [1_000, 2_000, 5_000, 15_000, 30_000];

const here = dirname(fileURLToPath(import.meta.url));

/** What one person may publish in a voice channel: from voice.speak, voice.screenshare, the channel's switch and a server mute. */
export interface Grant {
  microphone: boolean;
  screenshare: boolean;
}

/** LiveKit's publish permissions for a grant. */
function permission(grant: Grant) {
  const sources = [
    ...(grant.microphone ? [TrackSource.MICROPHONE] : []),
    ...(grant.screenshare ? [TrackSource.SCREEN_SHARE, TrackSource.SCREEN_SHARE_AUDIO] : []),
  ];
  return { canPublish: sources.length > 0, canPublishData: false, canPublishSources: sources };
}

export function findBinary(explicit?: string): string {
  const name = process.platform === "win32" ? "livekit-server.exe" : "livekit-server";
  const candidates = [explicit, process.env.LIVEKIT_BINARY, join(here, "..", "bin", name)].filter(Boolean) as string[];
  return candidates.find((path) => existsSync(path)) ?? name;
}

/** Values are our own numbers and generated keys; addresses are checked. */
function configFile(options: VoiceOptions, webhookPort: number): string {
  const ip = /^[0-9a-fA-F.:]+$/.test(options.publicIp) ? options.publicIp : "";
  return [
    "# Written by invid-voice-server on every start. Changes here are lost.",
    `port: ${options.apiPort}`,
    'bind_addresses: ["127.0.0.1"]',
    "rtc:",
    `  tcp_port: ${options.rtcTcpPort}`,
    `  udp_port: ${options.rtcUdpPort}`,
    ip ? `  node_ip: "${ip}"` : "  use_external_ip: true",
    "room:",
    "  auto_create: false",
    "  empty_timeout: 60",
    "  departure_timeout: 20",
    "audio:",
    "  active_level: 35",
    "  update_interval: 300",
    "keys:",
    `  "${options.apiKey}": "${options.apiSecret}"`,
    "webhook:",
    `  api_key: "${options.apiKey}"`,
    "  urls:",
    `    - "http://127.0.0.1:${webhookPort}/livekit"`,
    "logging:",
    "  level: info",
    "",
  ].join("\n");
}

export class Voice {
  state: VoiceState = "stopped";
  startedAt = 0;
  lastError = "";
  private child?: ChildProcess;
  private wanted = false;
  private restarts = 0;
  private restartTimer?: NodeJS.Timeout;
  private webhook?: Server;
  private readonly rooms: RoomServiceClient;
  private readonly receiver: WebhookReceiver;
  private readonly options: VoiceOptions;
  private readonly events: VoiceEvents;

  constructor(options: VoiceOptions, events: VoiceEvents) {
    this.options = options;
    this.events = events;
    this.rooms = new RoomServiceClient(`http://127.0.0.1:${options.apiPort}`, options.apiKey, options.apiSecret);
    this.receiver = new WebhookReceiver(options.apiKey, options.apiSecret);
  }

  get apiPort(): number {
    return this.options.apiPort;
  }

  private setState(state: VoiceState): void {
    if (this.state === state) return;
    this.state = state;
    this.events.state(state);
  }

  /** LiveKit tells us when a participant's media connects (signed with our key). */
  private async listenForWebhooks(): Promise<number> {
    if (this.webhook) return (this.webhook.address() as AddressInfo).port;
    const server = createServer((request, response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      request.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 256 * 1024) request.destroy();
        else chunks.push(chunk);
      });
      request.on("end", () => {
        response.writeHead(200).end();
        this.receiver.receive(Buffer.concat(chunks).toString("utf8"), request.headers.authorization).then((event) => {
          if (event.event === "participant_joined" && event.room && event.participant) {
            this.events.joined(event.room.name, event.participant.identity);
          }
        }, () => undefined);
      });
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    this.webhook = server;
    return (server.address() as AddressInfo).port;
  }

  async start(): Promise<void> {
    this.wanted = true;
    clearTimeout(this.restartTimer);
    if (this.child) return;
    this.setState("starting");
    try {
      await this.launch();
      this.restarts = 0;
    } catch (error) {
      // Stopped while it was still starting: nothing failed.
      if (this.wanted) this.fail((error as Error).message);
    }
  }

  private async launch(): Promise<void> {
    const webhookPort = await this.listenForWebhooks();
    mkdirSync(this.options.dataDir, { recursive: true });
    const config = join(this.options.dataDir, "livekit.yaml");
    writeFileSync(config, configFile(this.options, webhookPort), { mode: 0o600 });

    const binary = findBinary(this.options.binary);
    const child = spawn(binary, ["--config", config], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    this.child = child;
    const relay = (chunk: Buffer) => {
      for (const line of chunk.toString("utf8").split("\n")) {
        if (!line.trim()) continue;
        if (/\tERROR\t|\tFATAL\t/.test(line)) log.error("livekit", line.trim());
        else if (/\tWARN\t/.test(line)) log.warn("livekit", line.trim());
      }
    };
    child.stdout!.on("data", relay);
    child.stderr!.on("data", relay);

    const exited = new Promise<never>((_, reject) => {
      child.once("error", (error) => reject(new Error(`Could not start ${binary}: ${error.message}`)));
      child.once("exit", (code, signal) => reject(new Error(`livekit-server stopped (${signal ?? `code ${code}`}) while starting`)));
    });
    child.once("exit", (code, signal) => {
      if (this.child !== child) return;
      this.child = undefined;
      if (this.wanted && this.state === "running") this.fail(`livekit-server stopped unexpectedly (${signal ?? `code ${code}`})`);
    });
    child.once("error", () => {
      if (this.child === child) this.child = undefined;
    });

    await Promise.race([this.ready(), exited]);
    // The start-up watcher is done; a later exit is handled above.
    exited.catch(() => undefined);
    child.removeAllListeners("error");
    child.on("error", () => undefined);
    if (!this.wanted) return;
    this.startedAt = Date.now();
    this.lastError = "";
    this.setState("running");
    log.info("voice", `Voice service running (media on UDP ${this.options.rtcUdpPort}, TCP ${this.options.rtcTcpPort})`);
  }

  private async ready(): Promise<void> {
    const deadline = Date.now() + READY_TIMEOUT_MS;
    while (Date.now() < deadline) {
      try {
        const response = await fetch(`http://127.0.0.1:${this.options.apiPort}/`, { signal: AbortSignal.timeout(1_000) });
        if (response.ok) return;
      } catch {
        // Not listening yet.
      }
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    throw new Error("livekit-server did not answer in time");
  }

  private fail(message: string): void {
    this.lastError = message;
    log.error("voice", message);
    this.kill();
    this.setState("failed");
    if (!this.wanted) return;
    const delay = RESTART_DELAYS_MS[Math.min(this.restarts, RESTART_DELAYS_MS.length - 1)];
    this.restarts += 1;
    this.restartTimer = setTimeout(() => void this.start(), delay);
  }

  private kill(): Promise<void> {
    const child = this.child;
    this.child = undefined;
    if (!child || child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
    return new Promise((resolve) => {
      const force = setTimeout(() => child.kill("SIGKILL"), 5_000);
      child.once("exit", () => {
        clearTimeout(force);
        resolve();
      });
      child.kill();
    });
  }

  async stop(): Promise<void> {
    this.wanted = false;
    clearTimeout(this.restartTimer);
    await this.kill();
    this.setState("stopped");
  }

  async restart(): Promise<void> {
    await this.stop();
    await this.start();
  }

  /** Stops the process and the webhook listener for good. */
  async close(): Promise<void> {
    await this.stop();
    this.webhook?.close();
    this.webhook = undefined;
  }

  /** Opens the channel's room if needed and returns a token to join it, letting them publish what `grant` allows. */
  async joinToken(channel: Channel, member: { id: number; username: string }, grant: Grant): Promise<string> {
    await this.rooms.createRoom({ name: channel.id, emptyTimeout: 60, departureTimeout: 20 });
    const token = new AccessToken(this.options.apiKey, this.options.apiSecret, {
      identity: String(member.id),
      name: member.username,
      ttl: TOKEN_TTL_SECONDS,
    });
    token.addGrant({ room: channel.id, roomJoin: true, canSubscribe: true, canUpdateOwnMetadata: false, ...permission(grant) });
    return token.toJwt();
  }

  /** Drops someone's media connection. Fine if they are not in the room. */
  async remove(room: string, identity: number | string): Promise<void> {
    if (this.state !== "running") return;
    await this.rooms.removeParticipant(room, String(identity)).catch(() => undefined);
  }

  /** Applies a change in what someone already in a room may publish (a server mute, a role or channel change). */
  async setCanPublish(channel: Channel, identity: number, grant: Grant): Promise<void> {
    if (this.state !== "running") return;
    await this.rooms.updateParticipant(channel.id, String(identity), {
      permission: { canSubscribe: true, ...permission(grant) },
    }).catch(() => undefined);
  }

  async closeRoom(room: string): Promise<void> {
    if (this.state !== "running") return;
    await this.rooms.deleteRoom(room).catch(() => undefined);
  }
}
