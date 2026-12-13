// The relay never sees the HTTP session token. A fresh handle identifies
// each connection so a late child event cannot affect a replacement.
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { fileURLToPath } from "node:url";
import { randomBytes, randomInt } from "node:crypto";
import { createInterface } from "node:readline";
import { b64, verifySignature } from "./e2ee.ts";
import type { Sealed } from "./store.ts";
import { NativeRooms, type Participant } from "./nativeRooms.ts";
import type { Connection, Hub } from "./hub.ts";
import { Refusal } from "./refusal.ts";
import type { Certificate } from "./tls.ts";

export function findBinary(): string {
  const name = process.platform === "win32" ? "invid-relay.exe" : "invid-relay";
  return fileURLToPath(new URL(`../bin/${name}`, import.meta.url));
}

interface Session {
  challenge: string;
  sender: number;
  token: string;
  device: string;
  expires: NodeJS.Timeout;
  connection?: Connection;
  busy: number;
}
type RecordData = Record<string, unknown>;
type Event = { event: string; session: string; record: RecordData; text: boolean; port: number };

export class NativeRelay {
  private readonly rooms = new NativeRooms(
    (grant) => this.write({ op: "update", grant }),
    (session, record) => this.send(session, false, record),
  );
  private readonly text = new Map<string, NativeRooms>();
  private readers(channel: string): Participant[] {
    const list: Participant[] = [];
    for (const [session, { connection, device, sender }] of this.sessions) {
      if (!connection || connection.deviceId !== device) continue;
      const participant = this.hub.nativeParticipant(connection, channel);
      if (participant) list.push({ ...participant, session, device, sender });
    }
    return list;
  }

  private prepare(channel: string, session: string) {
    const readers = this.readers(channel);
    if (!readers.some((m) => m.session === session)) throw new Refusal("forbidden", "This channel isn't available.");
    let group = this.text.get(channel);
    if (!group) {
      if (this.text.size >= 32) {
        const [id, old] = this.text.entries().next().value!;
        old.sync([]);
        this.text.delete(id);
      }
      group = new NativeRooms(() => undefined, (id, frame) => this.send(id, true, frame), "text");
      this.text.set(channel, group);
    }
    group.sync(readers);
    return group.current(channel, session);
  }

  message(connection: Connection, channel: string, sealed: Sealed, data: RecordData): Sealed {
    const session = [...this.sessions].find(([, entry]) => entry.connection === connection)?.[0];
    const current = session && this.text.get(channel)?.current(channel, session);
    if (!current || !current.ready || data.v !== 2 || data.generation !== current.generation) {
      throw new Refusal("invalid", "The encrypted group has changed. Send again.");
    }
    return { ...sealed, v: 2, generation: current.generation, mls: b64(data.mls, [16, 49152], "The MLS message") };
  }

  private enabled = false;
  startedAt = 0;
  lastError = "";
  get state(): "running" | "starting" | "stopped" {
    return !this.enabled ? "stopped" : this.ready ? "running" : "starting";
  }
  async start(): Promise<void> {
    this.enabled = true;
    this.startedAt = Date.now();
    this.hub.voiceChanged(this.state);
  }
  async stop(): Promise<void> {
    this.enabled = false;
    this.hub.voiceChanged("stopped");
  }
  async restart(): Promise<void> {
    await this.stop();
    await this.start();
  }
  refresh(): void {
    const list: Participant[] = [];
    if (this.enabled && this.ready) {
      for (const [session, { connection, device, sender }] of this.sessions) {
        if (!connection || connection.deviceId !== device) continue;
        const participant = this.hub.nativeParticipant(connection);
        if (participant) list.push({ ...participant, session, device, sender });
      }
    }
    this.rooms.sync(list);
    for (const [channel, group] of this.text) {
      const readers = this.readers(channel);
      group.sync(readers);
      if (!readers.length) this.text.delete(channel);
    }
  }

  private readonly hub: Hub;
  private readonly sessions = new Map<string, Session>();
  private child?: ChildProcessWithoutNullStreams;
  private ready = false;
  private notifyReady?: (error?: Error) => void;

  async online(): Promise<void> {
    if (this.ready) return;
    return new Promise<void>((resolve, reject) => {
      this.notifyReady = (error) => {
        this.notifyReady = undefined;
        if (error) reject(error);
        else resolve();
      };
    });
  }
  private retry?: NodeJS.Timeout;
  private readonly binary: string;
  private readonly port: number;
  private certificate: Certificate;

  constructor(hub: Hub, binary: string, port: number, certificate: Certificate) {
    this.hub = hub;
    this.binary = binary;
    this.port = port;
    this.certificate = certificate;
    hub.native = this;
    this.launch();
  }

  private maintenance?: NodeJS.Timeout;

  private launch(): void {
    this.maintenance = setInterval(() => {
      const stalled = this.rooms.maintain().flatMap(id => this.sessions.get(id)?.connection ?? []);
      if (stalled.length) this.hub.endFailedVoice(stalled);
      for (const [channel, group] of [...this.text]) {
        if (!group.maintain().length) continue;
        this.text.delete(channel);
        group.failText();
      }
    }, 1000).unref();
    const child = this.child = spawn(this.binary, [], { windowsHide: true });
    const deadline = setTimeout(() => child.kill(), 10_000);
    child.stderr.resume();
    child.stdin.on("error", () => child.kill());
    child.on("error", () => child.kill());
    child.once("close", () => {
      clearTimeout(deadline);
      if (this.child !== child) return;
      this.close();
      this.lastError = "The QUIC relay stopped. Check its executable, certificate and UDP port.";
      this.notifyReady?.(new Error(this.lastError));
      this.hub.voiceChanged("failed");
      this.retry = setTimeout(() => this.launch(), 2000);
    });
    const lines = createInterface({ input: child.stdout });
    lines.on("line", (line) => {
      if (this.child !== child) return;
      try {
        const event: Event = JSON.parse(line);
        if (event.event === "ready" && event.port === this.port) {
          clearTimeout(deadline);
          this.ready = true;
          this.notifyReady?.();
          this.lastError = "";
          this.hub.voiceChanged(this.state);
        } else this.onEvent(event);
      } catch {
        child.kill();
      }
    });
    const { cert, key } = this.certificate;
    child.stdin.write(JSON.stringify({ bind: `0.0.0.0:${this.port}`, cert, key }) + "\n");
  }

  renew(certificate: Certificate): void {
    this.certificate = certificate;
    this.child?.kill();
  }

  close(): void {
    clearInterval(this.maintenance);
    clearTimeout(this.retry);
    const child = this.child;
    this.child = undefined;
    this.ready = false;
    child?.kill();
    for (const id of this.sessions.keys()) this.drop(id, false);
  }

  private write(command: RecordData): boolean {
    const child = this.child;
    if (!this.ready || !child || child.killed) return false;
    // Keep room for revocation and grant records behind large history pages.
    if (command.op === "deliver" && child.stdin.writableLength > 16 * 1024 * 1024) return false;
    if (!child.stdin.writable || child.stdin.writableLength > 36 * 1024 * 1024) {
      child.kill();
      return false;
    }
    child.stdin.write(JSON.stringify(command) + "\n");
    return true;
  }

  issue(token: string, user: number, device: string) {
    if (!this.ready || this.sessions.size >= 4096) throw new Refusal("unavailable", "Native transport unavailable.");
    const session = randomBytes(24).toString("hex");
    const ticket = randomBytes(32).toString("hex");
    const sender = randomInt(1, 2 ** 48 - 1);
    const grant = { session, device, user, sender, room: "", epoch: 0, microphone: false, screenshare: false, bitrate: 64000, frameMs: 10 };
    if (!this.write({ op: "issue", grant, ticket })) throw new Refusal("unavailable", "Native transport unavailable.");
    this.sessions.set(session, { challenge: randomBytes(32).toString("base64url"), token, device, sender, busy: 0, expires: setTimeout(() => this.drop(session), 30_000) });
    return { protocol: 2, ticket, sender, port: this.port };
  }

  private drop(session: string, revoke = true): void {
    const entry = this.sessions.get(session);
    if (!entry) return;
    this.sessions.delete(session);
    clearTimeout(entry.expires);
    if (revoke) this.write({ op: "revoke", session });
    if (entry.connection) this.hub.detach(entry.connection);
  }

  private send(session: string, text: boolean, record: RecordData): void {
    if (!this.sessions.has(session)) return;
    if (Buffer.byteLength(JSON.stringify(record)) > 16 * 1024 * 1024 ||
        !this.write({ op: "deliver", session, text, record })) this.drop(session);
  }

  private onEvent({ session, event, record, text }: Event): void {
    const entry = this.sessions.get(session);
    if (!entry) return;
    if (event === "left") return this.drop(session, false);
    if (event === "joined" && !entry.connection) {
      const connection = this.hub.attach(entry.token, {
        send: (data) => {
          const frame = JSON.parse(data);
          if (frame.event === "hello") frame.challenge = entry.challenge;
          this.send(session, String(frame.event).startsWith("text.") || ["message", "message.updated"].includes(frame.event), frame);
        },
        close: () => this.drop(session),
      }, entry.device);
      if (!connection) return this.drop(session);
      if (!this.sessions.has(session)) return this.hub.detach(connection);
      entry.connection = connection;
      return;
    }
    const connection = entry.connection;
    if (event === "stats" && connection) {
      this.hub.pinged(connection, Number(record.ping));
      if (connection.channelId) this.send(session, false, { event: "transport.stats", sent: record.sent, lost: record.lost });
      return;
    }
    if (!connection || event !== "record" || !record || typeof record.op !== "string" ||
        entry.busy >= 16 || record.op.startsWith("text.") !== text) return this.drop(session);
    if (record.op === "device.register") {
      const bundle = record.bundle as RecordData;
      const proof = Buffer.from("invid-device-proof-v2\n" + JSON.stringify([entry.device, entry.challenge]));
      if (connection.deviceId || bundle?.deviceId !== entry.device || typeof bundle.ed25519 !== "string" ||
          typeof record.proof !== "string" || !verifySignature(bundle.ed25519, proof, record.proof)) return this.drop(session);
    } else if (!connection.deviceId) return this.drop(session);
    const re = record.id;
    if (/^(voice|text)\.(package|welcome|confirm)$/.test(record.op) || record.op === "text.prepare") {
      try {
        const id = String(record.channelId);
        if (record.op === "text.prepare") {
          this.send(session, true, { re, ok: true, ...this.prepare(id, session) });
          return;
        }
        const group = text ? this.text.get(id) : this.rooms;
        if (!group) throw new Refusal("stale", "The group has expired.");
        group.handle(session, record);
        this.send(session, text, { re, ok: true });
      } catch (error) {
        if (!(error instanceof Refusal)) throw error;
        this.send(session, text, { re, ok: false, error: error.code, message: error.message });
      }
      return;
    }
    if (record.op === "e2ee.commit" && (record.commit as RecordData)?.scope !== "text") {
      return this.send(session, false, { re, ok: false, error: "invalid", message: "Voice requires MLS." });
    }
    entry.busy++;
    this.hub.handle(connection, record).then(
      (result) => {
        if (record.op === "device.register") clearTimeout(entry.expires);
        this.send(session, text, { re, ok: true, ...result });
      },
      (error) => this.send(session, text, error instanceof Refusal
        ? { re, ok: false, ...error.extra, error: error.code, message: error.message }
        : { re, ok: false, error: "server_error", message: "Request failed." }),
    ).finally(() => entry.busy--);
  }
}
