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
  /** Request allowance: a token bucket, so one member can't hold the hub's CPU. */
  credit: number;
  at: number;
}
type RecordData = Record<string, unknown>;
type Event = { event: string; session: string; record: RecordData; text: boolean; port: number };
/** Deliveries waiting for the end of this turn, merged when consecutive ones carry the same frame. */
interface Outgoing { text: boolean; sessions: string[]; data?: string; record?: RecordData }
/** A repeat offender's wait before its next chance, doubling to a limit. */
interface Strike { count: number; until: number; benched: boolean }

const REQUEST_BURST = 60;
const REQUESTS_PER_SECOND = 20;
const TEXT_GROUPS = 128;
const TEXT_IDLE_MS = 10 * 60_000;
const STRIKE_MS = 30_000;
const STRIKE_MAX_MS = 10 * 60_000;
const REJECTS_PER_LEADER = 3;
// Keep room for revocation and grant records behind large history pages.
const DELIVERY_BACKLOG = 16 * 1024 * 1024;
const PIPE_LIMIT = 36 * 1024 * 1024;
const LINE_LIMIT = 32 * 1024 * 1024;
/** serde_json refuses lone surrogates, which a cut string or a client can carry. */
const wellFormed = (_key: string, value: unknown) => typeof value === "string" ? value.toWellFormed() : value;
const strike = (map: Map<string, Strike>, key: string, now = performance.now()) => {
  const count = (map.get(key)?.count ?? 0) + 1;
  map.set(key, { count, until: now + Math.min(STRIKE_MS * 2 ** (count - 1), STRIKE_MAX_MS), benched: true });
};

export class NativeRelay {
  private readonly rooms = new NativeRooms(
    (grant) => this.write({ op: "update", grant }),
    (session, record) => this.send(session, false, record),
    "voice",
    (_channel, offender, leader) => this.rejected(leader, () => {
      const device = this.sessions.get(offender)?.device;
      if (device) strike(this.voiceStrikes, device);
      const connection = this.sessions.get(offender)?.connection;
      if (connection) this.hub.endFailedVoice([connection]);
    }),
  );
  private readonly text = new Map<string, NativeRooms>();
  private readonly textUsed = new Map<string, number>();
  /** Text readers left out of a channel's next roster after stalling it, keyed by channel and session. */
  private readonly textStrikes = new Map<string, Strike>();
  /** Devices that stalled or spoiled a voice group, kept out of voice for a while. */
  private readonly voiceStrikes = new Map<string, Strike>();
  /** When each leader reported a bad key package, to stop a leader using it to expel people. */
  private readonly rejects = new Map<string, number[]>();

  private rejected(leader: string, release: () => void): void {
    const now = performance.now();
    const recent = (this.rejects.get(leader) ?? []).filter((at) => now - at < STRIKE_MAX_MS);
    recent.push(now);
    this.rejects.set(leader, recent);
    if (recent.length <= REJECTS_PER_LEADER) return release();
    // A leader rejecting everyone is the likelier fault: release the leader.
    const connection = this.sessions.get(leader)?.connection;
    const device = this.sessions.get(leader)?.device;
    if (device) strike(this.voiceStrikes, device);
    if (connection) this.hub.endFailedVoice([connection]);
  }

  /** Seconds this device must wait before joining voice again, or 0. */
  voiceCooldown(device: string | null): number {
    const entry = device ? this.voiceStrikes.get(device) : undefined;
    const left = entry ? entry.until - performance.now() : 0;
    return left > 0 ? Math.ceil(left / 1000) : 0;
  }

  private readers(channel: string, preparing?: string): Participant[] {
    const list: Participant[] = [];
    const now = performance.now();
    for (const [session, { connection, device, sender }] of this.sessions) {
      if (!connection || connection.deviceId !== device) continue;
      // A reader that stalled this channel stays out until it asks again
      // after its wait, so one stuck device can't block everyone's text.
      const strikes = this.textStrikes.get(channel + "\n" + session);
      if (strikes?.benched && (session !== preparing || now < strikes.until)) continue;
      const participant = this.hub.nativeParticipant(connection, channel);
      if (participant) list.push({ ...participant, session, device, sender });
    }
    return list;
  }

  private textGroup(channel: string): NativeRooms {
    return new NativeRooms(() => undefined, (id, frame) => this.send(id, true, frame), "text",
      (_channel, offender, leader) => this.rejected(leader, () => {
        strike(this.textStrikes, channel + "\n" + offender);
        this.text.get(channel)?.sync(this.readers(channel));
      }));
  }

  private prepare(channel: string, session: string) {
    const key = channel + "\n" + session;
    const strikes = this.textStrikes.get(key);
    if (strikes?.benched && performance.now() < strikes.until) {
      throw new Refusal("busy", "Encrypted text is waiting for this device to recover. Try again shortly.",
        { retryAfter: Math.ceil((strikes.until - performance.now()) / 1000) });
    }
    const readers = this.readers(channel, session);
    if (!readers.some((m) => m.session === session)) throw new Refusal("forbidden", "This channel isn't available.");
    if (strikes) strikes.benched = false;
    let group = this.text.get(channel);
    if (!group) {
      // Never break a group in use for another. Only one idle for a while makes way.
      if (this.text.size >= TEXT_GROUPS) {
        let idle: string | undefined;
        for (const id of this.text.keys()) {
          if (idle === undefined || (this.textUsed.get(id) ?? 0) < (this.textUsed.get(idle) ?? 0)) idle = id;
        }
        if (idle === undefined || performance.now() - (this.textUsed.get(idle) ?? 0) < TEXT_IDLE_MS) {
          throw new Refusal("busy", "Too many encrypted conversations are active. Try again shortly.");
        }
        this.text.get(idle)!.sync([]);
        this.text.delete(idle);
        this.textUsed.delete(idle);
      }
      group = this.textGroup(channel);
      this.text.set(channel, group);
    }
    this.textUsed.set(channel, performance.now());
    group.sync(readers);
    return group.current(channel, session);
  }

  message(connection: Connection, channel: string, sealed: Sealed, data: RecordData): Sealed {
    const session = [...this.sessions].find(([, entry]) => entry.connection === connection)?.[0];
    const current = session && this.text.get(channel)?.current(channel, session);
    if (!current || !current.ready || data.v !== 2 || data.generation !== current.generation) {
      throw new Refusal("invalid", "The encrypted group has changed. Send again.");
    }
    this.textUsed.set(channel, performance.now());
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
  private refreshQueued = false;
  /** Many changes in one turn (a burst of voice states) cost one roster pass, still within that turn. */
  refresh(): void {
    if (this.refreshQueued) return;
    this.refreshQueued = true;
    queueMicrotask(() => {
      this.refreshQueued = false;
      this.refreshNow();
    });
  }

  private refreshNow(): void {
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
      if (!readers.length) {
        this.text.delete(channel);
        this.textUsed.delete(channel);
      }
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
      const unattributed = new Set<string>();
      const sessions = this.rooms.maintain(undefined, unattributed);
      for (const id of sessions) {
        const device = this.sessions.get(id)?.device;
        if (device && !unattributed.has(id)) strike(this.voiceStrikes, device);
      }
      const stalled = sessions.flatMap(id => this.sessions.get(id)?.connection ?? []);
      if (stalled.length) this.hub.endFailedVoice(stalled);
      for (const [channel, group] of [...this.text]) {
        const unclear = new Set<string>();
        const missing = group.maintain(undefined, unclear);
        if (!missing.length) continue;
        for (const id of missing) if (!unclear.has(id)) strike(this.textStrikes, channel + "\n" + id);
        this.text.delete(channel);
        this.textUsed.delete(channel);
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
        if (event.event === "renewed") {
          this.renewals++;
          return;
        }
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

  /** Certificate renewals the running relay has applied. */
  renewals = 0;

  /**
   * New connections get the renewed certificate; existing ones carry on.
   * A relay that isn't running starts with it when it next launches.
   */
  renew(certificate: Certificate): void {
    this.certificate = certificate;
    const { cert, key } = certificate;
    if (this.ready && !this.write({ op: "renew", cert, key })) this.child?.kill();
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

  /** Commands keep their order with queued deliveries: those go first. */
  private write(command: RecordData): boolean {
    this.flush();
    return this.writeLine(JSON.stringify(command, wellFormed), false);
  }

  private writeLine(line: string, delivery: boolean): boolean {
    const child = this.child;
    if (!this.ready || !child || child.killed) return false;
    if (delivery && child.stdin.writableLength > DELIVERY_BACKLOG) return false;
    if (!child.stdin.writable || child.stdin.writableLength > PIPE_LIMIT) {
      child.kill();
      return false;
    }
    child.stdin.write(line + "\n");
    return true;
  }

  private outgoing: Outgoing[] = [];

  /**
   * Queues a delivery for the end of this turn. A hub broadcast hands every
   * connection the same frame in a row, so those become one relay command
   * carrying a list of sessions instead of a copy per connection.
   */
  private enqueue(item: Outgoing): void {
    const last = this.outgoing.at(-1);
    if (item.data !== undefined && last?.data === item.data && last.text === item.text) last.sessions.push(...item.sessions);
    else this.outgoing.push(item);
    if (this.outgoing.length === 1 && this.outgoing[0] === item) queueMicrotask(() => this.flush());
  }

  private flush(): void {
    const list = this.outgoing;
    if (!list.length) return;
    this.outgoing = [];
    const lost: string[] = [];
    for (const { text, sessions: targets, data, record } of list) {
      const sessions = targets.filter((id) => this.sessions.has(id));
      if (!sessions.length) continue;
      const body = record ?? JSON.parse(data!) as RecordData;
      const line = JSON.stringify(sessions.length === 1
        ? { op: "deliver", session: sessions[0], text, record: body }
        : { op: "deliver", sessions, text, record: body }, wellFormed);
      if (line.length <= LINE_LIMIT && this.writeLine(line, true)) continue;
      // A reply someone waits for can't be skipped: that session restarts.
      // A broadcast is skipped under backlog rather than disconnecting all
      // its recipients; presence and device lists are resent whole each time.
      if (sessions.length === 1) lost.push(sessions[0]);
    }
    // Outside the write path, so a drop's own broadcast can't recurse here.
    if (lost.length) setImmediate(() => { for (const id of lost) this.drop(id); });
  }

  /** The relay's port answers new sessions. */
  get available(): boolean {
    return this.ready && this.sessions.size < 4096;
  }

  issue(token: string, user: number, device: string) {
    if (!this.ready || this.sessions.size >= 4096) throw new Refusal("unavailable", "Native transport unavailable.");
    const session = randomBytes(24).toString("hex");
    const ticket = randomBytes(32).toString("hex");
    const sender = randomInt(1, 2 ** 48 - 1);
    const grant = { session, device, user, sender, room: "", epoch: 0, microphone: false, screenshare: false, bitrate: 64000, frameMs: 10 };
    if (!this.write({ op: "issue", grant, ticket })) throw new Refusal("unavailable", "Native transport unavailable.");
    this.sessions.set(session, { challenge: randomBytes(32).toString("base64url"), token, device, sender, busy: 0,
      credit: REQUEST_BURST, at: performance.now(), expires: setTimeout(() => this.drop(session), 30_000) });
    return { protocol: 2, ticket, sender, port: this.port };
  }

  private drop(session: string, revoke = true): void {
    const entry = this.sessions.get(session);
    if (!entry) return;
    // Frames queued for it (a kick's reason) go out before the revocation.
    this.flush();
    this.sessions.delete(session);
    clearTimeout(entry.expires);
    for (const key of this.textStrikes.keys()) if (key.endsWith("\n" + session)) this.textStrikes.delete(key);
    this.rejects.delete(session);
    if (revoke) this.write({ op: "revoke", session });
    if (entry.connection) this.hub.detach(entry.connection);
  }

  private send(session: string, text: boolean, record: RecordData): void {
    if (this.sessions.has(session)) this.enqueue({ text, sessions: [session], record });
  }

  private admit(entry: Session): boolean {
    const now = performance.now();
    entry.credit = Math.min(REQUEST_BURST, entry.credit + (now - entry.at) / 1000 * REQUESTS_PER_SECOND);
    entry.at = now;
    if (entry.credit < 1) return false;
    entry.credit--;
    return true;
  }

  private onEvent({ session, event, record, text }: Event): void {
    const entry = this.sessions.get(session);
    if (!entry) return;
    if (event === "left") return this.drop(session, false);
    if (event === "joined" && !entry.connection) {
      const connection = this.hub.attach(entry.token, {
        send: (data) => {
          if (!this.sessions.has(session)) return;
          // Hub frames begin with their event name; read it without parsing each copy.
          const event = /^\{"event":"([\w.-]*)"/.exec(data)?.[1] ?? String(JSON.parse(data).event);
          const text = event.startsWith("text.") || event === "message" || event === "message.updated";
          if (event !== "hello") return this.enqueue({ text, sessions: [session], data });
          this.send(session, text, { ...JSON.parse(data), challenge: entry.challenge });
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
        record.op.startsWith("text.") !== text) return this.drop(session);
    if (entry.busy >= 16 || !this.admit(entry)) {
      return this.send(session, text, { re: record.id, ok: false, error: "busy", message: "Too many requests. Slow down.", retryAfter: 1 });
    }
    if (record.op === "device.register") {
      const bundle = record.bundle as RecordData;
      const proof = Buffer.from("invid-device-proof-v2\n" + JSON.stringify([entry.device, entry.challenge]));
      if (connection.deviceId || bundle?.deviceId !== entry.device || typeof bundle.ed25519 !== "string" ||
          typeof record.proof !== "string" || !verifySignature(bundle.ed25519, proof, record.proof)) return this.drop(session);
    } else if (!connection.deviceId) return this.drop(session);
    const re = record.id;
    if (/^(voice|text)\.(package|welcome|confirm|reject)$/.test(record.op) || record.op === "text.prepare") {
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
