// The server's live state and every action on it: who is connected, which
// channel they sit in, text, and the admin actions. The app reaches it over
// a WebSocket (clientServer.ts) and the web panel calls the same methods
// (panelServer.ts), so both follow one set of rules.

import { once } from "node:events";
import { createReadStream, createWriteStream, mkdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { can, checkPassword, randomToken, type Action, type Identity } from "./auth.ts";
import { log } from "./log.ts";
import type { Voice, VoiceState } from "./livekit.ts";
import { ADMIN_ROLE, BITRATES, randomId, type Channel, type ChannelFile, type Member, type Store } from "./store.ts";

export const PROTOCOL = 1;
const SESSION_TTL_MS = 12 * 3600_000;
const MESSAGE_MAX = 2000;
const HISTORY_PAGE = 50;
/** Text flood guard: this many messages per window, per connection. */
const TEXT_BURST = 8;
const TEXT_WINDOW_MS = 10_000;

/** What the hub needs from a WebSocket; tests pass a plain object. */
export interface Socket {
  send(data: string): void;
  close(code?: number, reason?: string): void;
}

/** Whoever is acting: a connected member, or the web panel (all permissions). */
export interface Actor {
  name: string;
  permissions: string[];
  memberId?: number;
}

export const PANEL: Actor = { name: "panel", permissions: ["*"] };

export interface Connection {
  member: Member;
  socket: Socket;
  channelId: string | null;
  muted: boolean;
  deafened: boolean;
  sent: number[];
  connectedAt: number;
  /** When the person last did something: spoke, typed, changed channel. */
  activeAt: number;
  /** Round trip to the app in milliseconds, once measured. */
  ping: number | null;
  /** What the app last reported about its own media connection. */
  stats: MediaStats | null;
}

/** An app's own account of its voice connection. Reported, not measured here. */
export interface MediaStats {
  at: number;
  bytesSent: number;
  bytesReceived: number;
  /** Bytes a second over the last interval. */
  rateSent: number;
  rateReceived: number;
  /** Percent of packets lost in each direction over the last interval. */
  lossSent: number;
  lossReceived: number;
  /** What the microphone is encoded at, in bits a second. */
  voiceBitrate: number;
}

const FILE_NAME_MAX = 120;

export interface Presence {
  id: number;
  username: string;
  avatar: string | null;
  channelId: string | null;
  muted: boolean;
  deafened: boolean;
  serverMuted: boolean;
  admin: boolean;
}

/** A refusal the person should see. `code` is stable; `message` is for people. */
export class Refusal extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const refuse = (code: string, message: string): never => {
  throw new Refusal(code, message);
};

function text(value: unknown, max: number, what: string, required = true): string {
  const clean = typeof value === "string" ? value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim() : "";
  if (!clean && required) refuse("invalid", `${what} is needed.`);
  if (clean.length > max) refuse("invalid", `${what} can be up to ${max} characters.`);
  return clean;
}

const count = (value: unknown, max: number): number => {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.min(Math.round(number), max) : 0;
};

/** A file name safe to show and to hand back as a download name. */
function fileName(value: unknown): string {
  const base = String(value ?? "").replace(/[\u0000-\u001f\u007f"<>|*?:]/g, "").split(/[\\/]/).pop()!.trim().replace(/^\.+/, "");
  if (!base) refuse("invalid", "The file needs a name.");
  if (base.length <= FILE_NAME_MAX) return base;
  const dot = base.lastIndexOf(".");
  const extension = dot > 0 && base.length - dot <= 12 ? base.slice(dot) : "";
  return base.slice(0, FILE_NAME_MAX - extension.length) + extension;
}

function bitrate(value: unknown): number {
  const number = Math.round(Number(value));
  if (!Number.isFinite(number) || number < BITRATES.min || number > BITRATES.max) {
    refuse("invalid", `Bitrate must be between ${BITRATES.min / 1000} and ${BITRATES.max / 1000} kbps.`);
  }
  return number;
}

type Payload = Record<string, unknown>;

export class Hub {
  readonly online = new Map<number, Connection>();
  private readonly sessions = new Map<string, { memberId: number; expiresAt: number }>();
  private readonly store: Store;
  private readonly voice: Voice;
  private readonly version: string;
  /** Where channel files are kept; file transfer is off without it. */
  private readonly filesDir: string | undefined;
  /** Bytes of uploads in flight, counted against the quota. */
  private incoming = 0;

  constructor(store: Store, voice: Voice, version: string, filesDir?: string) {
    this.store = store;
    this.voice = voice;
    this.version = version;
    this.filesDir = filesDir;
    if (filesDir) mkdirSync(filesDir, { recursive: true });
  }

  // Views

  info() {
    return {
      protocol: PROTOCOL,
      serverId: this.store.serverId,
      name: this.store.setting("serverName"),
      passwordRequired: Boolean(this.store.setting("serverPassword")),
      online: this.online.size,
      maxUsers: Number(this.store.setting("maxUsers")),
      version: this.version,
    };
  }

  presence(): Presence[] {
    return [...this.online.values()].map(({ member, channelId, muted, deafened }) => ({
      id: member.id,
      username: member.username,
      avatar: member.avatar,
      channelId,
      muted,
      deafened,
      serverMuted: member.serverMuted,
      admin: member.admin,
    }));
  }

  private broadcast(event: string, data: Payload): void {
    const frame = JSON.stringify({ event, ...data });
    for (const connection of this.online.values()) connection.socket.send(frame);
  }

  private tell(connection: Connection, event: string, data: Payload = {}): void {
    connection.socket.send(JSON.stringify({ event, ...data }));
  }

  private broadcastPresence(): void {
    this.broadcast("presence", { members: this.presence() });
  }

  private broadcastChannels(): void {
    this.broadcast("channels", { channels: this.store.channels() });
  }

  /** Re-reads a connected member after a role, mute or name change. */
  private refresh(memberId: number): Connection | undefined {
    const connection = this.online.get(memberId);
    const member = this.store.member(memberId);
    if (connection && member) {
      connection.member = member;
      this.tell(connection, "me", { me: this.me(member) });
    }
    return connection;
  }

  private me(member: Member) {
    return {
      id: member.id,
      username: member.username,
      avatar: member.avatar,
      admin: member.admin,
      serverMuted: member.serverMuted,
      permissions: this.store.permissions(member.id),
    };
  }

  private require(actor: Actor, action: Action): void {
    if (!can(actor.permissions, action)) refuse("forbidden", "You need to be an admin to do that.");
  }

  private channelOr404(id: unknown): Channel {
    return (typeof id === "string" && this.store.channel(id)) || refuse("not_found", "That channel no longer exists.");
  }

  private memberOr404(id: unknown): Member {
    return this.store.member(Number(id)) ?? refuse("not_found", "That person has not connected to this server.");
  }

  // Sessions

  /** Opens a session for someone whose voice pass checked out. */
  createSession(identity: Identity, password: unknown): { token: string; expiresAt: number } {
    const ban = this.store.banFor(identity.id);
    if (ban) refuse("banned", ban.reason ? `You are banned from this server: ${ban.reason}` : "You are banned from this server.");
    const required = this.store.setting("serverPassword");
    if (required && !checkPassword(password, required)) {
      refuse(password ? "wrong_password" : "password_required", password ? "That password is wrong." : "This server needs a password.");
    }
    if (!this.online.has(identity.id) && this.online.size >= Number(this.store.setting("maxUsers"))) {
      refuse("full", "This server is full.");
    }
    this.store.touchMember(identity.id, identity.username, identity.avatar);
    const now = Date.now();
    for (const [token, session] of this.sessions) if (session.expiresAt < now) this.sessions.delete(token);
    const token = randomToken();
    const expiresAt = now + SESSION_TTL_MS;
    this.sessions.set(token, { memberId: identity.id, expiresAt });
    return { token, expiresAt };
  }

  /** Binds a WebSocket to a session. Null when the token is unknown or spent. */
  attach(token: unknown, socket: Socket): Connection | null {
    const session = typeof token === "string" ? this.sessions.get(token) : undefined;
    if (!session || session.expiresAt < Date.now()) return null;
    const member = this.store.member(session.memberId);
    if (!member || this.store.banFor(member.id)) return null;

    // One connection per person: a new one takes over from the old.
    const previous = this.online.get(member.id);
    if (previous) {
      this.tell(previous, "replaced");
      previous.socket.close(4001, "Connected from somewhere else");
      if (previous.channelId) void this.voice.remove(previous.channelId, member.id);
    }
    const now = Date.now();
    const connection: Connection = {
      member, socket, channelId: null, muted: false, deafened: false, sent: [],
      connectedAt: now, activeAt: now, ping: null, stats: null,
    };
    this.online.set(member.id, connection);
    this.tell(connection, "hello", {
      protocol: PROTOCOL,
      server: { id: this.store.serverId, name: this.store.setting("serverName"), version: this.version },
      me: this.me(member),
      channels: this.store.channels(),
      members: this.presence(),
      voice: this.voice.state,
      limits: { message: MESSAGE_MAX, bitrate: BITRATES, file: this.fileLimit() },
    });
    this.broadcastPresence();
    log.info("hub", `${member.username} connected`);
    return connection;
  }

  detach(connection: Connection): void {
    if (this.online.get(connection.member.id) !== connection) return;
    this.online.delete(connection.member.id);
    if (connection.channelId) void this.voice.remove(connection.channelId, connection.member.id);
    this.broadcastPresence();
    log.info("hub", `${connection.member.username} disconnected`);
  }

  /** Ends every session a person holds and closes their connection. */
  private drop(memberId: number, event: string, reason: string): void {
    for (const [token, session] of this.sessions) if (session.memberId === memberId) this.sessions.delete(token);
    const connection = this.online.get(memberId);
    if (!connection) return;
    this.tell(connection, event, { reason });
    this.detach(connection);
    connection.socket.close(4002, event);
  }

  // Voice

  /** LiveKit reports a media connection: allow it only where we placed them. */
  mediaJoined(room: string, identity: string): void {
    const connection = this.online.get(Number(identity));
    if (!connection || connection.channelId !== room) void this.voice.remove(room, identity);
  }

  voiceChanged(state: VoiceState): void {
    if (state !== "running") for (const connection of this.online.values()) connection.channelId = null;
    this.broadcast("voice", { voice: state });
    this.broadcastPresence();
  }

  private async place(connection: Connection, channel: Channel): Promise<string> {
    if (this.voice.state !== "running") refuse("voice_offline", "Voice is offline on this server right now.");
    const previous = connection.channelId;
    connection.channelId = channel.id;
    let token: string;
    try {
      token = await this.voice.joinToken(channel, connection.member);
    } catch (error) {
      connection.channelId = previous;
      log.error("hub", `Could not open ${channel.name}: ${(error as Error).message}`);
      return refuse("voice_offline", "Voice is offline on this server right now.");
    }
    if (previous && previous !== channel.id) void this.voice.remove(previous, connection.member.id);
    this.broadcastPresence();
    return token;
  }

  // Requests from the app

  async handle(connection: Connection, request: Payload): Promise<Payload> {
    const actor: Actor = {
      name: connection.member.username,
      memberId: connection.member.id,
      permissions: this.store.permissions(connection.member.id),
    };
    // Anything the person does counts as activity, bar the app's own reports.
    if (request.op !== "stats.report" && request.op !== "member.info" && request.op !== "files.list") connection.activeAt = Date.now();
    switch (request.op) {
      case "activity":
        return {};
      case "stats.report": {
        const percent = (value: unknown) => Math.min(Number(value) > 0 ? Number(value) : 0, 100);
        connection.stats = {
          at: Date.now(),
          bytesSent: count(request.bytesSent, 1e13),
          bytesReceived: count(request.bytesReceived, 1e13),
          rateSent: count(request.rateSent, 1e9),
          rateReceived: count(request.rateReceived, 1e9),
          lossSent: percent(request.lossSent),
          lossReceived: percent(request.lossReceived),
          voiceBitrate: count(request.voiceBitrate, 1e7),
        };
        return {};
      }
      case "member.info":
        return { info: this.memberInfo(request.userId) };
      case "files.list": {
        const channel = this.channelOr404(request.channelId);
        return { files: this.store.files(channel.id), limit: this.fileLimit() };
      }
      case "file.delete":
        this.deleteFile(actor, request.fileId);
        return {};
      case "channel.join": {
        const channel = this.channelOr404(request.channelId);
        return { channelId: channel.id, token: await this.place(connection, channel) };
      }
      case "channel.leave": {
        const previous = connection.channelId;
        connection.channelId = null;
        if (previous) void this.voice.remove(previous, connection.member.id);
        this.broadcastPresence();
        return {};
      }
      case "voice.state":
        connection.muted = Boolean(request.muted);
        connection.deafened = Boolean(request.deafened);
        this.broadcastPresence();
        return {};
      case "text.history": {
        const channel = this.channelOr404(request.channelId);
        const before = Number.isSafeInteger(request.before) ? Number(request.before) : null;
        return this.store.history(channel.id, before, HISTORY_PAGE);
      }
      case "text.send": {
        const channel = this.channelOr404(request.channelId);
        const body = text(request.body, MESSAGE_MAX, "A message");
        const now = Date.now();
        connection.sent = connection.sent.filter((at) => now - at < TEXT_WINDOW_MS);
        if (connection.sent.length >= TEXT_BURST) refuse("slow_down", "You're sending messages too quickly.");
        connection.sent.push(now);
        const message = this.store.addMessage(channel.id, connection.member.id, body);
        this.broadcast("message", { message });
        return { message };
      }
      case "text.edit": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted) return refuse("not_found", "That message no longer exists.");
        if (current.author.id !== connection.member.id) refuse("forbidden", "You can only edit your own messages.");
        const message = this.store.editMessage(current.id, text(request.body, MESSAGE_MAX, "A message"))!;
        this.broadcast("message.updated", { message });
        return { message };
      }
      case "text.delete": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted) return refuse("not_found", "That message no longer exists.");
        if (current.author.id !== connection.member.id) this.require(actor, "message.moderate");
        const message = this.store.deleteMessage(current.id)!;
        if (current.author.id !== connection.member.id) this.store.audit(actor.name, "message.delete", `${current.author.username} in ${current.channelId}`);
        this.broadcast("message.updated", { message });
        return {};
      }
      case "key.redeem": {
        if (!this.store.redeemPrivilegeKey(text(request.key, 64, "A privilege key"), connection.member)) {
          refuse("invalid_key", "That privilege key is wrong or was already used.");
        }
        this.store.audit(actor.name, "key.redeem", "became admin");
        this.refresh(connection.member.id);
        this.broadcastPresence();
        return {};
      }
      case "channel.create":
        return { channel: this.createChannel(actor, request) };
      case "channel.update":
        return { channel: await this.updateChannel(actor, request.channelId, request) };
      case "channel.delete":
        await this.deleteChannel(actor, request.channelId);
        return {};
      case "channel.reorder":
        this.reorderChannels(actor, request.ids);
        return {};
      case "member.kick":
        this.kick(actor, request.userId, request.reason);
        return {};
      case "member.move":
        await this.move(actor, request.userId, request.channelId);
        return {};
      case "member.mute":
        await this.serverMute(actor, request.userId, Boolean(request.muted));
        return {};
      case "member.ban":
        this.ban(actor, request.userId, request.reason);
        return {};
      case "member.unban":
        this.unban(actor, request.userId);
        return {};
      case "member.admin":
        this.setAdmin(actor, request.userId, Boolean(request.admin));
        return {};
      case "bans.list":
        this.require(actor, "member.ban");
        return { bans: this.store.bans() };
      default:
        return refuse("unknown_op", "This server does not understand that request.");
    }
  }

  // Admin actions, shared with the panel

  createChannel(actor: Actor, input: Payload): Channel {
    this.require(actor, "channel.manage");
    if (this.store.channels().length >= 200) refuse("invalid", "This server has as many channels as it can hold.");
    const channel = this.store.createChannel({
      name: text(input.name, 40, "A channel name"),
      topic: text(input.topic, 200, "A topic", false),
      bitrate: input.bitrate === undefined ? undefined : bitrate(input.bitrate),
      screenshare: input.screenshare === undefined ? undefined : Boolean(input.screenshare),
    });
    this.store.audit(actor.name, "channel.create", channel.name);
    this.broadcastChannels();
    return channel;
  }

  async updateChannel(actor: Actor, id: unknown, input: Payload): Promise<Channel> {
    this.require(actor, "channel.manage");
    const current = this.channelOr404(id);
    const channel = this.store.updateChannel(current.id, {
      ...(input.name !== undefined && { name: text(input.name, 40, "A channel name") }),
      ...(input.topic !== undefined && { topic: text(input.topic, 200, "A topic", false) }),
      ...(input.bitrate !== undefined && { bitrate: bitrate(input.bitrate) }),
      ...(input.screenshare !== undefined && { screenshare: Boolean(input.screenshare) }),
      ...(input.isDefault === true && { isDefault: true }),
    })!;
    this.store.audit(actor.name, "channel.update", channel.name);
    this.broadcastChannels();
    // Sharing switched off applies to the people already inside.
    if (current.screenshare !== channel.screenshare) {
      for (const connection of this.online.values()) {
        if (connection.channelId === channel.id) await this.voice.setCanPublish(channel, connection.member.id, !connection.member.serverMuted);
      }
    }
    return channel;
  }

  async deleteChannel(actor: Actor, id: unknown): Promise<void> {
    this.require(actor, "channel.manage");
    const channel = this.channelOr404(id);
    if (channel.isDefault) refuse("invalid", "The default channel can't be deleted. Make another channel the default first.");
    for (const file of this.store.files(channel.id)) this.removeFile(file);
    this.store.deleteChannel(channel.id);
    this.store.audit(actor.name, "channel.delete", channel.name);
    for (const connection of this.online.values()) {
      if (connection.channelId !== channel.id) continue;
      connection.channelId = null;
      this.tell(connection, "moved", { channelId: null, token: null, reason: "The channel was deleted." });
    }
    await this.voice.closeRoom(channel.id);
    this.broadcastChannels();
    this.broadcastPresence();
  }

  reorderChannels(actor: Actor, ids: unknown): void {
    this.require(actor, "channel.manage");
    if (!Array.isArray(ids) || ids.some((id) => typeof id !== "string")) refuse("invalid", "A list of channels is needed.");
    this.store.reorderChannels(ids as string[]);
    this.broadcastChannels();
  }

  kick(actor: Actor, userId: unknown, reason: unknown): void {
    this.require(actor, "member.kick");
    const member = this.memberOr404(userId);
    if (!this.online.has(member.id)) refuse("not_found", `${member.username} is not connected.`);
    const why = text(reason, 200, "A reason", false);
    this.store.audit(actor.name, "member.kick", why ? `${member.username}: ${why}` : member.username);
    this.drop(member.id, "kicked", why);
  }

  ban(actor: Actor, userId: unknown, reason: unknown): void {
    this.require(actor, "member.ban");
    const member = this.memberOr404(userId);
    if (member.id === actor.memberId) refuse("invalid", "You can't ban yourself.");
    const why = text(reason, 200, "A reason", false);
    this.store.ban(member.id, member.username, why, actor.name);
    this.store.revokeRole(member.id, ADMIN_ROLE);
    this.store.audit(actor.name, "member.ban", why ? `${member.username}: ${why}` : member.username);
    this.drop(member.id, "banned", why);
  }

  unban(actor: Actor, userId: unknown): void {
    this.require(actor, "member.ban");
    if (!this.store.unban(Number(userId))) refuse("not_found", "That person is not banned.");
    this.store.audit(actor.name, "member.unban", String(userId));
  }

  /** Puts someone in a channel, or out of voice with `channelId` null. */
  async move(actor: Actor, userId: unknown, channelId: unknown): Promise<void> {
    this.require(actor, "member.move");
    const member = this.memberOr404(userId);
    const connection = this.online.get(member.id) ?? refuse("not_found", `${member.username} is not connected.`);
    if (channelId === null || channelId === undefined) {
      const previous = connection.channelId;
      connection.channelId = null;
      if (previous) void this.voice.remove(previous, member.id);
      this.tell(connection, "moved", { channelId: null, token: null, reason: `${actor.name} removed you from the channel.` });
      this.broadcastPresence();
      return;
    }
    const channel = this.channelOr404(channelId);
    const token = await this.place(connection, channel);
    this.store.audit(actor.name, "member.move", `${member.username} to ${channel.name}`);
    this.tell(connection, "moved", { channelId: channel.id, token, reason: `${actor.name} moved you to ${channel.name}.` });
  }

  async serverMute(actor: Actor, userId: unknown, muted: boolean): Promise<void> {
    this.require(actor, "member.mute");
    const member = this.memberOr404(userId);
    this.store.setServerMuted(member.id, muted);
    this.store.audit(actor.name, muted ? "member.mute" : "member.unmute", member.username);
    const connection = this.refresh(member.id);
    const channel = connection?.channelId ? this.store.channel(connection.channelId) : undefined;
    if (channel) await this.voice.setCanPublish(channel, member.id, !muted);
    this.broadcastPresence();
  }

  setAdmin(actor: Actor, userId: unknown, admin: boolean): void {
    this.require(actor, "role.grant");
    const member = this.memberOr404(userId);
    if (admin) this.store.grantRole(member.id, ADMIN_ROLE, actor.name);
    else this.store.revokeRole(member.id, ADMIN_ROLE);
    this.store.audit(actor.name, admin ? "role.grant" : "role.revoke", `${member.username}: admin`);
    this.refresh(member.id);
    this.broadcastPresence();
  }

  // Client info

  /** What a person sees when they ask about someone on the server. */
  memberInfo(userId: unknown) {
    const member = this.memberOr404(userId);
    const connection = this.online.get(member.id) ?? refuse("not_found", `${member.username} is not connected.`);
    const now = Date.now();
    // Figures older than this are from a media connection that has ended.
    const stats = connection.stats && now - connection.stats.at < 15_000 && connection.channelId ? connection.stats : null;
    return {
      id: member.id,
      username: member.username,
      admin: member.admin,
      channelId: connection.channelId,
      connectedMs: now - connection.connectedAt,
      idleMs: now - connection.activeAt,
      ping: connection.ping,
      stats,
    };
  }

  /** The measured round trip of a connection's last ping. */
  pinged(connection: Connection, milliseconds: number): void {
    connection.ping = Math.max(0, Math.round(milliseconds));
  }

  // Channel files

  private fileLimit(): { maxBytes: number; enabled: boolean } {
    const maxBytes = Number(this.store.setting("maxFileMb")) * 1024 * 1024;
    return { maxBytes, enabled: Boolean(this.filesDir) && maxBytes > 0 };
  }

  /** The connected person a session token belongs to. */
  sessionConnection(token: unknown): Connection {
    const session = typeof token === "string" ? this.sessions.get(token) : undefined;
    const connection = session && session.expiresAt > Date.now() ? this.online.get(session.memberId) : undefined;
    return connection ?? refuse("signed_out", "Connect to the server first.");
  }

  /** Stores an upload from `body`, which must deliver exactly `size` bytes. */
  async addFile(connection: Connection, channelId: unknown, name: unknown, size: number, body: Readable): Promise<ChannelFile> {
    const limit = this.fileLimit();
    if (!limit.enabled || !this.filesDir) refuse("files_off", "File transfer is switched off on this server.");
    const channel = this.channelOr404(channelId);
    const clean = fileName(name);
    if (!Number.isInteger(size) || size <= 0) refuse("invalid", "The file is empty.");
    if (size > limit.maxBytes) refuse("too_large", `Files can be up to ${Math.floor(limit.maxBytes / 1048576)} MB on this server.`);
    const quota = Number(this.store.setting("filesQuotaMb")) * 1024 * 1024;
    if (this.store.filesSize() + this.incoming + size > quota) refuse("full", "This server's file storage is full. Ask an admin to remove some files.");

    const id = randomId(20);
    const path = join(this.filesDir!, id);
    this.incoming += size;
    let received = 0;
    const out = createWriteStream(path, { mode: 0o600 });
    try {
      await pipeline(body, async function* (source: AsyncIterable<Buffer>) {
        for await (const chunk of source) {
          received += chunk.length;
          if (received > size) throw new Refusal("invalid", "The upload was larger than it said.");
          yield chunk;
        }
      }, out);
      if (received !== size) throw new Refusal("invalid", "The upload was cut short.");
    } catch (failure) {
      // The file may not have been opened yet; remove it only once it is closed,
      // or it would be created after the removal and left behind.
      if (!out.closed) await once(out, "close").catch(() => undefined);
      rmSync(path, { force: true });
      throw failure instanceof Refusal ? failure : new Refusal("invalid", "The upload was cut short.");
    } finally {
      this.incoming -= size;
    }
    // The channel may have been deleted while the bytes arrived.
    if (!this.store.channel(channel.id)) {
      rmSync(path, { force: true });
      refuse("not_found", "That channel no longer exists.");
    }
    const file: ChannelFile = {
      id, channelId: channel.id, name: clean, size,
      uploader: { id: connection.member.id, username: connection.member.username },
      createdAt: Date.now(),
    };
    this.store.addFile(file);
    connection.activeAt = Date.now();
    this.broadcast("files", { channelId: channel.id });
    log.info("hub", `${connection.member.username} uploaded ${clean} (${size} bytes) to ${channel.name}`);
    return file;
  }

  /** A stored file ready to send. */
  openFile(fileId: unknown): { file: ChannelFile; stream: Readable } {
    const file = (typeof fileId === "string" && this.filesDir ? this.store.file(fileId) : undefined) ?? refuse("not_found", "That file no longer exists.");
    const path = join(this.filesDir!, file.id);
    try {
      if (statSync(path).size !== file.size) throw new Error("size");
    } catch {
      return refuse("not_found", "That file no longer exists.");
    }
    return { file, stream: createReadStream(path) };
  }

  deleteFile(actor: Actor, fileId: unknown): void {
    const file = (typeof fileId === "string" ? this.store.file(fileId) : undefined) ?? refuse("not_found", "That file no longer exists.");
    if (file.uploader.id !== actor.memberId) {
      this.require(actor, "file.manage");
      this.store.audit(actor.name, "file.delete", `${file.name} from ${file.uploader.username}`);
    }
    this.removeFile(file);
    this.broadcast("files", { channelId: file.channelId });
  }

  private removeFile(file: ChannelFile): void {
    this.store.deleteFile(file.id);
    if (this.filesDir) rmSync(join(this.filesDir, file.id), { force: true });
  }

  /** The server's name changed in the panel. */
  renamed(): void {
    this.broadcast("server", { server: { id: this.store.serverId, name: this.store.setting("serverName"), version: this.version } });
  }

  /** Closes every connection, for a shutdown or restart. */
  closeAll(reason: string): void {
    for (const connection of [...this.online.values()]) {
      this.tell(connection, "closing", { reason });
      this.online.delete(connection.member.id);
      connection.socket.close(1001, "Server closing");
    }
  }
}
