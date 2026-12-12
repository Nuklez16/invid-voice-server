// The server's live state and every action on it: who is connected, which
// channel they sit in, text, and the admin actions. The app reaches it over
// a WebSocket (clientServer.ts) and the web panel calls the same methods
// (panelServer.ts), so both follow one set of rules.

import { once } from "node:events";
import { closeSync, createReadStream, createWriteStream, mkdirSync, openSync, readSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { can, checkPassword, randomToken, type Action, type Identity } from "./auth.ts";
import { log } from "./log.ts";
import type { Voice, VoiceState } from "./livekit.ts";
import { EMOJI_MAX_BYTES, EMOJI_NAME, EMOJI_TYPES, kindOf, sniff, SNIFF_BYTES, type MediaKind } from "./media.ts";
import { ADMIN_ROLE, BITRATES, CHANNEL_KINDS, randomId, type Attachment, type Channel, type ChannelKind, type ChannelFile, type Emoji, type Member, type Store } from "./store.ts";

export const PROTOCOL = 1;
const SESSION_TTL_MS = 12 * 3600_000;
const MESSAGE_MAX = 2000;
const HISTORY_PAGE = 50;
/** Text flood guard: this many messages per window, per connection. */
const TEXT_BURST = 8;
const TEXT_WINDOW_MS = 10_000;
/** The most attachments one message carries. */
const ATTACHMENTS_MAX = 4;
/** Attachments uploaded but never sent are cleared after this long. */
const UNSENT_MS = 60 * 60_000;
/** A typing notice is passed on at most this often per person. */
const TYPING_MS = 2_000;
/** How often everyone is told how good each other's connection is. */
const QUALITY_MS = 5_000;
const AWAY_MESSAGE_MAX = 80;
/** Different emoji one message can gather, as Discord allows. */
const REACTIONS_MAX = 20;
const REACT_BURST = 20;
/** One emoji character (with its modifiers and joiners), or a server emoji by name. */
const STANDARD_EMOJI = /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|[#*0-9]\ufe0f?\u20e3)[\p{Extended_Pictographic}\p{Emoji_Modifier}\p{Regional_Indicator}\u200d\ufe0f\u20e3]*$/u;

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
  away: boolean;
  awayMessage: string;
  typedAt: number;
  reacted: number[];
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
  away: boolean;
  awayMessage: string;
}

/** How good a person's connection is, for the signal beside their name. */
export interface Quality {
  id: number;
  ping: number | null;
  /** The worse of their packet loss either way, in percent; null when not in a channel. */
  loss: number | null;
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
    // Housekeeping that must not keep the process alive on its own.
    setInterval(() => this.broadcastQuality(), QUALITY_MS).unref();
    setInterval(() => this.clearUnsent(), 10 * 60_000).unref();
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
    return [...this.online.values()].map(({ member, channelId, muted, deafened, away, awayMessage }) => ({
      id: member.id,
      username: member.username,
      avatar: member.avatar,
      channelId,
      muted,
      deafened,
      serverMuted: member.serverMuted,
      admin: member.admin,
      away,
      awayMessage,
    }));
  }

  quality(): Quality[] {
    const now = Date.now();
    return [...this.online.values()].map(({ member, ping, stats, channelId }) => ({
      id: member.id,
      ping,
      loss: stats && channelId && now - stats.at < 15_000 ? Math.round(Math.max(stats.lossSent, stats.lossReceived) * 10) / 10 : null,
    }));
  }

  private lastQuality = "";

  private broadcastQuality(): void {
    const members = this.quality();
    const key = JSON.stringify(members);
    if (key === this.lastQuality) return;
    this.lastQuality = key;
    this.broadcast("quality", { members });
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
      connectedAt: now, activeAt: now, ping: null, stats: null, away: false, awayMessage: "", typedAt: 0, reacted: [],
    };
    this.online.set(member.id, connection);
    this.tell(connection, "hello", {
      protocol: PROTOCOL,
      server: { id: this.store.serverId, name: this.store.setting("serverName"), version: this.version },
      me: this.me(member),
      channels: this.store.channels(),
      members: this.presence(),
      voice: this.voice.state,
      limits: { message: MESSAGE_MAX, bitrate: BITRATES, file: this.fileLimit(), attachments: this.attachmentLimits() },
      emojis: this.emojiList(),
    });
    this.tell(connection, "quality", { members: this.quality() });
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
    if (channel.kind === "text") refuse("invalid", `${channel.name} is a text channel; there is no voice to join.`);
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
    if (!["stats.report", "member.info", "files.list", "voice.state"].includes(String(request.op))) connection.activeAt = Date.now();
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
        if (request.away !== undefined) {
          connection.away = Boolean(request.away);
          connection.awayMessage = connection.away ? text(request.awayMessage, AWAY_MESSAGE_MAX, "An away message", false) : "";
        }
        this.broadcastPresence();
        return {};
      case "typing": {
        const channel = this.channelOr404(request.channelId);
        const now = Date.now();
        if (now - connection.typedAt >= TYPING_MS) {
          connection.typedAt = now;
          const frame = JSON.stringify({ event: "typing", channelId: channel.id, userId: connection.member.id });
          for (const other of this.online.values()) if (other !== connection) other.socket.send(frame);
        }
        return {};
      }
      case "text.history": {
        const channel = this.channelOr404(request.channelId);
        const before = Number.isSafeInteger(request.before) ? Number(request.before) : null;
        return this.store.history(channel.id, before, HISTORY_PAGE);
      }
      case "text.send": {
        const channel = this.channelOr404(request.channelId);
        const attachments = this.unsent(connection, channel.id, request.attachmentIds);
        const body = text(request.body, MESSAGE_MAX, "A message", attachments.length === 0);
        const now = Date.now();
        connection.sent = connection.sent.filter((at) => now - at < TEXT_WINDOW_MS);
        if (connection.sent.length >= TEXT_BURST) refuse("slow_down", "You're sending messages too quickly.");
        connection.sent.push(now);
        connection.typedAt = 0;
        let replyTo: number | null = null;
        if (request.replyTo !== undefined && request.replyTo !== null) {
          const original = this.store.message(Number(request.replyTo));
          if (!original || original.channelId !== channel.id) refuse("not_found", "The message you replied to no longer exists.");
          replyTo = original!.id;
        }
        const message = this.store.addMessage(channel.id, connection.member.id, body, attachments, replyTo);
        this.broadcast("message", { message });
        return { message };
      }
      case "text.edit": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted) return refuse("not_found", "That message no longer exists.");
        if (current.author.id !== connection.member.id) refuse("forbidden", "You can only edit your own messages.");
        const message = this.store.editMessage(current.id, text(request.body, MESSAGE_MAX, "A message", current.attachments.length === 0))!;
        this.broadcast("message.updated", { message });
        return { message };
      }
      case "text.delete": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted) return refuse("not_found", "That message no longer exists.");
        if (current.author.id !== connection.member.id) this.require(actor, "message.moderate");
        const message = this.store.deleteMessage(current.id)!;
        for (const id of this.store.attachmentIds({ messageId: current.id })) this.removeAttachment(id);
        if (current.author.id !== connection.member.id) this.store.audit(actor.name, "message.delete", `${current.author.username} in ${current.channelId}`);
        this.broadcast("message.updated", { message });
        return {};
      }
      case "reaction.add":
      case "reaction.remove": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted) return refuse("not_found", "That message no longer exists.");
        const emoji = this.reactionEmoji(request.emoji);
        const on = request.op === "reaction.add";
        const now = Date.now();
        connection.reacted = connection.reacted.filter((at) => now - at < TEXT_WINDOW_MS);
        if (connection.reacted.length >= REACT_BURST) refuse("slow_down", "You're reacting too quickly.");
        connection.reacted.push(now);
        if (!this.store.react(current.id, connection.member.id, emoji, on, REACTIONS_MAX)) {
          refuse("full", `A message can have up to ${REACTIONS_MAX} different reactions.`);
        }
        this.broadcast("message.updated", { message: this.store.message(current.id)! });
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
    if (input.kind !== undefined && !CHANNEL_KINDS.includes(input.kind as ChannelKind)) refuse("invalid", "A channel is either voice or text.");
    const channel = this.store.createChannel({
      name: text(input.name, 40, "A channel name"),
      kind: input.kind as ChannelKind | undefined,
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
    // Voice rooms, presence and history all assume a channel keeps its kind.
    if (input.kind !== undefined && input.kind !== current.kind) refuse("invalid", "A channel's kind can't be changed. Make a new channel instead.");
    if (input.isDefault === true && current.kind === "text") refuse("invalid", "Only a voice channel can be the default; people land there when they connect.");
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
    for (const attachment of this.store.attachmentIds({ channelId: channel.id })) this.removeAttachment(attachment);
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
    const id = randomId(20);
    await this.receive(join(this.filesDir!, id), size, body);
    // The channel may have been deleted while the bytes arrived.
    if (!this.store.channel(channel.id)) {
      rmSync(join(this.filesDir!, id), { force: true });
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

  /** Writes exactly `size` bytes from `body` to `path`, within the storage limit. Leaves nothing behind on failure. */
  private async receive(path: string, size: number, body: Readable): Promise<void> {
    const quota = Number(this.store.setting("filesQuotaMb")) * 1024 * 1024;
    if (this.store.filesSize() + this.incoming + size > quota) refuse("full", "This server's file storage is full. Ask an admin to remove some files.");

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
  }

  /** A reaction's emoji as stored: one emoji character, or `:name:` of one of this server's emoji. */
  private reactionEmoji(value: unknown): string {
    const emoji = typeof value === "string" ? value.trim() : "";
    const custom = /^:([a-z0-9_]{2,32}):$/.exec(emoji);
    if (custom && this.store.emojis().some((item) => item.name === custom[1])) return emoji;
    if (emoji.length <= 32 && STANDARD_EMOJI.test(emoji)) return emoji;
    return refuse("invalid", "That is not an emoji.");
  }

  // Chat attachments

  attachmentLimits(): Record<MediaKind, number> {
    const mb = (key: "maxImageMb" | "maxVideoMb" | "maxAudioMb") => this.filesDir ? Number(this.store.setting(key)) * 1024 * 1024 : 0;
    return { image: mb("maxImageMb"), video: mb("maxVideoMb"), audio: mb("maxAudioMb") };
  }

  /**
   * Stores an image, video or sound for a message `connection` is about to
   * send. It is checked to be what it claims from its first bytes.
   */
  async addAttachment(connection: Connection, channelId: unknown, name: unknown, claimed: string, size: number, body: Readable): Promise<Attachment> {
    const channel = this.channelOr404(channelId);
    const kind = kindOf(claimed) ?? refuse("invalid", "Only images (PNG, JPEG, GIF, WebP), video (MP4, WebM) and sound (MP3, Ogg, WAV, WebM, M4A) can be sent in chat.");
    const limit = this.attachmentLimits()[kind];
    if (!limit) refuse("files_off", `This server does not take ${kind === "audio" ? "sound" : kind} uploads.`);
    if (!Number.isInteger(size) || size <= 0) refuse("invalid", "The file is empty.");
    if (size > limit) refuse("too_large", `${kind === "image" ? "Images" : kind === "video" ? "Videos" : "Sounds"} can be up to ${Math.floor(limit / 1048576)} MB on this server.`);
    const id = randomId(20);
    const path = join(this.filesDir!, id);
    await this.receive(path, size, body);
    const head = Buffer.alloc(SNIFF_BYTES);
    const handle = openSync(path, "r");
    try {
      readSync(handle, head, 0, SNIFF_BYTES, 0);
    } finally {
      closeSync(handle);
    }
    const type = sniff(head, claimed);
    if (!type || kindOf(type) !== kind) {
      rmSync(path, { force: true });
      refuse("invalid", "That file is not the kind it says it is.");
    }
    if (!this.store.channel(channel.id)) {
      rmSync(path, { force: true });
      refuse("not_found", "That channel no longer exists.");
    }
    const attachment: Attachment = { id, kind, type: type!, name: fileName(name), size };
    this.store.addAttachment(attachment, channel.id, connection.member.id);
    return attachment;
  }

  /** The ids of attachments `connection` uploaded to `channelId` and has not sent yet. */
  private unsent(connection: Connection, channelId: string, ids: unknown): string[] {
    if (ids === undefined || ids === null) return [];
    if (!Array.isArray(ids) || ids.length > ATTACHMENTS_MAX) refuse("invalid", `A message can carry up to ${ATTACHMENTS_MAX} attachments.`);
    const list = ids as unknown[];
    for (const id of list) {
      const found = typeof id === "string" ? this.store.attachment(id) : undefined;
      if (!found || found.uploaderId !== connection.member.id || found.messageId !== null || found.channelId !== channelId) {
        refuse("invalid", "An attachment is missing. Attach it again.");
      }
    }
    return [...new Set(list as string[])];
  }

  /** A sent attachment ready to serve, by the type its bytes proved. */
  openAttachment(id: unknown): { attachment: Attachment; path: string } {
    const found = (typeof id === "string" && this.filesDir ? this.store.attachment(id) : undefined) ?? refuse("not_found", "That attachment no longer exists.");
    const path = join(this.filesDir!, found.id);
    try {
      if (statSync(path).size !== found.size) throw new Error("size");
    } catch {
      return refuse("not_found", "That attachment no longer exists.");
    }
    return { attachment: found, path };
  }

  private removeAttachment(id: string): void {
    this.store.deleteAttachment(id);
    if (this.filesDir) rmSync(join(this.filesDir, id), { force: true });
  }

  private clearUnsent(): void {
    for (const id of this.store.attachmentIds({ unsentBefore: Date.now() - UNSENT_MS })) this.removeAttachment(id);
  }

  // Emoji

  emojiList(): { id: string; name: string }[] {
    return this.store.emojis().map(({ id, name }) => ({ id, name }));
  }

  /** Adds a server emoji, from the panel. `data` is the image. */
  addEmoji(actor: Actor, name: unknown, data: Buffer): Emoji {
    this.require(actor, "channel.manage");
    if (!this.filesDir) refuse("files_off", "This server has nowhere to keep emoji.");
    const clean = typeof name === "string" ? name.trim().toLowerCase().replace(/^:|:$/g, "") : "";
    if (!EMOJI_NAME.test(clean)) refuse("invalid", "An emoji's name is 2 to 32 letters, numbers or underscores, such as gg or pog_champ.");
    if (this.store.emojis().some((emoji) => emoji.name === clean)) refuse("invalid", `There is already an emoji called :${clean}:.`);
    if (data.length === 0) refuse("invalid", "Choose an image.");
    if (data.length > EMOJI_MAX_BYTES) refuse("too_large", `An emoji can be up to ${EMOJI_MAX_BYTES / 1024} KB.`);
    const type = sniff(data.subarray(0, SNIFF_BYTES), "image/");
    if (!type || !EMOJI_TYPES.includes(type)) refuse("invalid", "An emoji is a PNG, GIF, WebP or JPEG image.");
    const emoji: Emoji = { id: randomId(16), name: clean, type: type!, size: data.length };
    writeFileSync(join(this.filesDir!, emoji.id), data, { mode: 0o600 });
    this.store.addEmoji(emoji);
    this.store.audit(actor.name, "emoji.add", `:${clean}:`);
    this.broadcast("emojis", { emojis: this.emojiList() });
    return emoji;
  }

  deleteEmoji(actor: Actor, id: unknown): void {
    this.require(actor, "channel.manage");
    const emoji = (typeof id === "string" ? this.store.emoji(id) : undefined) ?? refuse("not_found", "That emoji no longer exists.");
    this.store.deleteEmoji(emoji.id);
    if (this.filesDir) rmSync(join(this.filesDir, emoji.id), { force: true });
    this.store.audit(actor.name, "emoji.delete", `:${emoji.name}:`);
    this.broadcast("emojis", { emojis: this.emojiList() });
  }

  openEmoji(id: unknown): { emoji: Emoji; path: string } {
    const emoji = (typeof id === "string" && this.filesDir ? this.store.emoji(id) : undefined) ?? refuse("not_found", "That emoji no longer exists.");
    return { emoji, path: join(this.filesDir!, emoji.id) };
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
