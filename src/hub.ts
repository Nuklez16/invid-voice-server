// The server's live state and every action on it: who is connected (one
// person may be on several devices), which channel they sit in, text, roles
// and permissions, and the admin actions. The app reaches it over QUIC
// (nativeRelay.ts) and the web panel calls the same methods (panelServer.ts),
// so both follow one set of rules.

import { once } from "node:events";
import { createReadStream, createWriteStream, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { can, checkPassword, randomToken, type Action, type Identity } from "./auth.ts";
import { log } from "./log.ts";
export type VoiceState = "running" | "stopped" | "starting" | "failed";
import { commitSignedBytes, META_CT_MAX, parseBundle, parseCommit, parseSealed, SEALED_CT_MAX, verifySignature } from "./e2ee.ts";
import { createHistoryDevice, historyShare, unwrapSecret, type HistoryKeys } from "./history.ts";
import { EMOJI_NAME, ICON_MAX_BYTES, ICON_TYPES, MEDIA_TYPES, sniff, SNIFF_BYTES, type MediaKind } from "./media.ts";
import { Access, ALL, CHANNEL_KEYS, expandChannel, has, PERMISSION_KEYS, type ChannelKey, type Role } from "./permissions.ts";
import type { NativeRelay } from "./nativeRelay.ts";
import { Refusal, refuse } from "./refusal.ts";
import {
  ADMIN_ROLE, BITRATES, CHANNEL_KINDS, EVERYONE_ROLE, randomId,
  type Attachment, type Category, type Channel, type ChannelKind, type ChannelFile, type CommitHeader, type DeliveredCommit, type Emoji,
  type HistoryCursor, type KnownMember, type Member, type Mentions, type Message, type Sealed, type Store, type StoredImage, type Thread, type Wrap,
} from "./store.ts";

export { Refusal } from "./refusal.ts";

export const PROTOCOL = 2;
/**
 * A session lives this long without a connection: to open the QUIC streams
 * after POST /api/session, and to reconnect after a dropped one. While a
 * connection is open it does not expire; a normal close or a takeover ends it.
 */
export const SESSION_GRACE_MS = 2 * 60_000;
/** Close codes of a clean close handshake (1005: one without a status), meaning the app hung up on purpose. */
const NORMAL_CLOSE = [1000, 1001, 1005];
/** The most devices one person registers. */
const DEVICES_MAX = 10;
/** Removing inactive members: the threshold in days, at least a week. */
export const PRUNE_MIN_DAYS = 7;
const PRUNE_MAX_DAYS = 3650;
/** The most devices one person is connected from at once. */
export const LIVE_DEVICES_MAX = 5;
/** The most connections one person holds, counting ones that have not registered a device yet. */
const CONNECTIONS_MAX = 2 * LIVE_DEVICES_MAX;
/** A device unseen this long is removed, with its wraps. */
export const DEVICE_EXPIRY_MS = 90 * 24 * 60 * 60_000;
/** How often devices are checked for expiry (and once at startup). */
const DEVICE_SWEEP_MS = 24 * 60 * 60_000;
/** A device asked for a text rekey that has not committed it by then is passed over for the next. */
export const TEXT_ASK_MS = 30_000;
/** `e2ee.need` is sent at most this often for one device in one channel. */
const NEED_MS = 30_000;
/** What a sealed message or file stands in for where a name or body is stored. */
const SEALED_ATTACHMENT_NAME = "attachment";
const SEALED_FILE_NAME = "file";
const MESSAGE_MAX = 2000;
const HISTORY_PAGE = 50;
const HISTORY_MAX = 100;
/** The anti-spam message window. */
const TEXT_WINDOW_MS = 10_000;
/** The anti-spam attachment window. */
const ATTACH_WINDOW_MS = 60_000;
/** Refusals for going too fast that time someone out, inside this window. */
const STRIKES = 3;
const STRIKE_WINDOW_MS = 60_000;
/** How long an automatic time-out lasts. */
const AUTO_TIMEOUT_MS = 5 * 60_000;
const TIMEOUT_MAX_MINUTES = 10_080;
const SLOWMODE_MAX = 21_600;
/** The most attachments one message carries. */
const ATTACHMENTS_MAX = 4;
/** Attachments uploaded but never sent are cleared after this long. */
const UNSENT_MS = 60 * 60_000;
/** A typing notice is passed on at most this often per connection. */
const TYPING_MS = 2_000;
/** How often everyone is told how good each other's connection is. */
const QUALITY_MS = 5_000;
const AWAY_MESSAGE_MAX = 80;
/** Different emoji one message can gather, as Discord allows. */
const REACTIONS_MAX = 20;
const REACT_BURST = 20;
/** Mention metadata limits on one message. */
export const MENTION_USERS_MAX = 20;
export const MENTION_ROLES_MAX = 5;
export const PINS_MAX = 50;
/** Pokes one person may send in POKE_WINDOW_MS, to anyone. */
export const POKE_BURST = 5;
const POKE_WINDOW_MS = 30_000;
/** How long a sealed poke may be, as JSON (wraps to up to DEVICES_MAX devices and up to 100 characters). */
const POKE_SEALED_MAX = 32_768;
/** How far a poke's sentAt may be from the server's clock. */
const POKE_CLOCK_MS = 5 * 60_000;
const ROLES_MAX = 250;
const ROLE_NAME_MAX = 32;
const THREAD_NAME_MAX = 100;
const CHANNEL_NAME_MAX = 40;
const TOPIC_MAX = 200;
export const DESCRIPTION_MAX = 2000;
/** The most people a voice channel's user limit can be set to. */
export const USER_LIMIT_MAX = 99;
export const CATEGORIES_MAX = 50;
const CATEGORY_NAME_MAX = 40;
/** Material Symbols the app draws for a category; the server keeps to the ones it has. */
export const CATEGORY_ICONS = [
  "folder", "sports_esports", "emoji_events", "campaign", "groups", "shield", "school", "videocam",
  "mic", "star", "bolt", "local_fire_department", "military_tech", "calendar_month", "coffee", "lock",
] as const;
/**
 * Abilities added within the same protocol, listed in /api/info and hello so
 * an app shows what this server can do and hides the rest.
 */
export const FEATURES = ["categories", "channel.description", "channel.limit", "members.list", "category.image", "member.leave"] as const;
/** People in one member.list reply; the app asks for the next page with `after` while `more` is true. */
export const MEMBER_PAGE = 1000;
/** More people than this changing roles at once get one member.refresh instead of a member.known each. */
export const MEMBER_REFRESH_OVER = 20;
/** Channel and category changes (create, update, delete, reorder, permissions) one person may make at once, then one a second. */
export const ADMIN_BURST = 10;
const ADMIN_REFILL_MS = 1_000;
/** The requests ADMIN_BURST counts. */
const ADMIN_OPS = [
  "channel.create", "channel.update", "channel.delete", "channel.reorder", "channel.permissions",
  "category.create", "category.update", "category.delete",
];
/** How often expired sessions and voice seats are cleared. */
const SESSION_SWEEP_MS = 60_000;
/** A thread with no message for this long is archived. */
export const THREAD_IDLE_MS = 7 * 24 * 60 * 60_000;
const THREAD_SWEEP_MS = 24 * 60 * 60_000;
/** One emoji character (with its modifiers and joiners), or a server emoji by name. */
const STANDARD_EMOJI = /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|[#*0-9]️?⃣)[\p{Extended_Pictographic}\p{Emoji_Modifier}\p{Regional_Indicator}‍️⃣]*$/u;

/** What the hub needs from the relay; tests pass a plain object. */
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
  /** The voice channel this connection is in. Only one of a person's connections is in voice at a time. */
  channelId: string | null;
  muted: boolean;
  deafened: boolean;
  connectedAt: number;
  /** When the person last did something on this connection: spoke, typed, changed channel. */
  activeAt: number;
  /** Round trip to the app in milliseconds, once measured. */
  ping: number | null;
  /** What the app last reported about its own media connection. */
  stats: MediaStats | null;
  away: boolean;
  awayMessage: string;
  typedAt: number;
  reacted: number[];
  /** The session this connection was opened with. */
  token: string;
  /** The encryption device the app registered on this connection (device.register). */
  deviceId: string | null;
  /** When the person entered their current voice channel. */
  channelAt: number;
  /** What this connection was last sent, so changes are sent only when something differs. */
  seen: { channels: string; categories: string; permissions: string; me: string };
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

/** A person in the member list: once, however many devices they are connected from. */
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
  /** Their roles, not counting everyone. */
  roles: string[];
  /** How many devices they are connected from. */
  devices: number;
  /** Until when they are timed out of text, or null. */
  timeoutUntil: number | null;
}

/** How good a person's connection is, for the signal beside their name. */
export interface Quality {
  id: number;
  ping: number | null;
  /** The worse of their packet loss either way, in percent; null when not in a channel. */
  loss: number | null;
}

function text(value: unknown, max: number, what: string, required = true): string {
  const clean = typeof value === "string" ? value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim() : "";
  if (!clean && required) refuse("invalid", `${what} is needed.`);
  if (clean.length > max) refuse("invalid", `${what} can be up to ${max} characters.`);
  return clean;
}

/**
 * Invisible characters that let one name pass for another or turn the text
 * around it: zero-width ones, bidi marks, embeddings, overrides and isolates,
 * word joiners and the BOM. A zero-width joiner inside an emoji sequence
 * stays, as it is part of the emoji.
 */
const INVISIBLE = /[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2069\ufeff]|\u200d(?!\p{Extended_Pictographic})|(?<![\p{Extended_Pictographic}\p{Emoji_Modifier}\ufe0f])\u200d/gu;

/** A name shown on one line (channel, thread, category, role): no control characters, line breaks or invisible ones. */
function nameText(value: unknown, max: number, what: string): string {
  return text(typeof value === "string" ? value.replace(/[\u0000-\u001f\u007f-\u009f]/g, "").replace(INVISIBLE, "") : value, max, what);
}

/** A topic: free text on one line in the app, so without invisible characters either. */
function topicText(value: unknown): string {
  return text(typeof value === "string" ? value.replace(INVISIBLE, "") : value, TOPIC_MAX, "A topic", false);
}

const count = (value: unknown, max: number): number => {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.min(Math.round(number), max) : 0;
};

/** A file name safe to show and to hand back as a download name. */
function fileName(value: unknown): string {
  const base = String(value ?? "").replace(/[\u0000-\u001f\u007f"<>|*?:]/g, "").split(/[\\/]/).pop()!.trim().replace(/^\.+/, "");
  if (!base) refuse("invalid", "The file needs a name.");
  // Cut by code point: half an emoji is not text, and the relay refuses it.
  const points = Array.from(base.toWellFormed());
  if (points.length <= FILE_NAME_MAX) return points.join("");
  const dot = points.lastIndexOf(".");
  const extension = dot > 0 && points.length - dot <= 12 ? points.slice(dot) : [];
  return [...points.slice(0, FILE_NAME_MAX - extension.length), ...extension].join("");
}

function bitrate(value: unknown): number {
  const number = Math.round(Number(value));
  if (!Number.isFinite(number) || number < BITRATES.min || number > BITRATES.max) {
    refuse("invalid", `Bitrate must be between ${BITRATES.min / 1000} and ${BITRATES.max / 1000} kbps.`);
  }
  return number;
}

/** A whole number from `min` to `max`, or a refusal. */
function whole(value: unknown, min: number, max: number, what: string): number {
  if (!Number.isSafeInteger(value) || Number(value) < min || Number(value) > max) refuse("invalid", `${what} must be a whole number from ${min} to ${max}.`);
  return Number(value);
}

/** A channel's user limit: 0 (none) to USER_LIMIT_MAX, and only for a voice channel. */
function userLimit(value: unknown, kind: Channel["kind"] | "thread"): number {
  const limit = whole(value, 0, USER_LIMIT_MAX, "The user limit");
  if (limit > 0 && kind !== "voice") refuse("invalid", "Only a voice channel can have a user limit.");
  return limit;
}

function categoryIcon(value: unknown): string {
  if (!CATEGORY_ICONS.includes(value as (typeof CATEGORY_ICONS)[number])) refuse("invalid", "That icon isn't one a category can have.");
  return value as string;
}

/** A list of distinct strings, or a refusal. */
function strings(value: unknown, what: string, max = 1000): string[] {
  if (!Array.isArray(value) || value.length > max || value.some((item) => typeof item !== "string")) refuse("invalid", `${what} must be a list.`);
  return [...new Set(value as string[])];
}

/** A role colour: `#rrggbb`, or null for none. */
function colour(value: unknown): string | null {
  if (value === null || value === "") return null;
  if (typeof value !== "string" || !/^#[0-9a-fA-F]{6}$/.test(value)) return refuse("invalid", "A colour is written #rrggbb.");
  return value.toLowerCase();
}

/** Mention metadata from text.send or text.edit (docs/design/community.md, section 4); null when there is none. */
export function parseMentions(value: unknown): Mentions | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "object" || Array.isArray(value)) return refuse("invalid", "Mentions are not valid.");
  const input = value as Record<string, unknown>;
  const users = input.users ?? [];
  const roles = input.roles ?? [];
  if (!Array.isArray(users) || users.some((id) => !Number.isSafeInteger(id) || Number(id) <= 0)) refuse("invalid", "Mentioned people are not valid.");
  if (!Array.isArray(roles) || roles.some((id) => typeof id !== "string" || !id || id.length > 64)) refuse("invalid", "Mentioned roles are not valid.");
  const mentions: Mentions = {
    users: [...new Set(users as number[])],
    roles: [...new Set(roles as string[])],
    everyone: input.everyone === true,
    here: input.here === true,
  };
  if (mentions.users.length > MENTION_USERS_MAX) refuse("invalid", `A message can mention up to ${MENTION_USERS_MAX} people.`);
  if (mentions.roles.length > MENTION_ROLES_MAX) refuse("invalid", `A message can mention up to ${MENTION_ROLES_MAX} roles.`);
  if (mentions.roles.includes(EVERYONE_ROLE)) refuse("invalid", "Mention everyone with `everyone`, not as a role.");
  return mentions;
}

type Payload = Record<string, unknown>;

/** A text rekey owed after a ban, kick, device removal or a change in who can view a channel. */
interface TextRekey {
  epoch: number;
  asked: string | null;
  /** Devices asked for this epoch, so an unresponsive one is passed over. */
  tried: Set<string>;
  /** Passes over `asked` if it has not committed in TEXT_ASK_MS. */
  askTimer?: NodeJS.Timeout;
}

/** One person's recent posting, for anti-spam. Kept across their devices. */
interface Spam {
  messages: number[];
  attachments: number[];
  /** Refusals for going too fast, for the automatic time-out. */
  strikes: number[];
}

/** The next device to ask from `candidates` (in order of preference): the first not yet tried, or after every one has been, the first again. */
function nextCandidate(candidates: string[], tried: Set<string>): string | null {
  if (candidates.length === 0) return null;
  const fresh = candidates.find((id) => !tried.has(id));
  if (fresh) return fresh;
  tried.clear();
  return candidates[0];
}

export class Hub {
  /** Everyone connected, by person, each with their connections (oldest first). */
  readonly online = new Map<number, Connection[]>();
  native?: NativeRelay;
  private readonly sessions = new Map<string, { memberId: number; expiresAt: number; nativeDevice: string | null }>();
  /** Channel and category changes one person may make at once; tests that make many raise it. */
  adminBurst = ADMIN_BURST;
  /** Text rekeys asked for, by channel. */
  private readonly textRekeys = new Map<string, TextRekey>();
  /**
   * People kicked and not yet back. Their devices are left out of text rekeys
   * and no new text wraps are kept or delivered for them until they reconnect;
   * then members share what they missed (e2ee.need). Kept in memory only.
   */
  private readonly kicked = new Set<number>();
  /**
   * Voice seats held for people whose connection dropped or was taken over
   * while in a channel, by person, until their session would expire: a full
   * channel lets them back in. `token` is the session expected to come back
   * (the dropped one, or the connection that took over). Given up when they
   * are placed anywhere, leave, close that session normally, are kicked,
   * banned or moved out, or the channel goes.
   */
  private readonly seats = new Map<number, { channelId: string; until: number; token: string }>();
  /** When `e2ee.need` was last sent, by channel and device. */
  private readonly needSent = new Map<string, number>();
  /** Anti-spam state by person. */
  private readonly spam = new Map<number, Spam>();
  /** Each person's budget for channel and category changes: tokens left, as of `at`. */
  private readonly adminBudget = new Map<number, { tokens: number; at: number }>();
  /** When each person last poked, within POKE_WINDOW_MS. */
  private readonly pokes = new Map<number, number[]>();
  /** When each person last posted in each channel, for slow mode. */
  private readonly lastPost = new Map<string, number>();
  private readonly store: Store;
  private readonly frameMs: number;
  private voiceState: VoiceState = "stopped";
  private readonly version: string;
  /** Where channel files are kept; file transfer is off without it. */
  private readonly filesDir: string | undefined;
  /** Bytes of uploads in flight, counted against the quota. */
  private incoming = 0;
  private accessCache?: { rev: number; access: Access };
  private readonly timers: NodeJS.Timeout[] = [];
  private stopped = false;

  constructor(store: Store, version: string, filesDir?: string) {
    this.store = store;
    this.frameMs = store.setting("voiceFrameMs") === "5" ? 5 : 10;
    this.version = version;
    this.filesDir = filesDir;
    if (filesDir) mkdirSync(filesDir, { recursive: true });
    this.syncHistory();
    // Housekeeping that must not keep the process alive on its own. stop()
    // clears it: a restart closes this hub's database and makes a new hub.
    this.every(QUALITY_MS, () => this.broadcastQuality());
    this.every(10 * 60_000, () => this.clearUnsent());
    this.expireDevices();
    this.every(DEVICE_SWEEP_MS, () => this.expireDevices());
    this.archiveIdleThreads();
    this.every(THREAD_SWEEP_MS, () => this.archiveIdleThreads());
    this.every(SESSION_SWEEP_MS, () => this.sweepSessions());
  }

  /** Runs `task` every `ms` until stop(). A task that throws is logged, not fatal. */
  private every(ms: number, task: () => void): void {
    const timer = setInterval(() => {
      if (this.stopped) return;
      try {
        task();
      } catch (error) {
        log.error("hub", `Housekeeping failed: ${error instanceof Error ? error.message : error}`);
      }
    }, ms);
    timer.unref();
    this.timers.push(timer);
  }

  /**
   * Ends this hub's timers, for a shutdown or restart. Call it after
   * closeAll() and before the store closes: nothing here touches the
   * database afterwards.
   */
  stop(): void {
    this.stopped = true;
    for (const timer of this.timers) clearInterval(timer);
    this.timers.length = 0;
    for (const pending of this.textRekeys.values()) clearTimeout(pending.askTimer);
  }

  // Connections

  /** Every live connection. */
  private connections(): Connection[] {
    return [...this.online.values()].flat();
  }

  connectionsOf(memberId: number): Connection[] {
    return this.online.get(memberId) ?? [];
  }

  private linked(connection: Connection): boolean {
    return this.connectionsOf(connection.member.id).includes(connection);
  }

  private unlink(connection: Connection): void {
    const rest = this.connectionsOf(connection.member.id).filter((other) => other !== connection);
    if (rest.length) this.online.set(connection.member.id, rest);
    else this.online.delete(connection.member.id);
  }

  /** The connection a person is in voice on, if any. */
  private voiceConnection(memberId: number): Connection | undefined {
    return this.connectionsOf(memberId).find((connection) => connection.channelId);
  }

  /** The connection that speaks for a person: the one in voice, or the most recently active. */
  private mainConnection(memberId: number): Connection | undefined {
    const list = this.connectionsOf(memberId);
    return this.voiceConnection(memberId) ?? [...list].sort((left, right) => right.activeAt - left.activeAt)[0];
  }

  // Permissions

  /** A snapshot of roles and overrides, made again whenever the store's change. */
  private get access(): Access {
    if (this.accessCache?.rev !== this.store.rev) {
      this.accessCache = {
        rev: this.store.rev,
        access: new Access(this.store.roles(), this.store.memberRoleMap(), this.store.overrides(), this.store.threadParents()),
      };
    }
    return this.accessCache.access;
  }

  private canIn(memberId: number, channelId: string, key: ChannelKey): boolean {
    return this.access.can(memberId, channelId, key);
  }

  private canView(memberId: number, channelId: string): boolean {
    return this.canIn(memberId, channelId, "channel.view");
  }

  /** A channel (or thread) the person can see; one they can't see does not exist for them. */
  private visibleOr404(memberId: number, id: unknown): Channel | Thread {
    const channel = typeof id === "string" ? this.store.channel(id) : undefined;
    if (!channel || !this.canView(memberId, channel.id)) return refuse("not_found", "That channel no longer exists.");
    return channel;
  }

  private requireIn(memberId: number, channelId: string, key: ChannelKey, message: string): void {
    if (!this.canIn(memberId, channelId, key)) refuse("forbidden", message);
  }

  /** Whether an actor may act on someone: the panel and Admins always; others only on people whose highest role is below their own. */
  private outranks(actor: Actor, memberId: number): boolean {
    if (actor.memberId === undefined || actor.permissions.includes(ALL)) return true;
    return this.access.highest(memberId) < this.access.highest(actor.memberId);
  }

  private requireRank(actor: Actor, member: Member): void {
    if (!this.outranks(actor, member.id)) refuse("forbidden", `${member.username}'s role is as high as yours or higher.`);
  }

  /** The position of an actor's highest role (Infinity for the panel and Admins). */
  private actorHighest(actor: Actor): number {
    if (actor.memberId === undefined || actor.permissions.includes(ALL)) return Number.POSITIVE_INFINITY;
    return this.access.highest(actor.memberId);
  }

  /** Until when someone is timed out of text, or null. */
  private timeoutOf(memberId: number): number | null {
    const until = this.store.member(memberId)?.timeoutUntil ?? null;
    return until !== null && until > Date.now() ? until : null;
  }

  private requireNotTimedOut(memberId: number): void {
    const until = this.timeoutOf(memberId);
    if (until !== null) refuse("timed_out", "You are timed out and can't post for now.", { timeoutUntil: until, retryAfter: until - Date.now() });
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
      features: FEATURES,
    };
  }

  presence(): Presence[] {
    const access = this.access;
    return [...this.online].map(([id, list]) => {
      const voice = list.find((connection) => connection.channelId);
      const main = voice ?? [...list].sort((left, right) => right.activeAt - left.activeAt)[0];
      const away = list.every((connection) => connection.away);
      return {
        id,
        username: main.member.username,
        avatar: main.member.avatar,
        channelId: voice?.channelId ?? null,
        muted: main.muted,
        deafened: main.deafened,
        serverMuted: main.member.serverMuted,
        admin: access.isAdmin(id),
        away,
        awayMessage: away ? list.find((connection) => connection.awayMessage)?.awayMessage ?? "" : "",
        roles: access.rolesOf(id),
        devices: list.length,
        timeoutUntil: this.timeoutOf(id),
      };
    });
  }

  quality(): Quality[] {
    const now = Date.now();
    return [...this.online.keys()].map((id) => {
      const { ping, stats, channelId } = this.mainConnection(id)!;
      return {
        id,
        ping,
        loss: stats && channelId && now - stats.at < 15_000 ? Math.round(Math.max(stats.lossSent, stats.lossReceived) * 10) / 10 : null,
      };
    });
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
    for (const connection of this.connections()) connection.socket.send(frame);
  }

  /** Sends to the people who can see `channelId` (a thread goes by its channel). */
  private broadcastIn(channelId: string, event: string, data: Payload, except?: (connection: Connection) => boolean): void {
    const frame = JSON.stringify({ event, ...data });
    for (const [memberId, list] of this.online) {
      if (!this.canView(memberId, channelId)) continue;
      for (const connection of list) if (!except?.(connection)) connection.socket.send(frame);
    }
  }

  private tell(connection: Connection, event: string, data: Payload = {}): void {
    connection.socket.send(JSON.stringify({ event, ...data }));
  }

  /** Sends to every connection of one person. */
  private tellMember(memberId: number, event: string, data: Payload = {}): void {
    for (const connection of this.connectionsOf(memberId)) this.tell(connection, event, data);
  }

  private presenceQueued = false;

  /**
   * Changes made in one turn (a burst of voice states, a role edit touching
   * many people) send one presence frame with the final state. It goes out
   * at the end of the turn, before any further I/O.
   */
  private broadcastPresence(): void {
    this.native?.refresh();
    if (this.presenceQueued) return;
    this.presenceQueued = true;
    queueMicrotask(() => {
      this.presenceQueued = false;
      this.broadcast("presence", { members: this.presence() });
    });
  }

  /** The sidebar channels someone can see. */
  private channelsFor(memberId: number): Channel[] {
    return this.store.channels().filter((channel) => this.canView(memberId, channel.id));
  }

  /**
   * The categories someone is told of: all of them for people who manage
   * channels (to file channels under empty ones), otherwise only those
   * holding a channel they can see, so a hidden channel's heading stays hidden.
   */
  private categoriesFor(memberId: number, channels = this.channelsFor(memberId)): Category[] {
    const categories = this.store.categories();
    if (can(this.access.server(memberId), "channel.manage")) return categories;
    const used = new Set(channels.map((channel) => channel.categoryId));
    return categories.filter((category) => used.has(category.id));
  }

  /** Someone's permissions in each channel they can see. */
  private channelPermissionsFor(memberId: number): Record<string, string[]> {
    return Object.fromEntries(this.channelsFor(memberId).map((channel) => [channel.id, expandChannel(this.access.channel(memberId, channel.id))]));
  }

  /** The overrides of the channels someone can see. */
  private overridesFor(memberId: number) {
    const visible = new Set(this.channelsFor(memberId).map((channel) => channel.id));
    return this.store.overrides().filter((override) => visible.has(override.channelId));
  }

  /** Read markers of the channels and threads someone can see. */
  private readsFor(memberId: number) {
    return this.store.readMarkers(memberId).filter((marker) => this.store.channel(marker.channelId) && this.canView(memberId, marker.channelId));
  }

  private me(member: Member) {
    const access = this.access;
    return {
      id: member.id,
      username: member.username,
      avatar: member.avatar,
      admin: access.isAdmin(member.id),
      serverMuted: member.serverMuted,
      permissions: access.server(member.id),
      roles: access.rolesOf(member.id),
      timeoutUntil: this.timeoutOf(member.id),
    };
  }

  /** What the voice service should let a connection in a channel publish. */
  nativeParticipant(connection: Connection, textChannel?: string) {
    const id = textChannel ?? connection.channelId;
    if (!this.linked(connection) || !id || !connection.deviceId) return;
    const channel = this.store.channel(id);
    const device = this.store.device(connection.deviceId);
    const user = connection.member.id;
    if (device?.userId !== user || !channel || !this.canView(user, id)) return;
    if (textChannel) return { user, channelId: id, signingKey: device.bundle.ed25519, frameMs: this.frameMs, bitrate: 0, microphone: false, screenshare: false };
    if (channel.kind !== "voice" ||
        !this.canIn(user, channel.id, "voice.connect")) return;
    const grant = this.grantFor(connection.member, channel);
    return { user, channelId: channel.id, signingKey: device.bundle.ed25519, frameMs: this.frameMs, bitrate: channel.bitrate,
      microphone: grant.microphone && !connection.muted && !connection.deafened, screenshare: grant.screenshare };
  }

  /** Release only the affected voice seats. Keep chat and other sessions alive. */
  endFailedVoice(connections: Connection[]): void {
    for (const connection of connections) {
      if (!this.linked(connection) || !connection.channelId) continue;
      connection.channelId = null;
      this.seats.delete(connection.member.id);
      this.tell(connection, "moved", { channelId: null, reason: "Voice encryption could not be confirmed. Check device security codes and rejoin." });
    }
    this.broadcastPresence();
  }

  private grantFor(member: Member, channel: Channel) {
    const allowed = !member.serverMuted;
    return {
      microphone: allowed && this.canIn(member.id, channel.id, "voice.speak"),
      screenshare: allowed && channel.screenshare && this.canIn(member.id, channel.id, "voice.screenshare"),
    };
  }

  /**
   * Brings every connection up to date after anything that changes what
   * people may see or do: their channel list, per-channel permissions and
   * `me`, sent only when they differ from what that connection last got;
   * and voice, where someone who can no longer see or join a channel leaves
   * it and the rest get the publishing rights their roles now give.
   */
  private syncAccess(): void {
    for (const connection of this.connections()) {
      const member = this.store.member(connection.member.id);
      if (member) connection.member = member;
      const id = connection.member.id;
      const channels = this.channelsFor(id);
      const channelsKey = JSON.stringify(channels);
      if (channelsKey !== connection.seen.channels) {
        connection.seen.channels = channelsKey;
        this.tell(connection, "channels", { channels });
      }
      const categories = this.categoriesFor(id, channels);
      const categoriesKey = JSON.stringify(categories);
      if (categoriesKey !== connection.seen.categories) {
        connection.seen.categories = categoriesKey;
        this.tell(connection, "categories", { categories });
      }
      const permissions = this.channelPermissionsFor(id);
      const permissionsKey = JSON.stringify(permissions);
      if (permissionsKey !== connection.seen.permissions) {
        connection.seen.permissions = permissionsKey;
        this.tell(connection, "permissions", { permissions });
      }
      const me = this.me(connection.member);
      const meKey = JSON.stringify(me);
      if (meKey !== connection.seen.me) {
        connection.seen.me = meKey;
        this.tell(connection, "me", { me });
      }
    }
    let moved = false;
    for (const connection of this.connections()) {
      if (!connection.channelId) continue;
      const channel = this.store.channel(connection.channelId);
      // Only ever a voice channel.
      if (!channel || channel.kind !== "voice") continue;
      const id = connection.member.id;
      if (!this.canView(id, channel.id) || !this.canIn(id, channel.id, "voice.connect")) {
        connection.channelId = null;
        this.tell(connection, "moved", { channelId: null, reason: `You can no longer be in ${channel.name}.` });
        moved = true;
        continue;
      }
    }
    if (moved) this.broadcastPresence();
    else this.native?.refresh();
  }

  /** Who can view each channel with text keys, to see whose recipients change. */
  private viewerSnapshot(): Map<string, string> {
    const banned = new Set(this.store.bans().map((ban) => ban.memberId));
    const members = this.store.members().filter((member) => !banned.has(member.id));
    const snapshot = new Map<string, string>();
    for (const channelId of this.store.epochChannels()) {
      snapshot.set(channelId, members.filter((member) => this.canView(member.id, channelId)).map((member) => member.id).join(","));
    }
    return snapshot;
  }

  /**
   * Makes a change to roles, who holds them or overrides, then: channels
   * whose viewers changed get a text rekey (as after a ban), and everyone's
   * view is brought up to date.
   */
  private changeAccess<T>(work: () => T): T {
    // The snapshot from before the change: a privilege key's role is granted before this is called.
    const roles = this.accessCache?.access ?? this.access;
    const before = this.viewerSnapshot();
    const result = work();
    const after = this.viewerSnapshot();
    const changed = [...after].filter(([channelId, viewers]) => before.get(channelId) !== viewers).map(([channelId]) => channelId);
    if (changed.length) this.requestTextRekeys(changed);
    this.syncAccess();
    this.broadcastPresence();
    this.announceRoleChanges(roles);
    return result;
  }

  /** Tells everyone of each person whose roles differ from `before`, an older snapshot, so member.list stays current. */
  private announceRoleChanges(before: Access): void {
    const after = this.access;
    const key = (access: Access, id: number) => access.rolesOf(id).sort().join(",");
    const changed = [...new Set([...before.holders(), ...after.holders()])].filter((id) => key(before, id) !== key(after, id));
    // A role many people hold, changed or deleted: one frame asking apps to fetch member.list again, not one per person.
    if (changed.length > MEMBER_REFRESH_OVER) this.broadcast("member.refresh", {});
    else for (const id of changed) this.announceKnown(id);
  }

  /** One person as member.list and member.known give them. */
  private knownMember(known: KnownMember) {
    return { userId: known.userId, name: known.name, roleIds: this.access.rolesOf(known.userId), lastSeen: known.lastSeen };
  }

  /** member.known: someone was first seen, or their name or roles changed. Never sent of a banned person. */
  private announceKnown(memberId: number): void {
    const known = this.store.knownMember(memberId);
    if (!known || this.store.banFor(memberId)) return;
    this.broadcast("member.known", { member: this.knownMember(known) });
  }

  /** member.list: a page of everyone the server knows, by user id, banned people left out. */
  private memberList(after: unknown) {
    const from = after === undefined || after === null ? -1 : whole(after, 0, Number.MAX_SAFE_INTEGER, "`after`");
    const page = this.store.knownMembers(from, MEMBER_PAGE + 1);
    return { members: page.slice(0, MEMBER_PAGE).map((known) => this.knownMember(known)), more: page.length > MEMBER_PAGE };
  }

  private broadcastRoles(): void {
    this.broadcast("roles", { roles: this.store.roles() });
  }

  /** Tells the people who hold member.ban that the ban list changed. */
  private broadcastBans(): void {
    const frame = JSON.stringify({ event: "bans", bans: this.store.bans() });
    for (const [memberId, list] of this.online) {
      if (!can(this.access.server(memberId), "member.ban")) continue;
      for (const connection of list) connection.socket.send(frame);
    }
  }

  /** Re-reads a member after a role, mute, name or time-out change and brings their connections up to date. */
  private refresh(memberId: number): void {
    const member = this.store.member(memberId);
    if (!member) return;
    for (const connection of this.connectionsOf(memberId)) connection.member = member;
    this.syncAccess();
  }

  private require(actor: Actor, action: Action): void {
    if (!can(actor.permissions, action)) refuse("forbidden", "You don't have permission to do that.");
  }

  private channelOr404(id: unknown): Channel | Thread {
    return (typeof id === "string" && this.store.channel(id)) || refuse("not_found", "That channel no longer exists.");
  }

  private memberOr404(id: unknown): Member {
    return this.store.member(Number(id)) ?? refuse("not_found", "That person has not connected to this server.");
  }

  // Sessions

  /** Opens a session for someone whose voice pass checked out. */
  createSession(identity: Identity, password: unknown, nativeDevice: string | null = null): { token: string; expiresAt: number } {
    const ban = this.store.banFor(identity.id);
    if (ban) refuse("banned", ban.reason ? `You are banned from this server: ${ban.reason}` : "You are banned from this server.");
    const required = this.store.setting("serverPassword");
    if (required && !checkPassword(password, required)) {
      refuse(password ? "wrong_password" : "password_required", password ? "That password is wrong." : "This server needs a password.");
    }
    if (!this.online.has(identity.id) && this.online.size >= Number(this.store.setting("maxUsers"))) {
      refuse("full", "This server is full.");
    }
    const known = this.store.member(identity.id);
    const returning = this.store.hasLeftServer(identity.id);
    // Signing in again after member.leave clears the mark: back in member.list, as a new member.
    this.store.touchMember(identity.id, identity.username, identity.avatar);
    if (returning || known?.username !== identity.username) this.announceKnown(identity.id);
    const now = Date.now();
    this.sweepSessions(now);
    const token = randomToken();
    const expiresAt = now + SESSION_GRACE_MS;
    this.sessions.set(token, { memberId: identity.id, expiresAt, nativeDevice });
    return { token, expiresAt };
  }

  /** Clears sessions and voice seats whose grace period has run out. */
  sweepSessions(now = Date.now()): void {
    for (const [token, session] of this.sessions) if (session.expiresAt < now) this.sessions.delete(token);
    for (const [memberId, seat] of this.seats) if (seat.until < now) this.seats.delete(memberId);
  }

  /**
   * Ends `previous` because a newer connection took its place (the same
   * session reconnecting, or the same device): it gets `replaced` and close
   * code 4001, and its session ends unless the newcomer uses the same one.
   */
  private replace(previous: Connection, token: string): void {
    this.tell(previous, "replaced");
    this.unlink(previous);
    previous.socket.close(4001, "Connected from somewhere else");
    if (previous.token !== token) this.sessions.delete(previous.token);
    if (previous.channelId) {
      // The newcomer may take the seat back even if the channel filled meanwhile.
      this.seats.set(previous.member.id, { channelId: previous.channelId, until: Date.now() + SESSION_GRACE_MS, token });
      previous.channelId = null;
    }
  }

  /** Binds the matching transport to a session. Null when the token is unknown or spent. */
  attach(token: unknown, socket: Socket, nativeDevice: string | null = null): Connection | null {
    const session = typeof token === "string" ? this.sessions.get(token) : undefined;
    if (!session || session.nativeDevice !== nativeDevice || session.expiresAt < Date.now()) return null;
    const member = this.store.member(session.memberId);
    if (!member || this.store.banFor(member.id)) return null;

    // The same session reconnecting takes over from its old connection. Other
    // devices stay; one device's second connection replaces its first when it
    // registers (device.register).
    const same = this.connectionsOf(member.id).find((connection) => connection.token === token);
    if (same) this.replace(same, token as string);
    else if (this.connectionsOf(member.id).length >= CONNECTIONS_MAX) return null;
    // An open connection keeps its session alive.
    session.expiresAt = Number.POSITIVE_INFINITY;
    const now = Date.now();
    const connection: Connection = {
      member, socket, channelId: null, muted: false, deafened: false,
      connectedAt: now, activeAt: now, ping: null, stats: null, away: false, awayMessage: "", typedAt: 0, reacted: [],
      token: token as string, deviceId: null, channelAt: 0, seen: { channels: "", categories: "", permissions: "", me: "" },
    };
    this.online.set(member.id, [...this.connectionsOf(member.id), connection]);
    // Back after a kick: a recipient of new text keys again.
    this.kicked.delete(member.id);
    const channels = this.channelsFor(member.id);
    const categories = this.categoriesFor(member.id, channels);
    const permissions = this.channelPermissionsFor(member.id);
    const me = this.me(member);
    connection.seen = {
      channels: JSON.stringify(channels), categories: JSON.stringify(categories), permissions: JSON.stringify(permissions), me: JSON.stringify(me),
    };
    this.tell(connection, "hello", {
      protocol: PROTOCOL,
      features: FEATURES,
      server: this.serverView(),
      me,
      channels,
      categories,
      members: this.presence(),
      voice: this.voiceState,
      limits: {
        message: MESSAGE_MAX,
        bitrate: BITRATES,
        file: this.fileLimit(),
        attachments: this.attachmentLimits(),
        mentions: { users: MENTION_USERS_MAX, roles: MENTION_ROLES_MAX, total: this.spamSetting("spamMentions") },
        pins: PINS_MAX,
        devices: LIVE_DEVICES_MAX,
      },
      emojis: this.emojiList(),
      devices: this.store.deviceBundles(),
      history: this.historyKeys()?.bundle ?? null,
      roles: this.store.roles(),
      overrides: this.overridesFor(member.id),
      channelPermissions: permissions,
      reads: this.readsFor(member.id),
    });
    this.tell(connection, "quality", { members: this.quality() });
    this.broadcastPresence();
    log.info("hub", `${member.username} connected`);
    return connection;
  }

  /**
   * A connection closed with internal close `code`. A normal close ends its
   * session; a dropped one leaves the session for SESSION_GRACE_MS so the app
   * can reconnect with it.
   */
  detach(connection: Connection, code?: number): void {
    if (!this.linked(connection)) return;
    this.unlink(connection);
    // Their last session ended (a hang-up, a drop, a kick or a ban): last seen now.
    if (!this.online.has(connection.member.id)) this.store.markLeft(connection.member.id);
    const session = this.sessions.get(connection.token);
    if (session) {
      if (code !== undefined && NORMAL_CLOSE.includes(code)) {
        this.sessions.delete(connection.token);
        // Hanging up on purpose gives up a seat this session was keeping; one
        // kept for another of their sessions that dropped stays.
        if (this.seats.get(connection.member.id)?.token === connection.token) this.seats.delete(connection.member.id);
      } else {
        session.expiresAt = Date.now() + SESSION_GRACE_MS;
        if (connection.channelId) this.seats.set(connection.member.id, { channelId: connection.channelId, until: session.expiresAt, token: connection.token });
      }
    }
    this.dispatchTextRekeys();
    this.broadcastPresence();
    log.info("hub", `${connection.member.username} disconnected`);
  }

  /** Ends every session a person holds and closes all their connections. */
  private drop(memberId: number, event: string, reason: string): void {
    for (const [token, session] of this.sessions) if (session.memberId === memberId) this.sessions.delete(token);
    this.seats.delete(memberId);
    for (const connection of [...this.connectionsOf(memberId)]) {
      this.tell(connection, event, { reason });
      this.detach(connection);
      connection.socket.close(4002, event);
    }
  }

  // Voice

  voiceChanged(state: VoiceState): void {
    this.voiceState = state;
    if (state !== "running") {
      for (const connection of this.connections()) connection.channelId = null;
      this.seats.clear();
    }
    this.broadcast("voice", { voice: state });
    this.broadcastPresence();
  }

  /**
   * Puts a connection in a voice channel. A person is in voice on one device
   * at a time: their other connection in voice gets `voice.elsewhere` and leaves.
   */
  private place(connection: Connection, channel: Channel | Thread): void {
    if (channel.kind !== "voice") refuse("invalid", `${channel.name} is a text channel; there is no voice to join.`);
    if (this.voiceState !== "running") refuse("voice_offline", "Voice is offline on this server right now.");
    if (!connection.deviceId) refuse("invalid", "Register this device first.");
    const wait = this.native?.voiceCooldown(connection.deviceId) ?? 0;
    if (wait) refuse("busy", `Voice encryption recently failed on this device. Try again in ${wait} s.`, { retryAfter: wait });
    const memberId = connection.member.id;
    if (connection.channelId !== channel.id) connection.channelAt = Date.now();
    connection.channelId = channel.id;
    this.seats.delete(memberId);
    for (const other of this.connectionsOf(memberId)) {
      if (other === connection || !other.channelId) continue;
      other.channelId = null;
      this.tell(other, "voice.elsewhere", { channelId: channel.id });
    }
    this.broadcastPresence();
  }

  // Requests from the app

  async handle(connection: Connection, request: Payload): Promise<Payload> {
    const memberId = connection.member.id;
    const actor: Actor = {
      name: connection.member.username,
      memberId,
      permissions: this.access.server(memberId),
    };
    // Anything the person does counts as activity, bar the app's own reports and key housekeeping.
    if (!["stats.report", "member.info", "files.list", "voice.state", "device.register", "e2ee.commit", "e2ee.keys", "read.mark", "pins.list", "threads.list", "member.list"].includes(String(request.op))) connection.activeAt = Date.now();
    if (ADMIN_OPS.includes(String(request.op))) this.spendAdmin(memberId);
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
      case "member.list":
        return this.memberList(request.after);
      case "files.list": {
        const channel = this.visibleOr404(memberId, request.channelId);
        return { files: this.store.files(channel.id), limit: this.fileLimit() };
      }
      case "file.delete":
        this.deleteFile(actor, request.fileId);
        return {};
      case "channel.join": {
        const channel = this.visibleOr404(memberId, request.channelId);
        this.requireIn(memberId, channel.id, "voice.connect", `You can't join ${channel.name}.`);
        if (channel.kind === "voice" && this.isFull(channel, memberId) && !can(actor.permissions, "channel.manage")) refuse("full", "This channel is full.");
        this.place(connection, channel);
        return { channelId: channel.id };
      }
      case "channel.leave": {
        connection.channelId = null;
        this.seats.delete(memberId);
        this.broadcastPresence();
        return {};
      }
      case "device.register":
        this.registerDevice(connection, request.bundle);
        return {};
      case "device.remove":
        this.removeDevice(actor, connection, request.deviceId);
        return {};
      case "e2ee.commit":
        return this.commit(connection, request.commit);
      case "e2ee.keys":
        return this.keys(connection, request.channelId);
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
        const channel = this.visibleOr404(memberId, request.channelId);
        // Someone who can't post there, or is timed out, types to nobody.
        if (!this.canIn(memberId, channel.id, "text.send") || this.timeoutOf(memberId) !== null) return {};
        const now = Date.now();
        if (now - connection.typedAt >= TYPING_MS) {
          connection.typedAt = now;
          // Not to the typist's own devices.
          this.broadcastIn(channel.id, "typing", { channelId: channel.id, userId: memberId }, (other) => other.member.id === memberId);
        }
        return {};
      }
      case "text.history":
        return this.history(memberId, request);
      case "text.send":
        return { message: this.send(connection, request) };
      case "text.edit":
        return { message: this.edit(connection, request) };
      case "text.delete": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted || !this.canView(memberId, current.channelId)) return refuse("not_found", "That message no longer exists.");
        if (current.author.id !== memberId) this.requireIn(memberId, current.channelId, "text.manage", "You can only delete your own messages.");
        this.deleteMessage(current);
        if (current.author.id !== memberId) this.store.audit(actor.name, "message.delete", `${current.author.username} in ${current.channelId}`);
        return {};
      }
      case "reaction.add":
      case "reaction.remove": {
        const current = this.store.message(Number(request.messageId));
        if (!current || current.deleted || !this.canView(memberId, current.channelId)) return refuse("not_found", "That message no longer exists.");
        const emoji = this.reactionEmoji(request.emoji);
        const on = request.op === "reaction.add";
        if (on) {
          this.requireIn(memberId, current.channelId, "text.react", "You can't react in this channel.");
          this.requireNotTimedOut(memberId);
        }
        const now = Date.now();
        connection.reacted = connection.reacted.filter((at) => now - at < TEXT_WINDOW_MS);
        if (connection.reacted.length >= REACT_BURST) refuse("slow_down", "You're reacting too quickly.", { retryAfter: connection.reacted[0] + TEXT_WINDOW_MS - now });
        connection.reacted.push(now);
        if (!this.store.react(current.id, memberId, emoji, on, REACTIONS_MAX)) {
          refuse("full", `A message can have up to ${REACTIONS_MAX} different reactions.`);
        }
        this.broadcastIn(current.channelId, "message.updated", { message: this.store.message(current.id)! });
        return {};
      }
      case "read.mark": {
        const channel = this.visibleOr404(memberId, request.channelId);
        const message = Number.isSafeInteger(request.messageId) ? this.store.message(Number(request.messageId)) : undefined;
        if (!message || message.channelId !== channel.id) return refuse("not_found", "That message is not in this channel.");
        this.tellMember(memberId, "read", { ...this.store.markRead(memberId, channel.id, message.id) });
        return {};
      }
      case "message.pin":
      case "message.unpin":
        this.pin(memberId, request.messageId, request.op === "message.pin");
        return {};
      case "pins.list": {
        const channel = this.visibleOr404(memberId, request.channelId);
        return { messages: this.store.pins(channel.id) };
      }
      case "thread.create":
        return { thread: this.createThread(connection, request) };
      case "thread.update":
        return { thread: this.updateThread(memberId, request) };
      case "threads.list": {
        const channel = this.visibleOr404(memberId, request.channelId);
        if (channel.kind === "thread") refuse("invalid", "A thread has no threads of its own.");
        this.archiveIdleThreads();
        return { threads: this.store.threads(channel.id, request.archived === true) };
      }
      case "key.redeem": {
        if (!this.store.redeemPrivilegeKey(text(request.key, 64, "A privilege key"), connection.member)) {
          refuse("invalid_key", "That privilege key is wrong or was already used.");
        }
        this.store.audit(actor.name, "key.redeem", "became admin");
        this.changeAccess(() => undefined);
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
      case "channel.permissions":
        this.setOverride(actor, request.channelId, request.target, request.allow, request.deny);
        return {};
      case "category.create":
        return { category: this.createCategory(actor, request) };
      case "category.update":
        return { category: this.updateCategory(actor, request.categoryId, request) };
      case "category.delete":
        this.deleteCategory(actor, request.categoryId);
        return {};
      case "role.create":
        return { role: this.createRole(actor, request) };
      case "role.update":
        return { role: this.updateRole(actor, request.roleId, request) };
      case "role.delete":
        this.deleteRole(actor, request.roleId);
        return {};
      case "role.reorder":
        this.reorderRoles(actor, request.roleIds);
        return {};
      case "member.roles":
        this.setMemberRoles(actor, request.userId, request.roleIds);
        return {};
      case "member.poke":
        this.poke(actor, connection, request.userId, request.sealed);
        return {};
      case "member.kick":
        this.kick(actor, request.userId, request.reason);
        return {};
      case "member.leave":
        this.leaveServer(connection);
        return {};
      case "member.move":
        await this.move(actor, request.userId, request.channelId);
        return {};
      case "member.mute":
        await this.serverMute(actor, request.userId, Boolean(request.muted));
        return {};
      case "member.timeout":
        this.timeout(actor, request.userId, request.minutes);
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

  /**
   * Takes one from a person's budget for channel and category changes, or
   * refuses with slow_down. Each change can send everyone a channel list, so
   * one person looping edits would flood every connection. The panel is the
   * operator's own and goes straight to the admin methods, unlimited.
   */
  private spendAdmin(memberId: number): void {
    const now = Date.now();
    const budget = this.adminBudget.get(memberId) ?? { tokens: this.adminBurst, at: now };
    budget.tokens = Math.min(this.adminBurst, budget.tokens + (now - budget.at) / ADMIN_REFILL_MS);
    budget.at = now;
    this.adminBudget.set(memberId, budget);
    if (budget.tokens < 1) refuse("slow_down", "You're changing channels too quickly.", { retryAfter: Math.ceil((1 - budget.tokens) * ADMIN_REFILL_MS) });
    budget.tokens -= 1;
  }

  // Text

  /** text.history: a page before, after or around a message, or the latest. */
  private history(memberId: number, request: Payload) {
    const channel = this.visibleOr404(memberId, request.channelId);
    const given = (["before", "after", "around"] as const).filter((key) => request[key] !== undefined && request[key] !== null);
    if (given.length > 1) refuse("invalid", "Page history by one of before, after or around.");
    const cursor: HistoryCursor = {};
    for (const key of given) cursor[key] = whole(request[key], 0, Number.MAX_SAFE_INTEGER, `\`${key}\``);
    const limit = request.limit === undefined || request.limit === null ? HISTORY_PAGE : whole(request.limit, 1, HISTORY_MAX, "`limit`");
    return this.store.history(channel.id, cursor, limit);
  }

  private spamOf(memberId: number): Spam {
    let state = this.spam.get(memberId);
    if (!state) {
      state = { messages: [], attachments: [], strikes: [] };
      this.spam.set(memberId, state);
    }
    return state;
  }

  private spamSetting(key: "spamMessages" | "spamMentions" | "spamAttachments" | "spamNewMemberMinutes"): number {
    const value = Number(this.store.setting(key));
    return Number.isFinite(value) && value >= 0 ? value : 0;
  }

  /**
   * Refuses for going over an anti-spam limit, with `retryAfter` (ms). Three
   * of these inside a minute time the person out of text for five minutes.
   */
  private spamRefusal(member: Member, code: string, message: string, retryAfter?: number): never {
    const state = this.spamOf(member.id);
    const now = Date.now();
    state.strikes = state.strikes.filter((at) => now - at < STRIKE_WINDOW_MS);
    state.strikes.push(now);
    if (state.strikes.length >= STRIKES && !this.access.isAdmin(member.id)) {
      state.strikes = [];
      this.store.setTimeoutUntil(member.id, now + AUTO_TIMEOUT_MS);
      this.store.audit("anti-spam", "member.timeout", `${member.username}: ${AUTO_TIMEOUT_MS / 60_000} minutes`);
      log.info("hub", `${member.username} was timed out for ${AUTO_TIMEOUT_MS / 60_000} minutes by anti-spam`);
      this.refresh(member.id);
      this.broadcastPresence();
    }
    return refuse(code, message, retryAfter === undefined ? {} : { retryAfter: Math.max(1, Math.ceil(retryAfter)) });
  }

  /**
   * Checks mention metadata against what the sender may do in the channel:
   * roles that exist, @everyone, @here and unmentionable roles only with
   * text.mentionEveryone, and the server's mentions-per-message limit.
   */
  private checkMentions(member: Member, channelId: string, mentions: Mentions | null): void {
    if (!mentions) return;
    for (const roleId of mentions.roles) if (!this.access.role(roleId)) refuse("invalid", "A mentioned role does not exist.");
    const wide = mentions.everyone || mentions.here || mentions.roles.some((roleId) => !this.access.role(roleId)!.mentionable);
    if (wide) this.requireIn(member.id, channelId, "text.mentionEveryone", "You can't mention @everyone, @here or that role in this channel.");
    const limit = this.spamSetting("spamMentions");
    if (limit > 0 && mentions.users.length + mentions.roles.length > limit) {
      this.spamRefusal(member, "invalid", `A message can mention up to ${limit} people and roles on this server.`);
    }
  }

  /** Who a message with `mentions` in a channel mentions: people who can view it, not the author. */
  private mentioned(channelId: string, authorId: number, mentions: Mentions | null): number[] {
    if (!mentions) return [];
    const access = this.access;
    const who = new Set<number>();
    const banned = new Set(this.store.bans().map((ban) => ban.memberId));
    if (mentions.everyone) for (const member of this.store.members()) who.add(member.id);
    if (mentions.here) for (const id of this.online.keys()) who.add(id);
    for (const id of mentions.users) who.add(id);
    if (mentions.roles.length) {
      for (const [id, roles] of this.store.memberRoleMap()) if (roles.some((roleId) => mentions.roles.includes(roleId))) who.add(id);
    }
    return [...who].filter((id) => id !== authorId && !banned.has(id) && this.store.member(id) && access.can(id, channelId, "channel.view"));
  }

  /** Counts a message's mentions for the people it newly mentions and tells them their new count. */
  private notifyMentions(message: Message, authorId: number, mentions: Mentions | null): void {
    const counted = this.store.addMentions(message.id, message.channelId, this.mentioned(message.channelId, authorId, mentions));
    for (const id of counted) this.tellMember(id, "read", { ...this.store.readMarker(id, message.channelId) });
  }

  /** text.send: a sealed message, checked against permissions, slow mode and anti-spam. */
  private send(connection: Connection, request: Payload): Message {
    const member = connection.member;
    const channel = this.visibleOr404(member.id, request.channelId);
    this.requireIn(member.id, channel.id, "text.send", `You can't send messages in ${channel.name}.`);
    const manage = this.canIn(member.id, channel.id, "text.manage");
    if (channel.kind === "thread" && (channel as Thread).locked && !manage) refuse("forbidden", "This thread is locked.");
    this.requireNotTimedOut(member.id);
    const now = Date.now();
    const wait = this.spamSetting("spamNewMemberMinutes") * 60_000;
    // People with a role are trusted; someone new waits before posting.
    const joined = this.store.member(member.id)?.firstSeen ?? now;
    if (wait > 0 && this.access.rolesOf(member.id).length === 0 && now - joined < wait) {
      refuse("slow_down", "You're new here: wait a little before posting.", { retryAfter: joined + wait - now });
    }
    const ids = request.attachmentIds === undefined || request.attachmentIds === null ? [] : request.attachmentIds;
    if (Array.isArray(ids) && ids.length > 0) this.requireIn(member.id, channel.id, "text.attach", `You can't attach files in ${channel.name}.`);
    const attachments = this.unsent(connection, channel.id, ids);
    const sealed = this.sealedText(connection, channel.id, request);
    const mentions = parseMentions(request.mentions);
    this.checkMentions(member, channel.id, mentions);

    const slowKey = `${member.id}\0${channel.id}`;
    if (channel.slowmode > 0 && !this.canIn(member.id, channel.id, "text.bypassSlowmode")) {
      const last = this.lastPost.get(slowKey) ?? 0;
      const ready = last + channel.slowmode * 1000;
      if (now < ready) refuse("slow_mode", `Slow mode is on: one message every ${channel.slowmode} seconds.`, { retryAfter: ready - now });
    }
    const state = this.spamOf(member.id);
    state.messages = state.messages.filter((at) => now - at < TEXT_WINDOW_MS);
    state.attachments = state.attachments.filter((at) => now - at < ATTACH_WINDOW_MS);
    const perWindow = this.spamSetting("spamMessages");
    if (perWindow > 0 && state.messages.length >= perWindow) {
      this.spamRefusal(member, "slow_down", "You're sending messages too quickly.", state.messages[0] + TEXT_WINDOW_MS - now);
    }
    const attachLimit = this.spamSetting("spamAttachments");
    if (attachments.length > 0 && attachLimit > 0 && state.attachments.length + attachments.length > attachLimit) {
      const until = state.attachments[Math.max(0, state.attachments.length + attachments.length - attachLimit - 1)] ?? now;
      this.spamRefusal(member, "slow_down", "You're sending attachments too quickly.", until + ATTACH_WINDOW_MS - now);
    }
    let replyTo: number | null = null;
    if (request.replyTo !== undefined && request.replyTo !== null) {
      const original = this.store.message(Number(request.replyTo));
      if (!original || original.channelId !== channel.id) refuse("not_found", "The message you replied to no longer exists.");
      replyTo = original!.id;
    }
    state.messages.push(now);
    for (let index = 0; index < attachments.length; index += 1) state.attachments.push(now);
    this.lastPost.set(slowKey, now);
    // Slow mode never lasts longer than SLOWMODE_MAX, so older entries can go.
    if (this.lastPost.size > 10_000) for (const [key, at] of this.lastPost) if (now - at > SLOWMODE_MAX * 1000) this.lastPost.delete(key);
    connection.typedAt = 0;

    const message = this.store.addMessage(channel.id, member.id, sealed, attachments, replyTo, mentions);
    if (channel.kind === "thread") {
      const thread = channel as Thread;
      this.store.touchThread(thread.id);
      // Posting brings an archived thread back (a locked one stays put, and only managers post in it).
      if (thread.archived && !thread.locked) this.threadChanged(this.store.updateThread(thread.id, { archived: false })!);
    }
    this.broadcastIn(channel.id, "message", { message });
    this.notifyMentions(message, member.id, mentions);
    if (channel.kind === "thread") this.originChanged(channel.id);
    return message;
  }

  /** text.edit: the author replaces the sealed text; new mentions count, ones already counted never do again. */
  private edit(connection: Connection, request: Payload): Message {
    const member = connection.member;
    const current = this.store.message(Number(request.messageId));
    if (!current || current.deleted || !this.canView(member.id, current.channelId)) return refuse("not_found", "That message no longer exists.");
    if (current.author.id !== member.id) refuse("forbidden", "You can only edit your own messages.");
    this.requireNotTimedOut(member.id);
    const sealed = this.sealedText(connection, current.channelId, request);
    const mentions = parseMentions(request.mentions);
    this.checkMentions(member, current.channelId, mentions);
    const message = this.store.editMessage(current.id, sealed, mentions)!;
    this.broadcastIn(message.channelId, "message.updated", { message, edited: true });
    this.notifyMentions(message, member.id, mentions);
    return message;
  }

  /** Deletes a message with its attachments, mentions and pin, and tells who can see it. */
  private deleteMessage(current: Message): void {
    for (const id of this.store.dropMentions(current.id, current.channelId)) this.tellMember(id, "read", { ...this.store.readMarker(id, current.channelId) });
    const message = this.store.deleteMessage(current.id)!;
    for (const id of this.store.attachmentIds({ messageId: current.id })) this.removeAttachment(id);
    this.broadcastIn(message.channelId, "message.updated", { message });
    if (current.pinnedAt !== null) this.broadcastIn(message.channelId, "pins", { channelId: message.channelId });
    const channel = this.store.channel(message.channelId);
    if (channel?.kind === "thread") this.originChanged(channel.id);
  }

  /** message.pin / message.unpin: needs text.manage; at most PINS_MAX a channel. */
  private pin(memberId: number, messageId: unknown, on: boolean): void {
    const message = this.store.message(Number(messageId));
    if (!message || message.deleted || !this.canView(memberId, message.channelId)) return refuse("not_found", "That message no longer exists.");
    this.requireIn(memberId, message.channelId, "text.manage", "You can't pin messages in this channel.");
    if (on === (message.pinnedAt !== null)) return;
    if (on && this.store.pinCount(message.channelId) >= PINS_MAX) refuse("full", `A channel can have up to ${PINS_MAX} pinned messages.`);
    if (on) this.store.pin(message.id, memberId);
    else this.store.unpin(message.id);
    this.broadcastIn(message.channelId, "message.updated", { message: this.store.message(message.id)! });
    this.broadcastIn(message.channelId, "pins", { channelId: message.channelId });
  }

  // Threads

  /** thread.create: a thread off a text or voice channel, from a message or on its own. */
  private createThread(connection: Connection, request: Payload): Thread {
    const memberId = connection.member.id;
    const channel = this.visibleOr404(memberId, request.channelId);
    if (channel.kind === "thread") refuse("invalid", "A thread can't have threads of its own.");
    this.requireIn(memberId, channel.id, "thread.create", `You can't start threads in ${channel.name}.`);
    this.requireIn(memberId, channel.id, "text.send", `You can't send messages in ${channel.name}.`);
    this.requireNotTimedOut(memberId);
    const name = nameText(request.name, THREAD_NAME_MAX, "A thread name");
    let originId: number | null = null;
    if (request.messageId !== undefined && request.messageId !== null) {
      const origin = this.store.message(Number(request.messageId));
      if (!origin || origin.deleted || origin.channelId !== channel.id) return refuse("not_found", "That message no longer exists.");
      if (this.store.threadFrom(origin.id)) refuse("invalid", "That message already has a thread.");
      originId = origin.id;
    }
    const thread = this.store.createThread({ parentId: channel.id, name, originId, creatorId: memberId });
    this.threadChanged(thread);
    if (originId !== null) this.broadcastIn(channel.id, "message.updated", { message: this.store.message(originId)! });
    return thread;
  }

  /** thread.update: its starter renames and archives it; text.manage does anything, including lock. */
  private updateThread(memberId: number, request: Payload): Thread {
    const found = this.visibleOr404(memberId, request.threadId);
    if (found.kind !== "thread") return refuse("not_found", "That thread no longer exists.");
    const thread = found as Thread;
    const manage = this.canIn(memberId, thread.id, "text.manage");
    if (!manage) {
      if (thread.creatorId !== memberId) refuse("forbidden", "Only whoever started the thread, or a moderator, can change it.");
      if (request.locked !== undefined) refuse("forbidden", "Only a moderator can lock or unlock a thread.");
      if (request.archived === false && thread.locked) refuse("forbidden", "This thread is locked.");
    }
    const change = {
      ...(request.name !== undefined && { name: nameText(request.name, THREAD_NAME_MAX, "A thread name") }),
      ...(request.archived !== undefined && { archived: Boolean(request.archived) }),
      ...(request.locked !== undefined && { locked: Boolean(request.locked) }),
    };
    const updated = this.store.updateThread(thread.id, change)!;
    this.threadChanged(updated);
    if (change.name !== undefined) this.originChanged(thread.id);
    return updated;
  }

  /** Tells the people who can see a thread's channel what it is like now. */
  private threadChanged(thread: Thread): void {
    this.broadcastIn(thread.parentId, "thread", { thread });
  }

  /** A thread's message count, last time or name changed: its origin message's summary follows. */
  private originChanged(threadId: string): void {
    const thread = this.store.channel(threadId) as Thread | undefined;
    if (!thread || thread.originId === null) return;
    const origin = this.store.message(thread.originId);
    if (origin) this.broadcastIn(thread.parentId, "message.updated", { message: origin });
  }

  /** Archives threads with no message for THREAD_IDLE_MS. Runs daily and whenever threads are listed. */
  archiveIdleThreads(): void {
    for (const id of this.store.archiveIdleThreads(Date.now() - THREAD_IDLE_MS)) {
      const thread = this.store.channel(id) as Thread | undefined;
      if (thread) this.threadChanged(thread);
    }
  }

  // End-to-end encryption (docs/e2ee.md): the hub stores and relays device
  // bundles, commits, wraps and sealed text, and asks for new keys when the
  // people who should hold them change. It never holds a key itself.

  /**
   * device.register: ties `connection` to one of its person's devices. A
   * device's newer connection replaces its older one; a person connected
   * from LIVE_DEVICES_MAX other devices already is refused.
   */
  private registerDevice(connection: Connection, value: unknown): void {
    const memberId = connection.member.id;
    const bundle = parseBundle(value, memberId);
    const known = this.store.device(bundle.deviceId);
    if (this.native && known && (known.bundle.ed25519 !== bundle.ed25519 ||
        known.bundle.x25519 !== bundle.x25519 || known.bundle.mlkem !== bundle.mlkem)) refuse("forbidden", "The registered device key changed.");
    if (known && known.userId !== memberId) refuse("forbidden", "That device belongs to someone else.");
    if (!known && this.store.devicesOf(memberId).length >= DEVICES_MAX) {
      refuse("full", `A person can have up to ${DEVICES_MAX} devices on this server.`);
    }
    const others = this.connectionsOf(memberId).filter((other) => other !== connection);
    const holder = others.find((other) => other.deviceId === bundle.deviceId);
    if (holder) {
      this.replace(holder, connection.token);
    } else if (others.filter((other) => other.deviceId).length >= LIVE_DEVICES_MAX) {
      const message = `You can be connected from up to ${LIVE_DEVICES_MAX} devices at once. Disconnect one first.`;
      this.tell(connection, "too_many_devices", { max: LIVE_DEVICES_MAX, message });
      this.detach(connection, 1000);
      connection.socket.close(4004, "Too many devices");
      refuse("too_many_devices", message);
    }
    this.store.saveDevice(bundle);
    connection.deviceId = bundle.deviceId;
    this.broadcast("devices", { devices: this.store.deviceBundles() });
    if (holder) this.broadcastPresence();
    else this.native?.refresh();
    this.dispatchTextRekeys();
    // A holder of epochs the history device lacks may have just come online.
    for (const channelId of this.store.epochChannels()) this.needForHistory(channelId);
  }

  /**
   * device.remove: a person removes one of their own devices (not the one
   * they are using), or an admin anyone's that is not connected. Its bundle
   * and wraps go, and every channel with text keys gets a new epoch it cannot read.
   */
  private removeDevice(actor: Actor, connection: Connection, deviceId: unknown): void {
    const id = typeof deviceId === "string" ? deviceId : "";
    const found = (id && this.store.device(id)) || refuse("not_found", "That device is not registered on this server.");
    const own = found.userId === connection.member.id;
    if (!own) this.require(actor, "member.ban");
    if (id === connection.deviceId) refuse("invalid", "This is the device you are using now. Remove it from another one.");
    if (this.connections().some((other) => other.deviceId === id)) refuse("invalid", "That device is connected right now. Disconnect it first.");
    if (!own) this.store.audit(actor.name, "device.remove", `${this.store.member(found.userId)?.username ?? found.userId}: ${id}`);
    this.forgetDevices([id]);
    log.info("e2ee", `${actor.name} removed a device of ${own ? "their own" : `member ${found.userId}`}`);
  }

  /** Removes devices unseen for DEVICE_EXPIRY_MS; ones connected now count as seen. */
  expireDevices(): void {
    this.store.touchDevices([...this.deviceConnections().keys()]);
    const stale = this.store.staleDevices(Date.now() - DEVICE_EXPIRY_MS);
    if (stale.length === 0) return;
    this.forgetDevices(stale);
    log.info("e2ee", `Removed ${stale.length} device(s) unseen for 90 days`);
  }

  /** Deletes devices and their wraps, tells everyone, and asks for text epochs they cannot read. */
  private forgetDevices(ids: string[]): void {
    for (const id of ids) {
      this.store.removeDevice(id);
      for (const key of this.needSent.keys()) if (key.endsWith(`\0${id}`)) this.needSent.delete(key);
    }
    this.broadcast("devices", { devices: this.store.deviceBundles() });
    this.requestTextRekeys();
  }

  // The history device (docs/e2ee.md, "History for newcomers")

  /** The history device's keys, while the operator has it turned on. */
  private historyKeys(): HistoryKeys | undefined {
    const stored = this.store.peekSecret("historyDevice");
    return stored ? JSON.parse(stored) as HistoryKeys : undefined;
  }

  /**
   * Makes or removes the history device to match the `historyEscrow` setting.
   * Turning it off deletes its keys and every wrap addressed to it; shares it
   * already made stay with their recipients.
   */
  syncHistory(): void {
    const wanted = this.store.setting("historyEscrow") === "1";
    const keys = this.historyKeys();
    if (wanted && !keys) {
      const made = createHistoryDevice();
      this.store.secret("historyDevice", () => JSON.stringify(made));
      log.info("e2ee", "History device made: newcomers can read text history straight away");
      this.broadcast("history", { history: made.bundle });
      for (const channelId of this.store.epochChannels()) this.needForHistory(channelId);
    } else if (!wanted && keys) {
      this.store.deleteWrapsFor(keys.bundle.deviceId);
      this.store.clearSecret("historyDevice");
      for (const key of this.needSent.keys()) if (key.endsWith(`\0${keys.bundle.deviceId}`)) this.needSent.delete(key);
      log.info("e2ee", "History device deleted");
      this.broadcast("history", { history: null });
    }
  }

  /**
   * Devices a channel's text epoch may be wrapped for: those of everyone not
   * banned who can view the channel (a thread: its channel), and the history device.
   */
  private eligibleDevices(channelId: string): string[] {
    const history = this.historyKeys();
    const viewers = this.store.deviceBundles().filter((bundle) => this.canView(bundle.userId, channelId)).map((bundle) => bundle.deviceId);
    return [...viewers, ...(history ? [history.bundle.deviceId] : [])];
  }

  /** Devices of people kicked and not yet back: their new text wraps are withheld. */
  private withheldDevices(): Set<string> {
    return new Set([...this.kicked].flatMap((memberId) => this.store.devicesOf(memberId)));
  }

  /** Devices a channel's text rekey is for: the eligible ones, less those of people kicked and not yet back. */
  private rekeyDevices(channelId: string): string[] {
    const withheld = this.withheldDevices();
    return this.eligibleDevices(channelId).filter((id) => !withheld.has(id));
  }

  /** Asks holders of a channel's epochs that `device` lacks to share them, at most every NEED_MS. Only holders who can still see the channel are asked. */
  private askToShare(channelId: string, device: string, missing: number[], except?: Connection): void {
    if (missing.length === 0) return;
    const asked = `${channelId}\0${device}`;
    const now = Date.now();
    if (now - (this.needSent.get(asked) ?? 0) < NEED_MS) return;
    this.needSent.set(asked, now);
    for (const [key, at] of this.needSent) if (now - at >= NEED_MS) this.needSent.delete(key);
    const holders = this.store.holders(channelId, missing);
    for (const [holder, other] of this.deviceConnections()) {
      const held = holders.get(holder);
      if (other !== except && held && this.canView(other.member.id, channelId)) this.tell(other, "e2ee.need", { channelId, device, epochs: held });
    }
  }

  /** Epochs of a channel `device` holds no wrap for. */
  private missingEpochs(channelId: string, device: string): number[] {
    const held = new Set(this.store.epochsFor(channelId, device).map((commit) => commit.epoch));
    return Array.from({ length: this.store.latestEpoch(channelId) }, (_, index) => index + 1).filter((epoch) => !held.has(epoch));
  }

  /** The history device needs every epoch; online apps are asked to share the ones it lacks. */
  private needForHistory(channelId: string): void {
    const history = this.historyKeys();
    if (history) this.askToShare(channelId, history.bundle.deviceId, this.missingEpochs(channelId, history.bundle.deviceId));
  }

  /**
   * Shares the epochs in `missing` that the history device holds with
   * `connection`'s device, signed by the history device. Returns the epochs shared.
   */
  private shareFromHistory(connection: Connection, channelId: string, missing: number[]): Set<number> {
    const shared = new Set<number>();
    const history = this.historyKeys();
    const recipient = connection.deviceId ? this.store.device(connection.deviceId)?.bundle : undefined;
    if (!history || !recipient || missing.length === 0) return shared;
    const wanted = new Set(missing);
    for (const held of this.store.epochsFor(channelId, history.bundle.deviceId)) {
      if (!wanted.has(held.epoch)) continue;
      let secret: Buffer;
      try {
        secret = unwrapSecret(history, held.wraps[0], { scope: "text", channelId, epoch: held.epoch, sender: held.sender });
      } catch {
        log.warn("e2ee", `The history device could not open its key for epoch ${held.epoch} in ${channelId}`);
        continue;
      }
      const { header, wraps } = historyShare(history, channelId, held.epoch, secret, recipient);
      secret.fill(0);
      this.deliver(header, this.store.saveTextCommit(header, wraps, false));
      shared.add(held.epoch);
    }
    return shared;
  }

  /** The device `id` if it is registered to `connection`'s person. */
  private ownDevice(connection: Connection, id: string, what: string): void {
    if (this.store.device(id)?.userId !== connection.member.id) refuse("invalid", `${what} is not one of your registered devices.`);
  }

  /** A sealed message or file record, checked against the channel's text epochs and the sender's devices. */
  private checkSealed(connection: Connection, channelId: string, sealed: Sealed): Sealed {
    this.ownDevice(connection, sealed.device, "The sealing device");
    if (!this.store.hasEpoch(channelId, sealed.epoch)) refuse("invalid", "That message was sealed with a key this channel does not have.");
    return sealed;
  }

  /** The sealed text of text.send or text.edit. Plain text is refused: there is no unencrypted mode. */
  private sealedText(connection: Connection, channelId: string, request: Payload): Sealed {
    const plain = typeof request.body === "string" ? request.body.trim() : request.body;
    if ((plain !== undefined && plain !== null && plain !== "") || request.sealed === undefined || request.sealed === null) {
      refuse("invalid", "This server only takes encrypted messages.");
    }
    const sealed = this.checkSealed(connection, channelId, parseSealed(request.sealed, SEALED_CT_MAX, "The message"));
    if (!this.native) return sealed;
    if (sealed.device !== connection.deviceId || sealed.epoch !== this.store.latestEpoch(channelId)) {
      return refuse("invalid", "The message needs the current archive key and registered device.");
    }
    return this.native.message(connection, channelId, sealed, request.sealed as Payload);
  }

  /** The live connection of each device, by device id (one each: a device's newer connection replaces its older). */
  private deviceConnections(): Map<string, Connection> {
    const found = new Map<string, Connection>();
    for (const connection of this.connections()) if (connection.deviceId) found.set(connection.deviceId, connection);
    return found;
  }

  /** Sends each wrap to its device's connection, with the commit's signed header. */
  private deliver(header: CommitHeader, wraps: Wrap[]): void {
    const connections = this.deviceConnections();
    for (const wrap of wraps) {
      const connection = connections.get(wrap.device);
      if (connection) this.tell(connection, "e2ee.commit", { commit: { ...header, wraps: [wrap] } satisfies DeliveredCommit });
    }
  }

  /**
   * e2ee.commit: a new epoch, or a share of an existing text epoch. Replies
   * whether it made the epoch (`created`) and which devices got a wrap
   * (`stored`). A share says so (`share: true`); a commit meant as a new
   * epoch that lands on an epoch someone else just made is dropped with
   * `created: false`, so its different secret never reaches anyone.
   */
  private commit(connection: Connection, value: unknown): Payload {
    const { header, wraps, share } = parseCommit(value);
    const channel = this.visibleOr404(connection.member.id, header.channelId);
    this.ownDevice(connection, header.sender, "The commit's sender");
    const sender = this.store.device(header.sender)!;
    const { sig, ...signed } = header;
    if (!verifySignature(sender.bundle.ed25519, commitSignedBytes(signed), sig)) refuse("invalid", "The commit's signature is wrong.");

    if (header.scope !== "text") refuse("invalid", "Voice requires MLS.");
    const eligible = new Set(this.eligibleDevices(channel.id));
    if (wraps.some((wrap) => !eligible.has(wrap.device))) refuse("invalid", "A key can only go to registered devices of people who can see this channel.");
    const latest = this.store.latestEpoch(channel.id);
    const create = header.epoch === latest + 1;
    if (!create && !this.store.hasEpoch(channel.id, header.epoch)) refuse("stale", "Someone else's key won. Fetch the channel's keys and try again.");
    if (!create && !share) return { created: false, stored: [] };
    // A commit may still be wrapped for someone kicked (an app's view of the
    // devices lags): their wraps are left out until they reconnect.
    const withheld = this.withheldDevices();
    const stored = this.store.saveTextCommit(header, wraps.filter((wrap) => !withheld.has(wrap.device)), create);
    if (create) {
      const pending = this.textRekeys.get(channel.id);
      if (pending && header.epoch >= pending.epoch) this.dropTextRekey(channel.id);
    }
    this.deliver(header, stored);
    return { created: create, stored: stored.map((wrap) => wrap.device) };
  }

  /**
   * e2ee.keys: the text epochs of a channel this device holds. For the ones
   * it lacks, devices that hold them are asked to share (`e2ee.need`).
   */
  private keys(connection: Connection, channelId: unknown): Payload {
    const channel = this.visibleOr404(connection.member.id, channelId);
    const device = connection.deviceId ?? refuse("invalid", "Register this device first.");
    const latest = this.store.latestEpoch(channel.id);
    let missing = this.missingEpochs(channel.id, device);
    // The history device, when there is one, shares what it holds at once.
    const shared = this.shareFromHistory(connection, channel.id, missing);
    missing = missing.filter((epoch) => !shared.has(epoch));
    this.askToShare(channel.id, device, missing, connection);
    this.needForHistory(channel.id);
    return { latest, epochs: this.store.epochsFor(channel.id, device) };
  }

  /**
   * Channels with text keys need a new epoch: after a ban, kick or device
   * removal (all of them), or when who can view some changes (`channelIds`).
   */
  private requestTextRekeys(channelIds?: string[]): void {
    const owed = new Set(this.store.epochChannels());
    for (const channelId of channelIds ?? owed) {
      if (!owed.has(channelId)) continue;
      clearTimeout(this.textRekeys.get(channelId)?.askTimer);
      this.textRekeys.set(channelId, { epoch: this.store.latestEpoch(channelId) + 1, asked: null, tried: new Set() });
    }
    this.dispatchTextRekeys();
  }

  private dropTextRekey(channelId: string): void {
    clearTimeout(this.textRekeys.get(channelId)?.askTimer);
    this.textRekeys.delete(channelId);
  }

  /**
   * Asks an online device for each text rekey still owed, unless the one
   * asked is still here: the longest connected not yet tried, among people
   * who can see the channel. One that has not committed within TEXT_ASK_MS is
   * passed over for the next, and after every one has been tried the first is
   * asked again.
   */
  private dispatchTextRekeys(): void {
    if (this.textRekeys.size === 0) return;
    const online = this.connections()
      .filter((connection) => connection.deviceId && !this.store.banFor(connection.member.id))
      .sort((left, right) => left.connectedAt - right.connectedAt);
    const connections = this.deviceConnections();
    for (const [channelId, pending] of this.textRekeys) {
      const latest = this.store.latestEpoch(channelId);
      if (latest >= pending.epoch || !this.store.channel(channelId)) {
        this.dropTextRekey(channelId);
        continue;
      }
      if (pending.asked && connections.has(pending.asked) && this.canView(connections.get(pending.asked)!.member.id, channelId)) continue;
      clearTimeout(pending.askTimer);
      pending.askTimer = undefined;
      const candidates = online.filter((connection) => this.canView(connection.member.id, channelId)).map((connection) => connection.deviceId!);
      const chosen = nextCandidate(candidates, pending.tried);
      pending.asked = chosen;
      if (!chosen) continue;
      pending.tried.add(chosen);
      this.tell(connections.get(chosen)!, "e2ee.rekey", { scope: "text", channelId, epoch: latest + 1, devices: this.rekeyDevices(channelId) });
      pending.askTimer = setTimeout(() => {
        if (this.stopped || this.textRekeys.get(channelId) !== pending || pending.asked !== chosen) return;
        // Still connected but silent: ask the next one.
        pending.asked = null;
        this.dispatchTextRekeys();
      }, TEXT_ASK_MS);
      pending.askTimer.unref();
    }
  }

  // Admin actions, shared with the panel

  createChannel(actor: Actor, input: Payload): Channel {
    this.require(actor, "channel.manage");
    if (this.store.channels().length >= 200) refuse("invalid", "This server has as many channels as it can hold.");
    if (input.kind !== undefined && !CHANNEL_KINDS.includes(input.kind as ChannelKind)) refuse("invalid", "A channel is either voice or text.");
    const kind = (input.kind ?? "voice") as Channel["kind"];
    const limit = input.userLimit === undefined ? 0 : userLimit(input.userLimit, kind);
    // The first voice channel on a server without a default becomes it (Store.createChannel).
    if (limit > 0 && kind === "voice" && !this.store.channels().some((channel) => channel.isDefault)) {
      refuse("invalid", "This channel would be the default, and the default channel can't have a user limit.");
    }
    const channel = this.store.createChannel({
      name: nameText(input.name, CHANNEL_NAME_MAX, "A channel name"),
      kind,
      topic: topicText(input.topic),
      bitrate: input.bitrate === undefined ? undefined : bitrate(input.bitrate),
      screenshare: input.screenshare === undefined ? undefined : Boolean(input.screenshare),
      categoryId: input.categoryId === undefined ? null : this.categoryRef(input.categoryId),
      description: text(input.description, DESCRIPTION_MAX, "A description", false),
      userLimit: limit,
    });
    if (input.slowmode !== undefined) this.store.updateChannel(channel.id, { slowmode: whole(input.slowmode, 0, SLOWMODE_MAX, "Slow mode") });
    this.store.audit(actor.name, "channel.create", channel.name);
    this.syncAccess();
    return this.store.channel(channel.id) as Channel;
  }

  async updateChannel(actor: Actor, id: unknown, input: Payload): Promise<Channel> {
    this.require(actor, "channel.manage");
    const current = this.channelOr404(id);
    if (current.kind === "thread") return refuse("invalid", "Change a thread with thread.update.");
    // Voice rooms, presence and history all assume a channel keeps its kind.
    if (input.kind !== undefined && input.kind !== current.kind) refuse("invalid", "A channel's kind can't be changed. Make a new channel instead.");
    if (input.isDefault === true && current.kind === "text") refuse("invalid", "Only a voice channel can be the default; people land there when they connect.");
    // Everyone lands in the default channel when they connect, so it must always have room.
    const limit = input.userLimit === undefined ? current.userLimit : userLimit(input.userLimit, current.kind);
    if (limit > 0 && current.isDefault) refuse("invalid", "The default channel can't have a user limit.");
    if (limit > 0 && input.isDefault === true) refuse("invalid", "A channel with a user limit can't be the default. Remove its limit first.");
    const channel = this.store.updateChannel(current.id, {
      ...(input.name !== undefined && { name: nameText(input.name, CHANNEL_NAME_MAX, "A channel name") }),
      ...(input.topic !== undefined && { topic: topicText(input.topic) }),
      ...(input.categoryId !== undefined && { categoryId: this.categoryRef(input.categoryId) }),
      ...(input.description !== undefined && { description: text(input.description, DESCRIPTION_MAX, "A description", false) }),
      ...(input.userLimit !== undefined && { userLimit: limit }),
      ...(input.bitrate !== undefined && { bitrate: bitrate(input.bitrate) }),
      ...(input.screenshare !== undefined && { screenshare: Boolean(input.screenshare) }),
      ...(input.isDefault === true && { isDefault: true }),
      ...(input.slowmode !== undefined && { slowmode: whole(input.slowmode, 0, SLOWMODE_MAX, "Slow mode") }),
    })!;
    this.store.audit(actor.name, "channel.update", channel.name);
    // Sharing switched off applies to the people already inside.
    this.syncAccess();
    return channel;
  }

  async deleteChannel(actor: Actor, id: unknown): Promise<void> {
    const channel = this.channelOr404(id);
    if (channel.kind === "thread") {
      if (!(actor.memberId !== undefined && this.canView(actor.memberId, channel.id) && this.canIn(actor.memberId, channel.id, "text.manage"))) this.require(actor, "channel.manage");
    } else {
      this.require(actor, "channel.manage");
    }
    if (channel.isDefault) refuse("invalid", "The default channel can't be deleted. Make another channel the default first.");
    const threads = channel.kind === "thread" ? [] : this.store.threads(channel.id);
    for (const gone of [channel, ...threads]) {
      for (const file of this.store.files(gone.id)) this.removeFile(file);
      for (const attachment of this.store.attachmentIds({ channelId: gone.id })) this.removeAttachment(attachment);
      this.dropTextRekey(gone.id);
    }
    this.store.deleteChannel(channel.id);
    this.store.audit(actor.name, channel.kind === "thread" ? "thread.delete" : "channel.delete", channel.name);
    if (channel.kind === "thread") {
      const thread = channel as Thread;
      this.broadcastIn(thread.parentId, "thread.deleted", { threadId: thread.id, parentId: thread.parentId });
      if (thread.originId !== null) {
        const origin = this.store.message(thread.originId);
        if (origin) this.broadcastIn(thread.parentId, "message.updated", { message: origin });
      }
      return;
    }
    for (const connection of this.connections()) {
      if (connection.channelId !== channel.id) continue;
      connection.channelId = null;
      this.tell(connection, "moved", { channelId: null, reason: "The channel was deleted." });
    }
    for (const [memberId, seat] of this.seats) if (seat.channelId === channel.id) this.seats.delete(memberId);
    this.syncAccess();
    this.broadcastPresence();
  }

  /** A channel's categoryId: an existing category, or null for none. */
  private categoryRef(value: unknown): string | null {
    if (value === null) return null;
    if (typeof value !== "string") return refuse("invalid", "A category is named by its id, or null for none.");
    return this.store.category(value)?.id ?? refuse("not_found", "That category no longer exists.");
  }

  /**
   * Whether a voice channel's user limit leaves no room for `memberId`.
   * Someone already in it is never kept out, nor is someone who dropped from
   * it and is reconnecting; their seat stays theirs meanwhile.
   */
  private isFull(channel: Channel, memberId: number): boolean {
    if (channel.userLimit === 0) return false;
    const now = Date.now();
    const inside = new Set(this.connections().filter((connection) => connection.channelId === channel.id).map((connection) => connection.member.id));
    for (const [id, seat] of this.seats) if (seat.channelId === channel.id && seat.until >= now) inside.add(id);
    if (inside.has(memberId)) return false;
    return inside.size >= channel.userLimit;
  }

  reorderChannels(actor: Actor, ids: unknown): void {
    this.require(actor, "channel.manage");
    if (!Array.isArray(ids) || ids.some((id) => typeof id !== "string")) refuse("invalid", "A list of channels is needed.");
    this.store.reorderChannels(ids as string[]);
    this.syncAccess();
  }

  // Categories

  private categoryOr404(id: unknown): Category {
    return (typeof id === "string" && this.store.category(id)) || refuse("not_found", "That category no longer exists.");
  }

  createCategory(actor: Actor, input: Payload): Category {
    this.require(actor, "channel.manage");
    if (this.store.categories().length >= CATEGORIES_MAX) refuse("full", `A server can have up to ${CATEGORIES_MAX} categories.`);
    const category = this.store.createCategory({ name: nameText(input.name, CATEGORY_NAME_MAX, "A category name"), icon: categoryIcon(input.icon) });
    this.store.audit(actor.name, "category.create", category.name);
    this.syncAccess();
    return category;
  }

  updateCategory(actor: Actor, id: unknown, input: Payload): Category {
    this.require(actor, "channel.manage");
    const current = this.categoryOr404(id);
    const category = this.store.updateCategory(current.id, {
      ...(input.name !== undefined && { name: nameText(input.name, CATEGORY_NAME_MAX, "A category name") }),
      ...(input.icon !== undefined && { icon: categoryIcon(input.icon) }),
    })!;
    this.store.audit(actor.name, "category.update", category.name);
    this.syncAccess();
    return category;
  }

  /** Deletes a category; its channels stay, uncategorised. */
  deleteCategory(actor: Actor, id: unknown): void {
    this.require(actor, "channel.manage");
    const category = this.categoryOr404(id);
    const image = this.store.categoryImage(category.id);
    this.store.deleteCategory(category.id);
    if (image) this.removeStored(image.file);
    this.store.audit(actor.name, "category.delete", category.name);
    // Its channels' categoryId is null now: channels, then categories.
    this.syncAccess();
  }

  /** Sets a category's icon from the panel, or clears it with null; the app shows it in place of `icon`. */
  setCategoryImage(actor: Actor, id: unknown, data: Buffer | null): Category {
    this.require(actor, "channel.manage");
    const category = this.categoryOr404(id);
    const image = data ? this.keepImage(data, "A category icon") : null;
    const previous = this.store.setCategoryImage(category.id, image);
    if (previous) this.removeStored(previous.file);
    this.store.audit(actor.name, "category.image", `${category.name}: ${image ? "set" : "removed"}`);
    this.syncAccess();
    return this.store.category(category.id)!;
  }

  /** A category's icon ready to send. With `connection`, only of a category its person is told of. */
  openCategoryImage(id: unknown, connection?: Connection): { image: StoredImage; path: string } {
    const none = () => refuse("not_found", "That category has no icon.");
    if (typeof id !== "string" || !this.filesDir) return none();
    if (connection && !this.categoriesFor(connection.member.id).some((category) => category.id === id)) return none();
    const image = this.store.categoryImage(id) ?? none();
    return { image, path: join(this.filesDir, image.file) };
  }

  // Roles and channel permissions

  /** A role's permission list: known keys only, and for anyone but an Admin, only keys they hold themselves. */
  private rolePermissions(actor: Actor, value: unknown, current: string[] = []): string[] {
    const keys = strings(value, "Permissions", PERMISSION_KEYS.length);
    for (const key of keys) if (!PERMISSION_KEYS.includes(key)) refuse("invalid", `${key} is not a permission.`);
    const held = actor.permissions;
    if (!held.includes(ALL)) {
      const added = keys.filter((key) => !current.includes(key));
      const missing = added.find((key) => !has(held, key));
      if (missing) refuse("forbidden", `You can only give permissions you hold yourself (${missing}).`);
    }
    return keys;
  }

  /** The role `id`, which the actor must outrank unless they are an Admin or the panel. */
  private roleOr404(actor: Actor, id: unknown): Role {
    const role = (typeof id === "string" && this.store.role(id)) || refuse("not_found", "That role no longer exists.");
    if (role.position >= this.actorHighest(actor)) refuse("forbidden", `${role.name} is as high as your highest role or higher.`);
    return role;
  }

  createRole(actor: Actor, input: Payload): Role {
    this.require(actor, "role.manage");
    if (this.store.roles().length >= ROLES_MAX) refuse("full", `A server can have up to ${ROLES_MAX} roles.`);
    // A new role goes in just above everyone, so it is below anyone who holds a role.
    if (this.actorHighest(actor) < 1) refuse("forbidden", "You need a role of your own to make roles.");
    const role = this.changeAccess(() => this.store.createRole({
      name: nameText(input.name, ROLE_NAME_MAX, "A role name"),
      colour: input.colour === undefined ? null : colour(input.colour),
      permissions: input.permissions === undefined ? [] : this.rolePermissions(actor, input.permissions),
      mentionable: Boolean(input.mentionable),
      hoist: Boolean(input.hoist),
    }));
    this.store.audit(actor.name, "role.create", role.name);
    this.broadcastRoles();
    return role;
  }

  updateRole(actor: Actor, roleId: unknown, input: Payload): Role {
    this.require(actor, "role.manage");
    const current = this.roleOr404(actor, roleId);
    if (current.id === EVERYONE_ROLE && input.name !== undefined && input.name !== current.name) refuse("invalid", "The everyone role can't be renamed.");
    if (current.id === ADMIN_ROLE && input.permissions !== undefined) refuse("invalid", "Admin always has every permission.");
    const change = {
      ...(input.name !== undefined && current.id !== EVERYONE_ROLE && { name: nameText(input.name, ROLE_NAME_MAX, "A role name") }),
      ...(input.colour !== undefined && { colour: colour(input.colour) }),
      ...(input.permissions !== undefined && { permissions: this.rolePermissions(actor, input.permissions, current.permissions) }),
      ...(input.mentionable !== undefined && { mentionable: Boolean(input.mentionable) }),
      ...(input.hoist !== undefined && { hoist: Boolean(input.hoist) }),
    };
    const role = this.changeAccess(() => this.store.updateRole(current.id, change)!);
    this.store.audit(actor.name, "role.update", role.name);
    this.broadcastRoles();
    return role;
  }

  deleteRole(actor: Actor, roleId: unknown): void {
    this.require(actor, "role.manage");
    const role = this.roleOr404(actor, roleId);
    if (role.id === EVERYONE_ROLE || role.id === ADMIN_ROLE) refuse("invalid", `The ${role.name} role can't be deleted.`);
    const touched = [...new Set(this.store.overrides().filter((override) => override.target === role.id).map((override) => override.channelId))];
    this.changeAccess(() => this.store.deleteRole(role.id));
    this.store.audit(actor.name, "role.delete", role.name);
    this.broadcastRoles();
    for (const channelId of touched) this.broadcastIn(channelId, "overrides", { channelId, overrides: this.store.overrides(channelId) });
  }

  /**
   * role.reorder: every role but everyone and Admin, bottom to top. Someone
   * who is not an Admin can only move roles below their highest, and only
   * among the places below it.
   */
  reorderRoles(actor: Actor, roleIds: unknown): void {
    this.require(actor, "role.manage");
    const ids = strings(roleIds, "Roles").filter((id) => id !== ADMIN_ROLE);
    const current = this.store.roles().filter((role) => role.id !== EVERYONE_ROLE && role.id !== ADMIN_ROLE);
    if (ids.length !== current.length || current.some((role) => !ids.includes(role.id))) refuse("invalid", "List every role except everyone and Admin, bottom to top.");
    const highest = this.actorHighest(actor);
    for (const role of current) {
      if (role.position >= highest && ids.indexOf(role.id) + 1 !== role.position) refuse("forbidden", `${role.name} is as high as your highest role or higher.`);
    }
    this.changeAccess(() => this.store.reorderRoles(ids));
    this.store.audit(actor.name, "role.reorder", ids.join(", "));
    this.broadcastRoles();
  }

  /** member.roles: gives someone exactly `roleIds` (not everyone, which everybody holds). */
  setMemberRoles(actor: Actor, userId: unknown, roleIds: unknown): void {
    this.require(actor, "role.manage");
    const member = this.memberOr404(userId);
    const wanted = strings(roleIds, "Roles");
    for (const id of wanted) {
      if (id === EVERYONE_ROLE) refuse("invalid", "Everybody holds the everyone role.");
      if (!this.store.role(id)) refuse("not_found", "That role no longer exists.");
    }
    this.requireRank(actor, member);
    const held = this.store.memberRoles(member.id);
    const highest = this.actorHighest(actor);
    for (const id of [...wanted.filter((role) => !held.includes(role)), ...held.filter((role) => !wanted.includes(role))]) {
      const role = this.store.role(id);
      if (role && role.position >= highest) refuse("forbidden", `${role.name} is as high as your highest role or higher.`);
    }
    this.changeAccess(() => this.store.setMemberRoles(member.id, wanted, actor.name));
    this.store.audit(actor.name, "member.roles", `${member.username}: ${wanted.map((id) => this.store.role(id)!.name).join(", ") || "none"}`);
  }

  /** member.admin: a shortcut for giving or taking the Admin role. */
  setAdmin(actor: Actor, userId: unknown, admin: boolean): void {
    const member = this.memberOr404(userId);
    const held = this.store.memberRoles(member.id).filter((id) => id !== ADMIN_ROLE);
    this.setMemberRoles(actor, member.id, admin ? [...held, ADMIN_ROLE] : held);
  }

  /** channel.permissions: sets a channel's override for everyone or a role; both lists empty removes it. */
  setOverride(actor: Actor, channelId: unknown, target: unknown, allow: unknown, deny: unknown): void {
    this.require(actor, "channel.manage");
    const channel = this.channelOr404(channelId);
    if (channel.kind === "thread") refuse("invalid", "A thread follows its channel's permissions.");
    if (typeof target !== "string" || !this.store.role(target)) return refuse("not_found", "That role no longer exists.");
    const allowed = strings(allow ?? [], "Allowed permissions", CHANNEL_KEYS.length);
    const denied = strings(deny ?? [], "Denied permissions", CHANNEL_KEYS.length);
    for (const key of [...allowed, ...denied]) if (!(CHANNEL_KEYS as readonly string[]).includes(key)) refuse("invalid", `${key} can't be set per channel.`);
    if (allowed.some((key) => denied.includes(key))) refuse("invalid", "A permission can't be both allowed and denied.");
    this.changeAccess(() => this.store.setOverride(channel.id, target, allowed, denied));
    this.store.audit(actor.name, "channel.permissions", `${channel.name}: ${this.store.role(target)!.name}`);
    this.broadcastIn(channel.id, "overrides", { channelId: channel.id, overrides: this.store.overrides(channel.id) });
  }

  // Moderation

  kick(actor: Actor, userId: unknown, reason: unknown): void {
    this.require(actor, "member.kick");
    const member = this.memberOr404(userId);
    if (!this.online.has(member.id)) refuse("not_found", `${member.username} is not connected.`);
    this.requireRank(actor, member);
    const why = text(reason, 200, "A reason", false);
    this.store.audit(actor.name, "member.kick", why ? `${member.username}: ${why}` : member.username);
    this.drop(member.id, "kicked", why);
    // Left out of the new text epochs until they reconnect.
    this.kicked.add(member.id);
    this.requestTextRekeys();
  }

  /**
   * member.leave: someone leaves the server of their own accord. Their roles
   * and registered devices go (so new text keys are no longer wrapped for
   * them), they drop out of member.list for everyone, and their sessions end
   * once the reply has gone. Bans, time-outs, messages and the audit trail
   * stay. Connecting again makes them a member with no roles.
   */
  leaveServer(connection: Connection): void {
    const member = connection.member;
    connection.channelId = null;
    this.seats.delete(member.id);
    const roles = this.store.memberRoles(member.id).filter((id) => id !== EVERYONE_ROLE);
    if (roles.length) this.changeAccess(() => this.store.setMemberRoles(member.id, [], member.username));
    const devices = this.store.devicesOf(member.id);
    if (devices.length) this.forgetDevices(devices);
    this.store.markLeftServer(member.id);
    this.store.audit(member.username, "member.leave", member.username);
    log.info("hub", `${member.username} left the server`);
    this.broadcast("member.forgotten", { userId: member.id });
    this.broadcastPresence();
    // After the reply: the leaver's app sees ok first, then "left" and the close.
    setImmediate(() => this.drop(member.id, "left", ""));
  }

  /** Inactive members (panel): not connected, not banned, last seen more than `days` ago. */
  inactiveMembers(days: unknown): number[] {
    const threshold = whole(days, PRUNE_MIN_DAYS, PRUNE_MAX_DAYS, "Days");
    const before = Date.now() - threshold * 24 * 60 * 60 * 1000;
    return this.store.inactiveMembers(before).filter((id) => !this.online.has(id));
  }

  /**
   * Removes inactive members, as member.leave does for each of them (bar the
   * connection, which they don't have): roles, devices and their place in
   * member.list go, with one rekey for all. Bans are untouched. One audit
   * entry records how many.
   */
  pruneInactive(actor: Actor, days: unknown): number {
    this.require(actor, "server.manage");
    const ids = this.inactiveMembers(days);
    if (ids.length === 0) return 0;
    const withRoles = ids.filter((id) => this.store.memberRoles(id).some((role) => role !== EVERYONE_ROLE));
    if (withRoles.length) this.changeAccess(() => { for (const id of withRoles) this.store.setMemberRoles(id, [], actor.name); });
    const devices = ids.flatMap((id) => this.store.devicesOf(id));
    if (devices.length) this.forgetDevices(devices);
    for (const id of ids) {
      this.store.markLeftServer(id);
      this.broadcast("member.forgotten", { userId: id });
    }
    this.store.audit(actor.name, "members.prune", `${ids.length} inactive for ${Number(days)}+ days`);
    log.info("hub", `${actor.name} removed ${ids.length} member(s) inactive for ${Number(days)}+ days`);
    return ids.length;
  }

  ban(actor: Actor, userId: unknown, reason: unknown): void {
    this.require(actor, "member.ban");
    const member = this.memberOr404(userId);
    if (member.id === actor.memberId) refuse("invalid", "You can't ban yourself.");
    this.requireRank(actor, member);
    const why = text(reason, 200, "A reason", false);
    this.store.ban(member.id, member.username, why, actor.name);
    this.store.revokeRole(member.id, ADMIN_ROLE);
    this.store.audit(actor.name, "member.ban", why ? `${member.username}: ${why}` : member.username);
    this.drop(member.id, "banned", why);
    // Out of member.list.
    this.broadcast("member.forgotten", { userId: member.id });
    // Their devices are no longer anyone's recipients.
    this.broadcast("devices", { devices: this.store.deviceBundles() });
    this.requestTextRekeys();
    this.broadcastBans();
  }

  unban(actor: Actor, userId: unknown): void {
    this.require(actor, "member.ban");
    if (!this.store.unban(Number(userId))) refuse("not_found", "That person is not banned.");
    this.store.audit(actor.name, "member.unban", String(userId));
    // Back in member.list.
    this.announceKnown(Number(userId));
    this.broadcast("devices", { devices: this.store.deviceBundles() });
    this.broadcastBans();
  }

  /** Puts someone in a channel, or out of voice with `channelId` null. */
  async move(actor: Actor, userId: unknown, channelId: unknown): Promise<void> {
    this.require(actor, "member.move");
    const member = this.memberOr404(userId);
    const connection = this.mainConnection(member.id) ?? refuse("not_found", `${member.username} is not connected.`);
    this.requireRank(actor, member);
    if (channelId === null || channelId === undefined) {
      connection.channelId = null;
      this.seats.delete(member.id);
      this.tell(connection, "moved", { channelId: null, reason: `${actor.name} removed you from the channel.` });
      this.broadcastPresence();
      return;
    }
    const channel = this.channelOr404(channelId);
    if (!this.canView(member.id, channel.id) || !this.canIn(member.id, channel.id, "voice.connect")) refuse("forbidden", `${member.username} can't join ${channel.name}.`);
    this.place(connection, channel);
    this.store.audit(actor.name, "member.move", `${member.username} to ${channel.name}`);
    this.tell(connection, "moved", { channelId: channel.id, reason: `${actor.name} moved you to ${channel.name}.` });
  }

  async serverMute(actor: Actor, userId: unknown, muted: boolean): Promise<void> {
    this.require(actor, "member.mute");
    const member = this.memberOr404(userId);
    this.requireRank(actor, member);
    this.store.setServerMuted(member.id, muted);
    this.store.audit(actor.name, muted ? "member.mute" : "member.unmute", member.username);
    this.refresh(member.id);
    this.broadcastPresence();
  }

  /**
   * member.poke: shows someone a short note, sealed to their devices so only
   * they can read it (docs/e2ee.md, Pokes). Needs member.poke and that the
   * person is connected; no rank rule, as a poke acts on nobody. Timed-out
   * people can't poke, and nobody may send more than POKE_BURST in
   * POKE_WINDOW_MS.
   */
  poke(actor: Actor, connection: Connection, userId: unknown, sealed: unknown): void {
    this.require(actor, "member.poke");
    const from = connection.member.id;
    const member = this.memberOr404(userId);
    if (member.id === from) refuse("invalid", "You can't poke yourself.");
    const targets = this.connectionsOf(member.id);
    if (!targets.length) refuse("not_found", `${member.username} isn't connected.`);
    this.requireNotTimedOut(from);
    const now = Date.now();
    const recent = (this.pokes.get(from) ?? []).filter((at) => now - at < POKE_WINDOW_MS);
    if (recent.length >= POKE_BURST) refuse("slow_down", "You're poking too quickly.", { retryAfter: recent[0] + POKE_WINDOW_MS - now });
    const checked = sealed === undefined || sealed === null ? null : this.checkPoke(sealed, from, member.id, now);
    recent.push(now);
    this.pokes.set(from, recent);
    for (const target of targets) this.tell(target, "poke", { from, at: now, sealed: checked });
  }

  /** A sealed poke's outside, as far as the server can check it: from and to whom, by a device of the sender's, wrapped only for the recipient's devices. */
  private checkPoke(value: unknown, from: number, to: number, now: number): Payload {
    const sealed = value as Record<string, unknown>;
    if (!sealed || typeof sealed !== "object" || Array.isArray(sealed)) refuse("invalid", "A poke's note is sealed.");
    if (JSON.stringify(sealed).length > POKE_SEALED_MAX) refuse("too_large", "That poke is too long.");
    if (sealed.v !== 1 || sealed.from !== from || sealed.to !== to) refuse("invalid", "That poke is addressed wrongly.");
    if (typeof sealed.device !== "string" || this.store.device(sealed.device)?.userId !== from) refuse("invalid", "That poke was sealed by a device that isn't yours.");
    if (!Number.isSafeInteger(sealed.sentAt) || Math.abs(now - (sealed.sentAt as number)) > POKE_CLOCK_MS) refuse("invalid", "That poke's time is off; check your clock.");
    if (typeof sealed.iv !== "string" || typeof sealed.ct !== "string") refuse("invalid", "A poke's note is sealed.");
    const wraps = sealed.wraps;
    if (!Array.isArray(wraps) || !wraps.length || wraps.length > DEVICES_MAX) refuse("invalid", "A poke is sealed for the person's devices.");
    for (const wrap of wraps as Record<string, unknown>[]) {
      if (!wrap || typeof wrap !== "object" || typeof wrap.device !== "string" || this.store.device(wrap.device)?.userId !== to) {
        refuse("invalid", "A poke is sealed only for the person's own devices.");
      }
    }
    return sealed as Payload;
  }

  /** member.timeout: keeps someone from posting, reacting and starting threads for `minutes` (0 lifts it). */
  timeout(actor: Actor, userId: unknown, minutes: unknown): void {
    this.require(actor, "member.mute");
    const member = this.memberOr404(userId);
    this.requireRank(actor, member);
    const length = whole(minutes, 0, TIMEOUT_MAX_MINUTES, "A time-out");
    this.store.setTimeoutUntil(member.id, length === 0 ? null : Date.now() + length * 60_000);
    if (length === 0) this.spam.delete(member.id);
    this.store.audit(actor.name, length === 0 ? "member.untimeout" : "member.timeout", length === 0 ? member.username : `${member.username}: ${length} minutes`);
    this.refresh(member.id);
    this.broadcastPresence();
  }

  // Client info

  /** What a person sees when they ask about someone on the server. */
  memberInfo(userId: unknown) {
    const member = this.memberOr404(userId);
    const main = this.mainConnection(member.id) ?? refuse("not_found", `${member.username} is not connected.`);
    const list = this.connectionsOf(member.id);
    const now = Date.now();
    // Figures older than this are from a media connection that has ended.
    const stats = main.stats && now - main.stats.at < 15_000 && main.channelId ? main.stats : null;
    return {
      id: member.id,
      username: member.username,
      admin: this.access.isAdmin(member.id),
      channelId: main.channelId,
      connectedMs: now - Math.min(...list.map((connection) => connection.connectedAt)),
      idleMs: now - Math.max(...list.map((connection) => connection.activeAt)),
      ping: main.ping,
      stats,
      devices: list.length,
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

  /** The connection a session token belongs to. */
  sessionConnection(token: unknown): Connection {
    const session = typeof token === "string" ? this.sessions.get(token) : undefined;
    const connection = session && session.expiresAt > Date.now() ? this.connectionsOf(session.memberId).find((open) => open.token === token) : undefined;
    // Only the session of an open connection, not an older one of the same person.
    return connection ?? refuse("signed_out", "Connect to the server first.");
  }

  /**
   * Stores an upload from `body`, which must deliver exactly `size` bytes.
   * `meta` is the sealed record with the file's real name (docs/e2ee.md);
   * with it, `name` is ignored and a placeholder is stored.
   */
  async addFile(connection: Connection, channelId: unknown, name: unknown, size: number, body: Readable, meta?: unknown): Promise<ChannelFile> {
    const limit = this.fileLimit();
    if (!limit.enabled || !this.filesDir) refuse("files_off", "File transfer is switched off on this server.");
    const channel = this.visibleOr404(connection.member.id, channelId);
    this.requireIn(connection.member.id, channel.id, "text.attach", `You can't add files in ${channel.name}.`);
    this.requireNotTimedOut(connection.member.id);
    const sealed = meta === undefined || meta === null ? null : this.checkSealed(connection, channel.id, parseSealed(meta, META_CT_MAX, "The file record"));
    const clean = sealed ? SEALED_FILE_NAME : fileName(name);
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
      id, channelId: channel.id, name: clean, meta: sealed, size,
      uploader: { id: connection.member.id, username: connection.member.username },
      createdAt: Date.now(),
    };
    this.store.addFile(file);
    connection.activeAt = Date.now();
    this.broadcastIn(channel.id, "files", { channelId: channel.id });
    log.info("hub", `${connection.member.username} uploaded ${sealed ? "a sealed file" : clean} (${size} bytes) to ${channel.name}`);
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
   * send. The bytes are ciphertext (docs/e2ee.md), so nothing can be checked
   * but the size the declared `kind` allows; it is only ever served as a download.
   */
  async addAttachment(connection: Connection, channelId: unknown, kind: unknown, size: number, body: Readable): Promise<Attachment> {
    const channel = this.visibleOr404(connection.member.id, channelId);
    this.requireIn(connection.member.id, channel.id, "text.attach", `You can't attach files in ${channel.name}.`);
    this.requireNotTimedOut(connection.member.id);
    if (typeof kind !== "string" || !(kind in MEDIA_TYPES)) return refuse("invalid", "Say whether the attachment is an image, video or audio.");
    const declared = kind as MediaKind;
    const limit = this.attachmentLimits()[declared];
    if (!limit) refuse("files_off", `This server does not take ${declared === "audio" ? "sound" : declared} uploads.`);
    if (!Number.isInteger(size) || size <= 0) refuse("invalid", "The file is empty.");
    if (size > limit) refuse("too_large", `${declared === "image" ? "Images" : declared === "video" ? "Videos" : "Sounds"} can be up to ${Math.floor(limit / 1048576)} MB on this server.`);
    const id = randomId(20);
    const path = join(this.filesDir!, id);
    await this.receive(path, size, body);
    if (!this.store.channel(channel.id)) {
      rmSync(path, { force: true });
      refuse("not_found", "That channel no longer exists.");
    }
    const attachment: Attachment = { id, kind: declared, type: "application/octet-stream", name: SEALED_ATTACHMENT_NAME, size };
    this.store.addAttachment(attachment, channel.id, connection.member.id);
    return attachment;
  }

  /** The ids of attachments `connection`'s person uploaded to `channelId` and has not sent yet. */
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

  /** A sent attachment ready to serve, by the type its bytes proved. With `connection`, only from a channel its person can see. */
  openAttachment(id: unknown, connection?: Connection): { attachment: Attachment; path: string } {
    const found = (typeof id === "string" && this.filesDir ? this.store.attachment(id) : undefined) ?? refuse("not_found", "That attachment no longer exists.");
    if (connection && !this.canView(connection.member.id, found.channelId)) refuse("not_found", "That attachment no longer exists.");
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
    const clean = typeof name === "string" ? name.trim().toLowerCase().replace(/^:|:$/g, "") : "";
    if (!EMOJI_NAME.test(clean)) refuse("invalid", "An emoji's name is 2 to 32 letters, numbers or underscores, such as gg or pog_champ.");
    if (this.store.emojis().some((emoji) => emoji.name === clean)) refuse("invalid", `There is already an emoji called :${clean}:.`);
    const { file, type, size } = this.keepImage(data, "An emoji");
    const emoji: Emoji = { id: file, name: clean, type, size };
    this.store.addEmoji(emoji);
    this.store.audit(actor.name, "emoji.add", `:${clean}:`);
    this.broadcast("emojis", { emojis: this.emojiList() });
    return emoji;
  }

  deleteEmoji(actor: Actor, id: unknown): void {
    this.require(actor, "channel.manage");
    const emoji = (typeof id === "string" ? this.store.emoji(id) : undefined) ?? refuse("not_found", "That emoji no longer exists.");
    this.store.deleteEmoji(emoji.id);
    this.removeStored(emoji.id);
    this.store.audit(actor.name, "emoji.delete", `:${emoji.name}:`);
    this.broadcast("emojis", { emojis: this.emojiList() });
  }

  /**
   * Checks an uploaded icon (a custom emoji or a category icon) and keeps it
   * in the files folder under a new name. `what` begins the refusals.
   */
  private keepImage(data: Buffer, what: string): StoredImage {
    if (!this.filesDir) refuse("files_off", "This server has nowhere to keep images.");
    if (data.length === 0) refuse("invalid", "Choose an image.");
    if (data.length > ICON_MAX_BYTES) refuse("too_large", `${what} can be up to ${ICON_MAX_BYTES / 1024} KB.`);
    const type = sniff(data.subarray(0, SNIFF_BYTES), "image/");
    if (!type || !ICON_TYPES.includes(type)) refuse("invalid", `${what} is a PNG, GIF, WebP or JPEG image.`);
    const file = randomId(16);
    writeFileSync(join(this.filesDir!, file), data, { mode: 0o600 });
    return { file, type: type!, size: data.length };
  }

  /** Removes a file from the files folder. */
  private removeStored(file: string): void {
    if (this.filesDir) rmSync(join(this.filesDir, file), { force: true });
  }

  openEmoji(id: unknown): { emoji: Emoji; path: string } {
    const emoji = (typeof id === "string" && this.filesDir ? this.store.emoji(id) : undefined) ?? refuse("not_found", "That emoji no longer exists.");
    return { emoji, path: join(this.filesDir!, emoji.id) };
  }

  /** A stored file ready to send. With `connection`, only from a channel its person can see. */
  openFile(fileId: unknown, connection?: Connection): { file: ChannelFile; stream: Readable } {
    const file = (typeof fileId === "string" && this.filesDir ? this.store.file(fileId) : undefined) ?? refuse("not_found", "That file no longer exists.");
    if (connection && !this.canView(connection.member.id, file.channelId)) refuse("not_found", "That file no longer exists.");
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
    if (actor.memberId !== undefined && !this.canView(actor.memberId, file.channelId)) refuse("not_found", "That file no longer exists.");
    if (file.uploader.id !== actor.memberId) {
      if (actor.memberId !== undefined) this.requireIn(actor.memberId, file.channelId, "text.manage", "You can only delete your own files.");
      this.store.audit(actor.name, "file.delete", `${file.name} from ${file.uploader.username}`);
    }
    this.removeFile(file);
    this.broadcastIn(file.channelId, "files", { channelId: file.channelId });
  }

  private removeFile(file: ChannelFile): void {
    this.store.deleteFile(file.id);
    this.removeStored(file.id);
  }

  /** What apps are told of the server. nameColour: for people whose roles have no colour, null for the app's own. */
  private serverView() {
    return { id: this.store.serverId, name: this.store.setting("serverName"), version: this.version, nameColour: this.store.setting("nameColour") || null };
  }

  /** The server's name or name colour changed in the panel. */
  renamed(): void {
    this.broadcast("server", { server: this.serverView() });
  }

  /** Closes every connection, for a shutdown or restart. */
  closeAll(reason: string): void {
    for (const connection of this.connections()) {
      this.tell(connection, "closing", { reason });
      this.unlink(connection);
      if (!this.online.has(connection.member.id)) this.store.markLeft(connection.member.id);
      connection.socket.close(1001, "Server closing");
    }
  }
}
