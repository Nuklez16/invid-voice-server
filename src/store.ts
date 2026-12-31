// Everything the server remembers, in one SQLite file: settings, channels,
// text history, the people who have connected, roles, bans and privilege keys.

import { createHash, randomBytes } from "node:crypto";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { ADMIN_ROLE, EVERYONE_DEFAULTS, EVERYONE_ROLE, LEGACY_KEYS, type Override, type Role } from "./permissions.ts";

export type { Override, Role } from "./permissions.ts";

/** Voice channels are joined to talk and also keep a chat; text channels only chat; a thread hangs off either. */
export type ChannelKind = "voice" | "text" | "thread";
/** The kinds a channel can be made as; threads come from thread.create. */
export const CHANNEL_KINDS: readonly ChannelKind[] = ["voice", "text"];

/** What channels and threads share. */
interface ChannelBase {
  id: string;
  name: string;
  /** Fixed when the channel is made. */
  kind: ChannelKind;
  topic: string;
  position: number;
  /** A thread's channel; null otherwise. */
  parentId: string | null;
  codec: "opus";
  /** Target audio bitrate in bits a second. */
  bitrate: number;
  screenshare: boolean;
  isDefault: boolean;
  /** Seconds between one person's messages; 0 is off. A thread shows its parent's. */
  slowmode: number;
}

export interface Channel extends ChannelBase {
  kind: "voice" | "text";
  /** The category it is listed under, or null. */
  categoryId: string | null;
  /** Longer than the topic, may hold line breaks. */
  description: string;
  /** The most people in a voice channel at once; 0 is no limit. Always 0 for a text channel. */
  userLimit: number;
}

/** A heading channels are grouped under in the sidebar. */
export interface Category {
  id: string;
  name: string;
  /** A Material Symbols name from CATEGORY_ICONS. */
  icon: string;
  position: number;
  /** The icon uploaded in the panel, as a path on the app's port with a version so caches refresh; null when none. */
  image: string | null;
}

/** An uploaded icon (a custom emoji or a category icon), as kept in the files folder. */
export interface StoredImage {
  /** The file's name in the files folder. */
  file: string;
  type: string;
  size: number;
}

/** Someone the server knows: in member.list, whether connected or not. */
export interface KnownMember {
  userId: number;
  name: string;
  /** When their last connection closed (ms), or null if it never has. */
  lastSeen: number | null;
}

/** A thread: a channel of kind "thread" with a few more fields, but no category, description or user limit. */
export interface Thread extends ChannelBase {
  kind: "thread";
  parentId: string;
  /** The message it started from, or null. */
  originId: number | null;
  creatorId: number | null;
  archived: boolean;
  locked: boolean;
  /** Messages in it, not counting deleted ones. */
  count: number;
  /** When the last message was posted, or null. */
  lastAt: number | null;
  createdAt: number;
}

/** What an origin message carries about the thread started from it. */
export interface ThreadSummary {
  id: string;
  name: string;
  count: number;
  lastAt: number | null;
}

/** Who a message mentions, as the app declared it beside the sealed text. */
export interface Mentions {
  users: number[];
  roles: string[];
  everyone: boolean;
  here: boolean;
}

export interface ReadMarker {
  channelId: string;
  lastReadId: number;
  /** Messages after lastReadId that mention the person. */
  mentions: number;
}

export interface Member {
  id: number;
  username: string;
  avatar: string | null;
  firstSeen: number;
  lastSeen: number;
  serverMuted: boolean;
  admin: boolean;
  /** Until when they may not post (ms), or null. May be in the past. */
  timeoutUntil: number | null;
}

/** Text sealed by the app (docs/e2ee.md): the server stores it and cannot read it. */
export interface Sealed {
  v?: 2;
  generation?: string;
  mls?: string;
  epoch: number;
  device: string;
  iv: string;
  ct: string;
}

export interface Message {
  id: number;
  channelId: string;
  author: { id: number; username: string; avatar: string | null };
  /** Plain text of a message sent before encryption; empty for sealed messages. */
  body: string;
  /** The encrypted message; null for old plain messages and deleted ones. */
  sealed: Sealed | null;
  createdAt: number;
  editedAt: number | null;
  deleted: boolean;
  attachments: Attachment[];
  /** The message this one answers, as it reads now. */
  replyTo: Reply | null;
  /** Reactions in the order each was first given. `emoji` is the character, or `:name:` for a server emoji. */
  reactions: Reaction[];
  /** The mention metadata it was sent (or last edited) with; null for none. */
  mentions: Mentions | null;
  pinnedAt: number | null;
  pinnedBy: number | null;
  /** The thread started from this message, if any. */
  thread: ThreadSummary | null;
}

export interface Reply {
  id: number;
  author: { id: number; username: string };
  /** The start of its text for an old plain message; empty otherwise. */
  body: string;
  /** The original's sealed text, for the app to quote; null when plain or deleted. */
  sealed: Sealed | null;
  deleted: boolean;
  attachments: number;
}

export interface Reaction {
  emoji: string;
  userIds: number[];
}

/** An image, video or sound sent with a message. The bytes are on disk by id. */
export interface Attachment {
  id: string;
  kind: "image" | "video" | "audio";
  /** The type its bytes proved, not the one it was sent as. */
  type: string;
  name: string;
  size: number;
}

export interface Emoji {
  id: string;
  /** Typed between colons: `:gg:`. */
  name: string;
  type: string;
  size: number;
}

export interface Ban {
  memberId: number;
  username: string;
  reason: string;
  bannedBy: string;
  createdAt: number;
}

export interface PrivilegeKey {
  id: string;
  label: string;
  createdAt: number;
  usedBy: string | null;
  usedAt: number | null;
}

export interface AuditEntry {
  id: number;
  at: number;
  actor: string;
  action: string;
  detail: string;
}

/** A file kept in a channel for the people on the server. */
export interface ChannelFile {
  id: string;
  channelId: string;
  /** A readable name for old files; a placeholder when `meta` holds the real one. */
  name: string;
  /** The sealed record with the file's name, type and key (docs/e2ee.md); null for old files. */
  meta: Sealed | null;
  size: number;
  uploader: { id: number; username: string };
  createdAt: number;
}

/** A device's public keys, signed by its Ed25519 key (docs/e2ee.md). */
export interface DeviceBundle {
  v: 1;
  userId: number;
  deviceId: string;
  x25519: string;
  mlkem: string;
  ed25519: string;
  createdAt: number;
  sig: string;
}

/** An epoch secret wrapped for one device. */
export interface Wrap {
  device: string;
  eph: string;
  kem: string;
  iv: string;
  ct: string;
}

/**
 * What a commit's signature covers, without its wraps. `pairs` is
 * `[[device, b64(SHA-256(eph ‖ kem ‖ iv ‖ ct))], ...]` sorted by device.
 */
export interface CommitHeader {
  scope: "text" | "voice";
  channelId: string;
  epoch: number;
  sender: string;
  createdAt: number;
  pairs: [string, string][];
  sig: string;
}

/** A commit as one recipient receives it: the signed header and only its own wrap. */
export type DeliveredCommit = CommitHeader & { wraps: Wrap[] };

export const BITRATES = { min: 16_000, default: 64_000, max: 128_000 };
export { ADMIN_ROLE, EVERYONE_ROLE };

/** Every setting, with its default. Stored as text. */
export const DEFAULT_SETTINGS = {
  serverName: "Invid Voice Server",
  /** Name colour (#rrggbb) for people whose roles have none; empty keeps the app's own text colour. */
  nameColour: "",
  /** scrypt hash of the password people need to connect; empty means open. */
  serverPassword: "",
  maxUsers: "64",
  /** scrypt hash of the web panel password; empty until first-run setup. */
  panelPassword: "",
  clientPort: "9987",
  panelPort: "9988",
  /** 127.0.0.1 keeps the panel to this machine; 0.0.0.0 exposes it (over TLS). */
  panelHost: "127.0.0.1",
  /** "self-signed", "acme" (Let's Encrypt, needs domain) or "files". */
  tlsMode: "self-signed",
  domain: "",
  acmeEmail: "",
  certFile: "",
  keyFile: "",
  /** Optional public address for the self-signed certificate. */
  publicIp: "",
  /** Whether the voice service should be running; survives a restart. */
  voiceEnabled: "1",
  voiceFrameMs: "10",
  /** The largest file a channel accepts, in MB; 0 turns file transfer off. */
  maxFileMb: "100",
  /** How much all channel files and chat attachments together may take, in MB. */
  filesQuotaMb: "2048",
  /** The largest image, video and sound people can send in chat, in MB; 0 refuses that kind. */
  maxImageMb: "10",
  maxVideoMb: "50",
  maxAudioMb: "20",
  /** "1" gives the server a history device so newcomers read text history at once (docs/e2ee.md). */
  historyEscrow: "0",
  /** "1" installs signed updates as soon as they are published (src/updater.ts). */
  autoUpdate: "1",
  /** Anti-spam: messages one person may send in 10 seconds. */
  spamMessages: "8",
  /** Anti-spam: the most people and roles one message may mention. */
  spamMentions: "10",
  /** Anti-spam: attachments one person may send in a minute. */
  spamAttachments: "10",
  /** Anti-spam: minutes someone new waits before posting (people with a role don't). */
  spamNewMemberMinutes: "0",
};
export type SettingKey = keyof typeof DEFAULT_SETTINGS;

/** Forward-only migrations; PRAGMA user_version counts the ones applied. Exported for migration tests. */
export const SCHEMA = [
  `CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
   CREATE TABLE channels (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL,
     topic TEXT NOT NULL DEFAULT '',
     position INTEGER NOT NULL,
     parent_id TEXT REFERENCES channels(id) ON DELETE CASCADE,
     codec TEXT NOT NULL DEFAULT 'opus',
     bitrate INTEGER NOT NULL DEFAULT 64000,
     screenshare INTEGER NOT NULL DEFAULT 1,
     is_default INTEGER NOT NULL DEFAULT 0,
     created_at INTEGER NOT NULL
   ) STRICT;
   CREATE TABLE members (
     id INTEGER PRIMARY KEY,
     username TEXT NOT NULL,
     avatar TEXT,
     first_seen INTEGER NOT NULL,
     last_seen INTEGER NOT NULL,
     server_muted INTEGER NOT NULL DEFAULT 0
   ) STRICT;
   CREATE TABLE messages (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
     author_id INTEGER NOT NULL REFERENCES members(id),
     body TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     edited_at INTEGER,
     deleted_at INTEGER
   ) STRICT;
   CREATE INDEX messages_by_channel ON messages (channel_id, id);
   CREATE TABLE roles (id TEXT PRIMARY KEY, name TEXT NOT NULL, permissions TEXT NOT NULL) STRICT;
   CREATE TABLE member_roles (
     member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
     role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
     granted_at INTEGER NOT NULL,
     granted_by TEXT NOT NULL,
     PRIMARY KEY (member_id, role_id)
   ) STRICT;
   CREATE TABLE bans (
     member_id INTEGER PRIMARY KEY,
     username TEXT NOT NULL,
     reason TEXT NOT NULL DEFAULT '',
     banned_by TEXT NOT NULL,
     created_at INTEGER NOT NULL
   ) STRICT;
   CREATE TABLE privilege_keys (
     id TEXT PRIMARY KEY,
     key_hash TEXT NOT NULL UNIQUE,
     role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
     label TEXT NOT NULL DEFAULT '',
     created_at INTEGER NOT NULL,
     used_by TEXT,
     used_at INTEGER
   ) STRICT;
   CREATE TABLE audit_log (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     at INTEGER NOT NULL,
     actor TEXT NOT NULL,
     action TEXT NOT NULL,
     detail TEXT NOT NULL DEFAULT ''
   ) STRICT;
   INSERT INTO roles (id, name, permissions) VALUES ('admin', 'Admin', '["*"]');`,
  // Channel files. The bytes are on disk under the data folder, by id.
  `CREATE TABLE files (
     id TEXT PRIMARY KEY,
     channel_id TEXT NOT NULL,
     name TEXT NOT NULL,
     size INTEGER NOT NULL,
     uploader_id INTEGER NOT NULL,
     uploader_name TEXT NOT NULL,
     created_at INTEGER NOT NULL
   ) STRICT;
   CREATE INDEX files_channel ON files (channel_id, created_at);`,
  // Chat attachments, held unsent (message_id null) until a message takes them,
  // and the server's own emoji.
  `CREATE TABLE attachments (
     id TEXT PRIMARY KEY,
     channel_id TEXT NOT NULL,
     message_id INTEGER,
     uploader_id INTEGER NOT NULL,
     kind TEXT NOT NULL,
     type TEXT NOT NULL,
     name TEXT NOT NULL,
     size INTEGER NOT NULL,
     created_at INTEGER NOT NULL
   ) STRICT;
   CREATE INDEX attachments_message ON attachments (message_id);
   CREATE TABLE emojis (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL UNIQUE,
     type TEXT NOT NULL,
     size INTEGER NOT NULL,
     created_at INTEGER NOT NULL
   ) STRICT;`,
  // Replies and reactions, and attachments kept in the order they were sent.
  `ALTER TABLE messages ADD COLUMN reply_to INTEGER;
   ALTER TABLE attachments ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
   CREATE TABLE reactions (
     message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
     user_id INTEGER NOT NULL,
     emoji TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     PRIMARY KEY (message_id, emoji, user_id)
   ) STRICT;`,
  // Text channels: chat only, nobody joins them to talk.
  `ALTER TABLE channels ADD COLUMN kind TEXT NOT NULL DEFAULT 'voice';`,
  // End-to-end encryption (docs/e2ee.md). The server keeps public device
  // bundles, the signed headers of text epochs and each device's wrapped
  // epoch secret, and sealed text; never a key that decrypts anything.
  // `pairs` and `created_at` on a wrap are those of the commit or share that
  // carried it, so the app can check that commit's signature.
  `CREATE TABLE devices (
     device_id TEXT PRIMARY KEY,
     user_id INTEGER NOT NULL,
     bundle TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     last_seen INTEGER NOT NULL
   ) STRICT;
   CREATE INDEX devices_user ON devices (user_id);
   CREATE TABLE text_epochs (
     channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
     epoch INTEGER NOT NULL,
     sender TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     header TEXT NOT NULL,
     PRIMARY KEY (channel_id, epoch)
   ) STRICT;
   CREATE TABLE epoch_wraps (
     channel_id TEXT NOT NULL,
     epoch INTEGER NOT NULL,
     device_id TEXT NOT NULL,
     wrap TEXT NOT NULL,
     sender TEXT NOT NULL,
     sig TEXT NOT NULL,
     created_at INTEGER NOT NULL,
     pairs TEXT NOT NULL,
     PRIMARY KEY (channel_id, epoch, device_id),
     FOREIGN KEY (channel_id, epoch) REFERENCES text_epochs (channel_id, epoch) ON DELETE CASCADE
   ) STRICT;
   CREATE INDEX epoch_wraps_device ON epoch_wraps (device_id, channel_id);
   ALTER TABLE messages ADD COLUMN sealed TEXT;
   ALTER TABLE files ADD COLUMN meta TEXT;`,
  // Community features (docs/design/community.md): roles with a place in the
  // order, the everyone role, channel overrides, threads, slow mode, time-outs,
  // pins, mention metadata, read markers and per-person mention counts.
  // Permission names from before roles are renamed; admins keep Admin.
  `ALTER TABLE roles ADD COLUMN colour TEXT;
   ALTER TABLE roles ADD COLUMN position INTEGER NOT NULL DEFAULT 1;
   ALTER TABLE roles ADD COLUMN mentionable INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE roles ADD COLUMN hoist INTEGER NOT NULL DEFAULT 0;
   ${Object.entries(LEGACY_KEYS).map(([old, now]) => `UPDATE roles SET permissions = replace(permissions, '"${old}"', '"${now}"');`).join("\n   ")}
   INSERT INTO roles (id, name, permissions, position) VALUES ('${EVERYONE_ROLE}', 'everyone', '${JSON.stringify(EVERYONE_DEFAULTS)}', 0);
   CREATE TABLE channel_overrides (
     channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
     target TEXT NOT NULL,
     allow TEXT NOT NULL,
     deny TEXT NOT NULL,
     PRIMARY KEY (channel_id, target)
   ) STRICT;
   ALTER TABLE channels ADD COLUMN slowmode INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE channels ADD COLUMN origin_id INTEGER;
   ALTER TABLE channels ADD COLUMN creator_id INTEGER;
   ALTER TABLE channels ADD COLUMN archived INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE channels ADD COLUMN locked INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE channels ADD COLUMN active_at INTEGER;
   CREATE INDEX channels_parent ON channels (parent_id);
   CREATE INDEX channels_origin ON channels (origin_id);
   ALTER TABLE members ADD COLUMN timeout_until INTEGER;
   ALTER TABLE messages ADD COLUMN mentions TEXT;
   ALTER TABLE messages ADD COLUMN pinned_at INTEGER;
   ALTER TABLE messages ADD COLUMN pinned_by INTEGER;
   CREATE INDEX messages_pinned ON messages (channel_id, pinned_at) WHERE pinned_at IS NOT NULL;
   CREATE TABLE message_mentions (
     message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
     member_id INTEGER NOT NULL,
     PRIMARY KEY (message_id, member_id)
   ) STRICT;
   CREATE INDEX message_mentions_member ON message_mentions (member_id, message_id);
   CREATE TABLE read_markers (
     member_id INTEGER NOT NULL,
     channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
     last_read_id INTEGER NOT NULL DEFAULT 0,
     mentions INTEGER NOT NULL DEFAULT 0,
     PRIMARY KEY (member_id, channel_id)
   ) STRICT;`,
  // Pokes: everyone may poke on servers made before there was a permission for it.
  `UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'member.poke')
   WHERE id = '${EVERYONE_ROLE}' AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'member.poke');`,
  // Categories to group channels under, and a channel's description and user
  // limit. A deleted category leaves its channels uncategorised.
  `CREATE TABLE categories (
     id TEXT PRIMARY KEY,
     name TEXT NOT NULL,
     icon TEXT NOT NULL,
     position INTEGER NOT NULL,
     created_at INTEGER NOT NULL
   ) STRICT;
   ALTER TABLE channels ADD COLUMN category_id TEXT REFERENCES categories(id) ON DELETE SET NULL;
   ALTER TABLE channels ADD COLUMN description TEXT NOT NULL DEFAULT '';
   ALTER TABLE channels ADD COLUMN user_limit INTEGER NOT NULL DEFAULT 0;
   CREATE INDEX channels_category ON channels (category_id);`,
  // A category's icon uploaded in the panel: the file it is kept in, its
  // type and size, and a version that goes up with each upload. And when a
  // member's last connection closed, for member.list (last_seen is their last sign-in).
  `ALTER TABLE categories ADD COLUMN image_file TEXT;
   ALTER TABLE categories ADD COLUMN image_type TEXT;
   ALTER TABLE categories ADD COLUMN image_size INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE categories ADD COLUMN image_version INTEGER NOT NULL DEFAULT 0;
   ALTER TABLE members ADD COLUMN left_at INTEGER;
   -- Until now only the last sign-in was kept: the best guess at when people left.
   UPDATE members SET left_at = last_seen;`,
  // member.leave: someone who left the server is out of member.list until they connect again.
  `ALTER TABLE members ADD COLUMN left_server_at INTEGER;`,
  // Polls (native server only): one per message, its answers and who voted
  // for which. Everyone may create polls unless a role or channel says not.
  `CREATE TABLE polls (
     message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
     question TEXT NOT NULL,
     multi INTEGER NOT NULL,
     ends_at INTEGER NOT NULL,
     ended_at INTEGER
   ) STRICT;
   CREATE INDEX polls_open ON polls (ends_at) WHERE ended_at IS NULL;
   CREATE TABLE poll_answers (
     message_id INTEGER NOT NULL REFERENCES polls(message_id) ON DELETE CASCADE,
     position INTEGER NOT NULL,
     text TEXT NOT NULL,
     PRIMARY KEY (message_id, position)
   ) STRICT;
   CREATE TABLE poll_votes (
     message_id INTEGER NOT NULL,
     position INTEGER NOT NULL,
     member_id INTEGER NOT NULL,
     voted_at INTEGER NOT NULL,
     PRIMARY KEY (message_id, position, member_id),
     FOREIGN KEY (message_id, position) REFERENCES poll_answers (message_id, position) ON DELETE CASCADE
   ) STRICT;
   UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'poll.create')
   WHERE id = '${EVERYONE_ROLE}' AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'poll.create');`,
  // Watch together (native server only): its sessions live in memory; the
  // everyone role may start them unless a role or channel says not.
  `UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'watch.start')
   WHERE id = '${EVERYONE_ROLE}' AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'watch.start');`,
  // Nicknames (native server only): a person's name on this server.
  `CREATE TABLE nicknames (
     user_id INTEGER PRIMARY KEY,
     name TEXT NOT NULL,
     set_by INTEGER,
     set_at INTEGER
   ) STRICT;`,
  // Invite links (native server only), and which accounts used each.
  `CREATE TABLE invites (
     token TEXT PRIMARY KEY,
     creator INTEGER NOT NULL,
     channel_id TEXT,
     created_at INTEGER NOT NULL,
     expires_at INTEGER,
     max_uses INTEGER,
     uses INTEGER NOT NULL DEFAULT 0,
     revoked_at INTEGER
   ) STRICT;
   CREATE TABLE invite_uses (
     token TEXT NOT NULL REFERENCES invites(token) ON DELETE CASCADE,
     user_id INTEGER NOT NULL,
     PRIMARY KEY (token, user_id)
   ) STRICT;`,
  // Invites that no longer depend on what their maker may do: the maker left
  // while they could make them, or the panel made them.
  `ALTER TABLE invites ADD COLUMN kept INTEGER NOT NULL DEFAULT 0;`,
  // Short web links to invites (native server only).
  `CREATE TABLE invite_links (
     token TEXT NOT NULL REFERENCES invites(token) ON DELETE CASCADE,
     site TEXT NOT NULL,
     address TEXT NOT NULL,
     fingerprint TEXT NOT NULL,
     url TEXT NOT NULL,
     secret TEXT,
     ends INTEGER,
     asked_at INTEGER NOT NULL,
     PRIMARY KEY (token, site, address, fingerprint)
   ) STRICT;`,
  // Webhooks (native server only). Each is also a member of kind `webhook`
  // with the same id, from 2^52 up, which stays as the author of its messages
  // once it is deleted. `kind` is `user`, `webhook` or `bot`. `text_rekeys`
  // are channels owed a text epoch because of webhooks (`owed`), and when one
  // was last asked for because the newest had grown old (`asked_at`).
  `CREATE TABLE webhooks (
     id INTEGER PRIMARY KEY REFERENCES members(id),
     channel_id TEXT NOT NULL,
     name TEXT NOT NULL,
     avatar TEXT,
     token_hash TEXT NOT NULL,
     creator INTEGER NOT NULL,
     created_at INTEGER NOT NULL,
     last_used INTEGER,
     deleted_at INTEGER
   ) STRICT;
   CREATE INDEX webhooks_channel ON webhooks (channel_id) WHERE deleted_at IS NULL;
   ALTER TABLE members ADD COLUMN kind TEXT NOT NULL DEFAULT 'user';
   CREATE TABLE text_rekeys (
     channel_id TEXT NOT NULL PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
     owed INTEGER NOT NULL,
     asked_at INTEGER NOT NULL
   ) STRICT;`,
  // Bots (native server only). Each is also a member of kind `bot` with the
  // same id, from the same numbers as webhooks, which stays as the author of
  // its messages once it is deleted.
  `CREATE TABLE bots (
     id INTEGER PRIMARY KEY REFERENCES members(id),
     name TEXT NOT NULL,
     avatar TEXT,
     token_hash TEXT NOT NULL,
     creator INTEGER NOT NULL,
     token_by INTEGER NOT NULL,
     commands TEXT NOT NULL DEFAULT '[]',
     created_at INTEGER NOT NULL,
     deleted_at INTEGER
   ) STRICT;
   ALTER TABLE messages ADD COLUMN command TEXT;
   UPDATE roles SET permissions = json_insert(permissions, '$[#]', 'command.use')
   WHERE id = '${EVERYONE_ROLE}' AND NOT EXISTS (SELECT 1 FROM json_each(roles.permissions) WHERE value = 'command.use');`,
];

/** How much of a replied-to message's text travels with the reply. */
const REPLY_PREVIEW = 160;

const ID_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

export function randomId(length: number): string {
  const bytes = randomBytes(length);
  let out = "";
  for (let index = 0; index < length; index += 1) out += ID_ALPHABET[bytes[index] % ID_ALPHABET.length];
  return out;
}

const hashKey = (key: string) => createHash("sha256").update(key.trim()).digest("hex");

type Row = Record<string, unknown>;

const parseSealed = (value: unknown): Sealed | null => (typeof value === "string" && value ? JSON.parse(value) as Sealed : null);

function toFile(row: Row): ChannelFile {
  return {
    id: String(row.id),
    channelId: String(row.channel_id),
    name: String(row.name),
    meta: parseSealed(row.meta),
    size: Number(row.size),
    uploader: { id: Number(row.uploader_id), username: String(row.uploader_name) },
    createdAt: Number(row.created_at),
  };
}

const nullableNumber = (value: unknown): number | null => (value === null || value === undefined ? null : Number(value));

function toChannel(row: Row): Channel | Thread {
  const kind: ChannelKind = row.kind === "text" ? "text" : row.kind === "thread" ? "thread" : "voice";
  const base: ChannelBase = {
    id: String(row.id),
    name: String(row.name),
    kind,
    topic: String(row.topic),
    position: Number(row.position),
    parentId: row.parent_id === null ? null : String(row.parent_id),
    codec: "opus",
    bitrate: Number(row.bitrate),
    screenshare: Boolean(row.screenshare),
    isDefault: Boolean(row.is_default),
    // A thread follows its parent's slow mode.
    slowmode: Number(kind === "thread" ? row.parent_slowmode ?? 0 : row.slowmode),
  };
  if (kind !== "thread") {
    return {
      ...base,
      kind,
      categoryId: row.category_id === null || row.category_id === undefined ? null : String(row.category_id),
      description: String(row.description ?? ""),
      userLimit: Number(row.user_limit ?? 0),
    };
  }
  return {
    ...base,
    kind: "thread",
    parentId: String(row.parent_id),
    originId: nullableNumber(row.origin_id),
    creatorId: nullableNumber(row.creator_id),
    archived: Boolean(row.archived),
    locked: Boolean(row.locked),
    count: Number(row.message_count ?? 0),
    lastAt: nullableNumber(row.last_at),
    createdAt: Number(row.created_at),
  };
}

/** Channels with what a thread also shows: its parent's slow mode, how many messages, the last one's time. */
const CHANNEL_SELECT = `SELECT c.*, p.slowmode AS parent_slowmode,
  CASE WHEN c.kind = 'thread' THEN (SELECT COUNT(*) FROM messages m WHERE m.channel_id = c.id AND m.deleted_at IS NULL) END AS message_count,
  CASE WHEN c.kind = 'thread' THEN (SELECT MAX(m.created_at) FROM messages m WHERE m.channel_id = c.id AND m.deleted_at IS NULL) END AS last_at
  FROM channels c LEFT JOIN channels p ON p.id = c.parent_id`;

function toRole(row: Row): Role {
  return {
    id: String(row.id),
    name: String(row.name),
    colour: row.colour === null || row.colour === undefined ? null : String(row.colour),
    position: Number(row.position),
    // Names from before roles read as they are called now.
    permissions: [...new Set((JSON.parse(String(row.permissions)) as string[]).map((key) => LEGACY_KEYS[key] ?? key))],
    mentionable: Boolean(row.mentionable),
    hoist: Boolean(row.hoist),
  };
}

function toOverride(row: Row): Override {
  return { channelId: String(row.channel_id), target: String(row.target), allow: JSON.parse(String(row.allow)) as string[], deny: JSON.parse(String(row.deny)) as string[] };
}

function toMember(row: Row): Member {
  return {
    id: Number(row.id),
    username: String(row.username),
    avatar: row.avatar === null ? null : String(row.avatar),
    firstSeen: Number(row.first_seen),
    lastSeen: Number(row.last_seen),
    serverMuted: Boolean(row.server_muted),
    admin: Boolean(row.admin),
    timeoutUntil: nullableNumber(row.timeout_until),
  };
}

const toKnown = (row: Row): KnownMember => ({ userId: Number(row.id), name: String(row.username), lastSeen: nullableNumber(row.left_at) });

function toMessage(row: Row): Message {
  const deleted = row.deleted_at !== null;
  return {
    id: Number(row.id),
    channelId: String(row.channel_id),
    author: { id: Number(row.author_id), username: String(row.username), avatar: row.avatar === null ? null : String(row.avatar) },
    body: deleted ? "" : String(row.body),
    sealed: deleted ? null : parseSealed(row.sealed),
    createdAt: Number(row.created_at),
    editedAt: row.edited_at === null ? null : Number(row.edited_at),
    deleted,
    attachments: [],
    replyTo: row.reply_to === null || row.reply_to === undefined ? null : { id: Number(row.reply_to), author: { id: 0, username: "" }, body: "", sealed: null, deleted: true, attachments: 0 },
    reactions: [],
    mentions: deleted || typeof row.mentions !== "string" ? null : JSON.parse(row.mentions) as Mentions,
    pinnedAt: nullableNumber(row.pinned_at),
    pinnedBy: nullableNumber(row.pinned_by),
    thread: null,
  };
}

function toAttachment(row: Row): Attachment {
  return { id: String(row.id), kind: String(row.kind) as Attachment["kind"], type: String(row.type), name: String(row.name), size: Number(row.size) };
}

const MEMBER_SELECT = `SELECT m.*, EXISTS (
  SELECT 1 FROM member_roles r WHERE r.member_id = m.id AND r.role_id = 'admin'
) AS admin FROM members m`;
const MESSAGE_SELECT = `SELECT g.*, m.username, m.avatar FROM messages g JOIN members m ON m.id = g.author_id`;

/** Which page of history: the latest, or before, after or around a message id. */
export type HistoryCursor = { before?: number; after?: number; around?: number };

export class Store {
  private readonly db: DatabaseSync;
  /**
   * Goes up whenever roles, who holds them, channel overrides or channels
   * change, so the hub knows its permission snapshot is stale.
   */
  rev = 0;

  /** `path` is a file, or ":memory:" in tests. */
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    // secure_delete overwrites deleted rows (messages, keys, secrets) with zeros
    // instead of leaving them in free pages of the file.
    this.db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;");
    this.migrate();
    this.seed();
    this.normalizeRoles();
  }

  close(): void {
    this.db.close();
  }

  private all(sql: string, ...values: SQLInputValue[]): Row[] {
    return this.db.prepare(sql).all(...values) as Row[];
  }

  private one(sql: string, ...values: SQLInputValue[]): Row | undefined {
    return this.db.prepare(sql).get(...values) as Row | undefined;
  }

  private run(sql: string, ...values: SQLInputValue[]) {
    return this.db.prepare(sql).run(...values);
  }

  private transaction<T>(work: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  private migrate(): void {
    const version = Number(this.one("PRAGMA user_version")?.user_version ?? 0);
    for (let step = version; step < SCHEMA.length; step += 1) {
      this.transaction(() => {
        this.db.exec(SCHEMA[step]);
        this.db.exec(`PRAGMA user_version = ${step + 1}`);
      });
    }
  }

  private seed(): void {
    if (!this.one("SELECT value FROM settings WHERE key = 'serverId'")) {
      // What Invid.au addresses a voice pass to. Never changes.
      this.run("INSERT INTO settings (key, value) VALUES ('serverId', ?)", `srv_${randomId(24)}`);
      this.createChannel({ name: "Lobby", topic: "Everyone lands here." });
      this.createChannel({ name: "Gaming" });
    }
  }

  // Settings

  get serverId(): string {
    return String(this.one("SELECT value FROM settings WHERE key = 'serverId'")!.value);
  }

  setting(key: SettingKey): string {
    const row = this.one("SELECT value FROM settings WHERE key = ?", key);
    return row ? String(row.value) : DEFAULT_SETTINGS[key];
  }

  /** A value the server makes for itself once: API secrets, the setup code. */
  secret(key: string, make: () => string): string {
    const name = `secret.${key}`;
    const row = this.one("SELECT value FROM settings WHERE key = ?", name);
    if (row) return String(row.value);
    const value = make();
    this.run("INSERT INTO settings (key, value) VALUES (?, ?)", name, value);
    return value;
  }

  /** A secret if it is stored, without making one. */
  peekSecret(key: string): string | undefined {
    const row = this.one("SELECT value FROM settings WHERE key = ?", `secret.${key}`);
    return row ? String(row.value) : undefined;
  }

  /** A PRAGMA's current value, for checks. */
  pragma(name: "secure_delete" | "foreign_keys"): number {
    return Number(Object.values(this.one(`PRAGMA ${name}`) ?? {})[0]);
  }

  clearSecret(key: string): void {
    this.run("DELETE FROM settings WHERE key = ?", `secret.${key}`);
  }

  setSetting(key: SettingKey, value: string): void {
    this.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", key, value);
  }

  // Channels

  /** The channels in the sidebar, in order; threads are not among them. */
  channels(): Channel[] {
    return this.all(`${CHANNEL_SELECT} WHERE c.kind != 'thread' ORDER BY c.position, c.created_at`).map(toChannel) as Channel[];
  }

  /** A channel or a thread. */
  channel(id: string): Channel | Thread | undefined {
    const row = this.one(`${CHANNEL_SELECT} WHERE c.id = ?`, id);
    return row && toChannel(row);
  }

  /** Every channel id with its parent, for threads. */
  threadParents(): Map<string, string> {
    return new Map(this.all("SELECT id, parent_id FROM channels WHERE kind = 'thread'").map((row) => [String(row.id), String(row.parent_id)]));
  }

  // Threads

  /** A channel's threads, most recently active first; `archived` picks archived or open ones. */
  threads(parentId: string, archived?: boolean): Thread[] {
    const rows = archived === undefined
      ? this.all(`${CHANNEL_SELECT} WHERE c.kind = 'thread' AND c.parent_id = ? ORDER BY COALESCE(c.active_at, c.created_at) DESC`, parentId)
      : this.all(`${CHANNEL_SELECT} WHERE c.kind = 'thread' AND c.parent_id = ? AND c.archived = ? ORDER BY COALESCE(c.active_at, c.created_at) DESC`, parentId, archived ? 1 : 0);
    return rows.map(toChannel) as Thread[];
  }

  /** The thread started from a message, if any. */
  threadFrom(messageId: number): Thread | undefined {
    const row = this.one(`${CHANNEL_SELECT} WHERE c.kind = 'thread' AND c.origin_id = ?`, messageId);
    return row ? toChannel(row) as Thread : undefined;
  }

  createThread(input: { parentId: string; name: string; originId: number | null; creatorId: number }): Thread {
    const id = `th_${randomId(12)}`;
    const now = Date.now();
    this.run(
      `INSERT INTO channels (id, name, kind, topic, position, parent_id, bitrate, screenshare, is_default, created_at, origin_id, creator_id, active_at)
       VALUES (?, ?, 'thread', '', 0, ?, ?, 0, 0, ?, ?, ?, ?)`,
      id, input.name, input.parentId, BITRATES.default, now, input.originId, input.creatorId, now,
    );
    this.rev += 1;
    return this.channel(id) as Thread;
  }

  updateThread(id: string, change: { name?: string; archived?: boolean; locked?: boolean }): Thread | undefined {
    const current = this.channel(id);
    if (!current || current.kind !== "thread") return undefined;
    const thread = current as Thread;
    this.run(
      "UPDATE channels SET name = ?, archived = ?, locked = ?, active_at = CASE WHEN ? THEN ? ELSE active_at END WHERE id = ?",
      change.name ?? thread.name, (change.archived ?? thread.archived) ? 1 : 0, (change.locked ?? thread.locked) ? 1 : 0,
      // Unarchiving restarts the idle clock.
      change.archived === false && thread.archived ? 1 : 0, Date.now(), id,
    );
    return this.channel(id) as Thread;
  }

  /** A message was posted in a thread: it is active now. */
  touchThread(id: string): void {
    this.run("UPDATE channels SET active_at = ? WHERE id = ? AND kind = 'thread'", Date.now(), id);
  }

  /** Archives open threads with no activity since `before`; returns their ids. */
  archiveIdleThreads(before: number): string[] {
    return this.all("UPDATE channels SET archived = 1 WHERE kind = 'thread' AND archived = 0 AND COALESCE(active_at, created_at) < ? RETURNING id", before)
      .map((row) => String(row.id));
  }

  createChannel(input: {
    name: string; kind?: ChannelKind; topic?: string; bitrate?: number; screenshare?: boolean;
    categoryId?: string | null; description?: string; userLimit?: number;
  }): Channel {
    const id = `ch_${randomId(12)}`;
    const kind = input.kind ?? "voice";
    // People land in the default channel, so only a voice channel can be it.
    const hasDefault = Boolean(this.one("SELECT 1 FROM channels WHERE is_default = 1"));
    const position = Number(this.one("SELECT COALESCE(MAX(position), -1) + 1 AS p FROM channels WHERE kind != 'thread'")!.p);
    this.run(
      `INSERT INTO channels (id, name, kind, topic, position, bitrate, screenshare, is_default, created_at, category_id, description, user_limit)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id, input.name, kind, input.topic ?? "", position, input.bitrate ?? BITRATES.default, input.screenshare === false ? 0 : 1, !hasDefault && kind === "voice" ? 1 : 0, Date.now(),
      input.categoryId ?? null, input.description ?? "", input.userLimit ?? 0,
    );
    this.rev += 1;
    return this.channel(id) as Channel;
  }

  updateChannel(id: string, change: Partial<Pick<Channel, "name" | "topic" | "bitrate" | "screenshare" | "isDefault" | "slowmode" | "categoryId" | "description" | "userLimit">>): Channel | undefined {
    const current = this.channel(id);
    if (!current || current.kind === "thread") return undefined;
    const next = { ...(current as Channel), ...change };
    this.transaction(() => {
      if (change.isDefault) this.run("UPDATE channels SET is_default = 0");
      this.run(
        "UPDATE channels SET name = ?, topic = ?, bitrate = ?, screenshare = ?, is_default = ?, slowmode = ?, category_id = ?, description = ?, user_limit = ? WHERE id = ?",
        next.name, next.topic, next.bitrate, next.screenshare ? 1 : 0, change.isDefault ? 1 : current.isDefault ? 1 : 0, next.slowmode,
        next.categoryId, next.description, next.userLimit, id,
      );
    });
    this.rev += 1;
    return this.channel(id) as Channel;
  }

  /** Deletes a channel (or thread) with its text and threads. The default channel stays. */
  deleteChannel(id: string): boolean {
    const gone = this.run("DELETE FROM channels WHERE id = ? AND is_default = 0", id).changes > 0;
    this.rev += 1;
    return gone;
  }

  // Categories

  categories(): Category[] {
    return this.all("SELECT id, name, icon, position, image_file, image_version FROM categories ORDER BY position, created_at").map((row) => ({
      id: String(row.id),
      name: String(row.name),
      icon: String(row.icon),
      position: Number(row.position),
      image: row.image_file === null ? null : `/api/category-icons/${String(row.id)}?v=${Number(row.image_version)}`,
    }));
  }

  category(id: string): Category | undefined {
    return this.categories().find((category) => category.id === id);
  }

  createCategory(input: { name: string; icon: string }): Category {
    const id = `ca_${randomId(12)}`;
    const position = Number(this.one("SELECT COALESCE(MAX(position), -1) + 1 AS p FROM categories")!.p);
    this.run("INSERT INTO categories (id, name, icon, position, created_at) VALUES (?, ?, ?, ?, ?)", id, input.name, input.icon, position, Date.now());
    return this.category(id)!;
  }

  updateCategory(id: string, change: { name?: string; icon?: string }): Category | undefined {
    const current = this.category(id);
    if (!current) return undefined;
    this.run("UPDATE categories SET name = ?, icon = ? WHERE id = ?", change.name ?? current.name, change.icon ?? current.icon, id);
    return this.category(id);
  }

  categoryImage(id: string): StoredImage | undefined {
    const row = this.one("SELECT image_file, image_type, image_size FROM categories WHERE id = ? AND image_file IS NOT NULL", id);
    return row && { file: String(row.image_file), type: String(row.image_type), size: Number(row.image_size) };
  }

  /** Sets or (with null) clears a category's icon. Returns the one it replaced, whose file the caller removes. */
  setCategoryImage(id: string, image: StoredImage | null): StoredImage | undefined {
    const previous = this.categoryImage(id);
    this.run(
      "UPDATE categories SET image_file = ?, image_type = ?, image_size = ?, image_version = image_version + ? WHERE id = ?",
      image?.file ?? null, image?.type ?? null, image?.size ?? 0, image ? 1 : 0, id,
    );
    return previous;
  }

  /** Deletes a category; its channels stay, with no category. */
  deleteCategory(id: string): boolean {
    const gone = this.run("DELETE FROM categories WHERE id = ?", id).changes > 0;
    this.rev += 1;
    return gone;
  }

  // Channel files

  files(channelId: string): ChannelFile[] {
    return this.all("SELECT * FROM files WHERE channel_id = ? ORDER BY created_at DESC, id", channelId).map(toFile);
  }

  file(id: string): ChannelFile | undefined {
    const row = this.one("SELECT * FROM files WHERE id = ?", id);
    return row ? toFile(row) : undefined;
  }

  /** Bytes held across every channel. */
  /** Bytes held on disk: channel files, chat attachments, emoji and category icons. */
  filesSize(): number {
    return Number(this.one(`SELECT (SELECT COALESCE(SUM(size), 0) FROM files)
      + (SELECT COALESCE(SUM(size), 0) FROM attachments)
      + (SELECT COALESCE(SUM(size), 0) FROM emojis)
      + (SELECT COALESCE(SUM(image_size), 0) FROM categories) AS total`)?.total ?? 0);
  }

  // Chat attachments

  addAttachment(attachment: Attachment, channelId: string, uploaderId: number): void {
    this.run(
      "INSERT INTO attachments (id, channel_id, message_id, uploader_id, kind, type, name, size, created_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)",
      attachment.id, channelId, uploaderId, attachment.kind, attachment.type, attachment.name, attachment.size, Date.now(),
    );
  }

  attachment(id: string): (Attachment & { channelId: string; messageId: number | null; uploaderId: number }) | undefined {
    const row = this.one("SELECT * FROM attachments WHERE id = ?", id);
    return row && {
      ...toAttachment(row),
      channelId: String(row.channel_id),
      messageId: row.message_id === null ? null : Number(row.message_id),
      uploaderId: Number(row.uploader_id),
    };
  }

  /** Attachments of a channel, or ones never sent and older than `before`, for clearing away. */
  attachmentIds(where: { channelId: string } | { messageId: number } | { unsentBefore: number }): string[] {
    const rows = "channelId" in where
      ? this.all("SELECT id FROM attachments WHERE channel_id = ?", where.channelId)
      : "messageId" in where
        ? this.all("SELECT id FROM attachments WHERE message_id = ?", where.messageId)
        : this.all("SELECT id FROM attachments WHERE message_id IS NULL AND created_at < ?", where.unsentBefore);
    return rows.map((row) => String(row.id));
  }

  deleteAttachment(id: string): void {
    this.run("DELETE FROM attachments WHERE id = ?", id);
  }

  /** Fills in what a message row leaves out: attachments, reactions and what it replies to. */
  private withAttachments(messages: Message[]): Message[] {
    const ids = messages.filter((message) => !message.deleted).map((message) => message.id);
    if (ids.length > 0) {
      const marks = ids.map(() => "?").join(",");
      const rows = this.all(`SELECT * FROM attachments WHERE message_id IN (${marks}) ORDER BY position, created_at, id`, ...ids);
      for (const message of messages) message.attachments = rows.filter((row) => Number(row.message_id) === message.id).map(toAttachment);
      const given = this.all(`SELECT * FROM reactions WHERE message_id IN (${marks}) ORDER BY rowid`, ...ids);
      for (const message of messages) {
        const reactions = new Map<string, number[]>();
        for (const row of given) {
          if (Number(row.message_id) !== message.id) continue;
          const emoji = String(row.emoji);
          reactions.set(emoji, [...(reactions.get(emoji) ?? []), Number(row.user_id)]);
        }
        message.reactions = [...reactions].map(([emoji, userIds]) => ({ emoji, userIds }));
      }
    }
    if (messages.length > 0) {
      const marks = messages.map(() => "?").join(",");
      const threads = this.all(`${CHANNEL_SELECT} WHERE c.kind = 'thread' AND c.origin_id IN (${marks})`, ...messages.map((message) => message.id)).map(toChannel) as Thread[];
      for (const thread of threads) {
        const origin = messages.find((message) => message.id === thread.originId);
        if (origin) origin.thread = { id: thread.id, name: thread.name, count: thread.count, lastAt: thread.lastAt };
      }
    }
    const replied = [...new Set(messages.flatMap((message) => (message.replyTo && !message.deleted ? [message.replyTo.id] : [])))];
    if (replied.length > 0) {
      const marks = replied.map(() => "?").join(",");
      const rows = new Map(this.all(`${MESSAGE_SELECT} WHERE g.id IN (${marks})`, ...replied).map((row) => [Number(row.id), row]));
      const counts = new Map(this.all(`SELECT message_id, COUNT(*) AS count FROM attachments WHERE message_id IN (${marks}) GROUP BY message_id`, ...replied)
        .map((row) => [Number(row.message_id), Number(row.count)]));
      for (const message of messages) {
        if (!message.replyTo) continue;
        if (message.deleted) {
          message.replyTo = null;
          continue;
        }
        const row = rows.get(message.replyTo.id);
        if (!row) continue;
        const deleted = row.deleted_at !== null;
        message.replyTo = {
          id: message.replyTo.id,
          author: { id: Number(row.author_id), username: String(row.username) },
          body: deleted ? "" : Array.from(String(row.body).toWellFormed()).slice(0, REPLY_PREVIEW).join(""),
          sealed: deleted ? null : parseSealed(row.sealed),
          deleted,
          attachments: deleted ? 0 : counts.get(message.replyTo.id) ?? 0,
        };
      }
    }
    return messages;
  }

  /** Adds or takes back `userId`'s `emoji` on a message. Returns false when a new emoji would pass `distinctMax`. */
  react(messageId: number, userId: number, emoji: string, on: boolean, distinctMax: number): boolean {
    if (!on) {
      this.run("DELETE FROM reactions WHERE message_id = ? AND user_id = ? AND emoji = ?", messageId, userId, emoji);
      return true;
    }
    const known = this.one("SELECT 1 AS found FROM reactions WHERE message_id = ? AND emoji = ? LIMIT 1", messageId, emoji);
    const distinct = Number(this.one("SELECT COUNT(DISTINCT emoji) AS count FROM reactions WHERE message_id = ?", messageId)?.count ?? 0);
    if (!known && distinct >= distinctMax) return false;
    this.run("INSERT OR IGNORE INTO reactions (message_id, user_id, emoji, created_at) VALUES (?, ?, ?, ?)", messageId, userId, emoji, Date.now());
    return true;
  }

  // Emoji

  emojis(): Emoji[] {
    return this.all("SELECT * FROM emojis ORDER BY name").map((row) => ({ id: String(row.id), name: String(row.name), type: String(row.type), size: Number(row.size) }));
  }

  emoji(id: string): Emoji | undefined {
    return this.emojis().find((emoji) => emoji.id === id);
  }

  addEmoji(emoji: Emoji): void {
    this.run("INSERT INTO emojis (id, name, type, size, created_at) VALUES (?, ?, ?, ?, ?)", emoji.id, emoji.name, emoji.type, emoji.size, Date.now());
  }

  deleteEmoji(id: string): void {
    this.run("DELETE FROM emojis WHERE id = ?", id);
  }

  addFile(file: ChannelFile): void {
    this.run(
      "INSERT INTO files (id, channel_id, name, meta, size, uploader_id, uploader_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
      file.id, file.channelId, file.name, file.meta ? JSON.stringify(file.meta) : null, file.size, file.uploader.id, file.uploader.username, file.createdAt,
    );
  }

  deleteFile(id: string): void {
    this.run("DELETE FROM files WHERE id = ?", id);
  }

  /** `ids` in their new order; channels left out keep their place after them. */
  reorderChannels(ids: string[]): void {
    const known = this.channels().map((channel) => channel.id);
    const order = [...ids.filter((id) => known.includes(id)), ...known.filter((id) => !ids.includes(id))];
    this.transaction(() => {
      order.forEach((id, position) => this.run("UPDATE channels SET position = ? WHERE id = ?", position, id));
    });
    this.rev += 1;
  }

  // Members

  /** Records a sign-in, keeping the name and picture Invid.au vouched for. */
  touchMember(id: number, username: string, avatar: string | null): Member {
    const now = Date.now();
    this.run(
      `INSERT INTO members (id, username, avatar, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET username = excluded.username, avatar = excluded.avatar, last_seen = excluded.last_seen,
         left_server_at = NULL`,
      id, username, avatar, now, now,
    );
    return this.member(id)!;
  }

  member(id: number): Member | undefined {
    const row = this.one(`${MEMBER_SELECT} WHERE m.id = ?`, id);
    return row && toMember(row);
  }

  members(): Member[] {
    return this.all(`${MEMBER_SELECT} ORDER BY m.last_seen DESC`).map(toMember);
  }

  /** A page of the people the server knows, banned ones and those who left the server out, by id after `after`. */
  knownMembers(after: number, limit: number): KnownMember[] {
    return this.all(
      `SELECT id, username, left_at FROM members
       WHERE id > ? AND left_server_at IS NULL AND id NOT IN (SELECT member_id FROM bans) ORDER BY id LIMIT ?`,
      after, limit,
    ).map(toKnown);
  }

  /** One known person; undefined once they have left the server. */
  knownMember(id: number): KnownMember | undefined {
    const row = this.one("SELECT id, username, left_at FROM members WHERE id = ? AND left_server_at IS NULL", id);
    return row && toKnown(row);
  }

  /** member.leave: out of member.list until they connect again. */
  markLeftServer(id: number): void {
    this.run("UPDATE members SET left_server_at = ?, left_at = ? WHERE id = ?", Date.now(), Date.now(), id);
  }

  /**
   * People last seen before `before` (ms) who are still members: not banned
   * and not already left. Last seen is when their last connection closed, or
   * their last sign-in for people known before that was kept. The hub leaves
   * out anyone connected now.
   */
  inactiveMembers(before: number): number[] {
    return this.all(
      `SELECT id FROM members
       WHERE left_server_at IS NULL AND COALESCE(left_at, last_seen) < ? AND id NOT IN (SELECT member_id FROM bans)
       ORDER BY id`,
      before,
    ).map((row) => Number(row.id));
  }

  /** Everyone who left the server (member.leave, or removed as inactive) and has not connected since. */
  leftServerIds(): Set<number> {
    return new Set(this.all("SELECT id FROM members WHERE left_server_at IS NOT NULL").map((row) => Number(row.id)));
  }

  /** Whether someone left the server and has not connected since. */
  hasLeftServer(id: number): boolean {
    return Boolean(this.one("SELECT 1 AS yes FROM members WHERE id = ? AND left_server_at IS NOT NULL", id));
  }

  /** Records that someone's last connection closed. */
  markLeft(id: number): void {
    this.run("UPDATE members SET left_at = ? WHERE id = ?", Date.now(), id);
  }

  setServerMuted(id: number, muted: boolean): void {
    this.run("UPDATE members SET server_muted = ? WHERE id = ?", muted ? 1 : 0, id);
  }

  /** Times someone out of text until `until` (ms), or lifts it with null. */
  setTimeoutUntil(id: number, until: number | null): void {
    this.run("UPDATE members SET timeout_until = ? WHERE id = ?", until, id);
  }

  // Roles

  /** Every role, bottom (everyone) to top (Admin). */
  roles(): Role[] {
    return this.all("SELECT * FROM roles ORDER BY position, id").map(toRole);
  }

  role(id: string): Role | undefined {
    const row = this.one("SELECT * FROM roles WHERE id = ?", id);
    return row && toRole(row);
  }

  /** The server permissions of a member: everyone's and their roles'. "*" is everything. */
  permissions(memberId: number): string[] {
    const rows = this.all(
      "SELECT r.* FROM roles r WHERE r.id = ? OR r.id IN (SELECT role_id FROM member_roles WHERE member_id = ?)",
      EVERYONE_ROLE, memberId,
    );
    const all = new Set(rows.map(toRole).flatMap((role) => role.permissions));
    return all.has("*") ? ["*"] : [...all];
  }

  /** Keeps everyone at 0, the other roles at 1, 2, … in their order, and Admin at the top. */
  private normalizeRoles(): void {
    const middle = this.all("SELECT id FROM roles WHERE id NOT IN (?, ?) ORDER BY position, id", EVERYONE_ROLE, ADMIN_ROLE).map((row) => String(row.id));
    this.transaction(() => {
      this.run("UPDATE roles SET position = 0 WHERE id = ?", EVERYONE_ROLE);
      middle.forEach((id, index) => this.run("UPDATE roles SET position = ? WHERE id = ?", index + 1, id));
      this.run("UPDATE roles SET position = ? WHERE id = ?", middle.length + 1, ADMIN_ROLE);
    });
    this.rev += 1;
  }

  /** A new role at the bottom, just above everyone. */
  createRole(input: Omit<Role, "id" | "position">): Role {
    const id = `role_${randomId(10)}`;
    this.run(
      "INSERT INTO roles (id, name, permissions, colour, position, mentionable, hoist) VALUES (?, ?, ?, ?, 0, ?, ?)",
      id, input.name, JSON.stringify(input.permissions), input.colour, input.mentionable ? 1 : 0, input.hoist ? 1 : 0,
    );
    this.normalizeRoles();
    return this.role(id)!;
  }

  updateRole(id: string, change: Partial<Omit<Role, "id" | "position">>): Role | undefined {
    const current = this.role(id);
    if (!current) return undefined;
    const next = { ...current, ...change };
    this.run(
      "UPDATE roles SET name = ?, permissions = ?, colour = ?, mentionable = ?, hoist = ? WHERE id = ?",
      next.name, JSON.stringify(next.permissions), next.colour, next.mentionable ? 1 : 0, next.hoist ? 1 : 0, id,
    );
    this.rev += 1;
    return this.role(id);
  }

  /** Deletes a role, who held it, and its channel overrides. */
  deleteRole(id: string): void {
    this.transaction(() => {
      this.run("DELETE FROM channel_overrides WHERE target = ?", id);
      this.run("DELETE FROM roles WHERE id = ?", id);
    });
    this.normalizeRoles();
  }

  /** `ids` bottom to top; everyone stays at the bottom and Admin at the top. */
  reorderRoles(ids: string[]): void {
    this.transaction(() => {
      ids.forEach((id, index) => this.run("UPDATE roles SET position = ? WHERE id = ? AND id NOT IN (?, ?)", index + 1, id, EVERYONE_ROLE, ADMIN_ROLE));
    });
    this.normalizeRoles();
  }

  /** Who holds which roles. */
  memberRoleMap(): Map<number, string[]> {
    const map = new Map<number, string[]>();
    for (const row of this.all("SELECT member_id, role_id FROM member_roles")) {
      const id = Number(row.member_id);
      map.set(id, [...(map.get(id) ?? []), String(row.role_id)]);
    }
    return map;
  }

  memberRoles(memberId: number): string[] {
    return this.all("SELECT role_id FROM member_roles WHERE member_id = ?", memberId).map((row) => String(row.role_id));
  }

  /** Gives someone exactly `roleIds`. */
  setMemberRoles(memberId: number, roleIds: string[], grantedBy: string): void {
    this.transaction(() => {
      this.run(`DELETE FROM member_roles WHERE member_id = ? AND role_id NOT IN (${roleIds.map(() => "?").join(",") || "''"})`, memberId, ...roleIds);
      for (const roleId of roleIds) {
        this.run("INSERT OR IGNORE INTO member_roles (member_id, role_id, granted_at, granted_by) VALUES (?, ?, ?, ?)", memberId, roleId, Date.now(), grantedBy);
      }
    });
    this.rev += 1;
  }

  grantRole(memberId: number, roleId: string, grantedBy: string): void {
    this.run(
      "INSERT OR IGNORE INTO member_roles (member_id, role_id, granted_at, granted_by) VALUES (?, ?, ?, ?)",
      memberId, roleId, Date.now(), grantedBy,
    );
    this.rev += 1;
  }

  revokeRole(memberId: number, roleId: string): void {
    this.run("DELETE FROM member_roles WHERE member_id = ? AND role_id = ?", memberId, roleId);
    this.rev += 1;
  }

  // Channel permission overrides

  overrides(channelId?: string): Override[] {
    return (channelId === undefined
      ? this.all("SELECT * FROM channel_overrides ORDER BY channel_id, target")
      : this.all("SELECT * FROM channel_overrides WHERE channel_id = ? ORDER BY target", channelId)).map(toOverride);
  }

  /** Sets a channel's override for `target`; both lists empty removes it. */
  setOverride(channelId: string, target: string, allow: string[], deny: string[]): void {
    if (allow.length === 0 && deny.length === 0) {
      this.run("DELETE FROM channel_overrides WHERE channel_id = ? AND target = ?", channelId, target);
    } else {
      this.run(
        `INSERT INTO channel_overrides (channel_id, target, allow, deny) VALUES (?, ?, ?, ?)
         ON CONFLICT (channel_id, target) DO UPDATE SET allow = excluded.allow, deny = excluded.deny`,
        channelId, target, JSON.stringify(allow), JSON.stringify(deny),
      );
    }
    this.rev += 1;
  }

  // Privilege keys

  /** Makes a key that grants admin once. The key itself is only returned here. */
  createPrivilegeKey(label: string): { id: string; key: string } {
    const id = `key_${randomId(8)}`;
    const key = [5, 5, 5, 5].map((length) => randomId(length)).join("-");
    this.run(
      "INSERT INTO privilege_keys (id, key_hash, role_id, label, created_at) VALUES (?, ?, 'admin', ?, ?)",
      id, hashKey(key), label, Date.now(),
    );
    return { id, key };
  }

  privilegeKeys(): PrivilegeKey[] {
    return this.all("SELECT * FROM privilege_keys ORDER BY created_at DESC").map((row) => ({
      id: String(row.id),
      label: String(row.label),
      createdAt: Number(row.created_at),
      usedBy: row.used_by === null ? null : String(row.used_by),
      usedAt: row.used_at === null ? null : Number(row.used_at),
    }));
  }

  revokePrivilegeKey(id: string): boolean {
    return this.run("DELETE FROM privilege_keys WHERE id = ? AND used_at IS NULL", id).changes > 0;
  }

  /** Spends an unused key for `member`. False when it is unknown or spent. */
  redeemPrivilegeKey(key: string, member: Member): boolean {
    return this.transaction(() => {
      const used = this.run(
        "UPDATE privilege_keys SET used_by = ?, used_at = ? WHERE key_hash = ? AND used_at IS NULL",
        member.username, Date.now(), hashKey(key),
      );
      if (used.changes === 0) return false;
      this.grantRole(member.id, ADMIN_ROLE, "privilege key");
      // The first-start key was kept readable for the panel; once any key is spent it goes.
      this.clearSecret("initialPrivilegeKey");
      return true;
    });
  }

  // Bans

  ban(memberId: number, username: string, reason: string, bannedBy: string): void {
    this.run(
      `INSERT INTO bans (member_id, username, reason, banned_by, created_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (member_id) DO UPDATE SET reason = excluded.reason, banned_by = excluded.banned_by`,
      memberId, username, reason, bannedBy, Date.now(),
    );
    this.rev += 1;
  }

  unban(memberId: number): boolean {
    const gone = this.run("DELETE FROM bans WHERE member_id = ?", memberId).changes > 0;
    this.rev += 1;
    return gone;
  }

  banFor(memberId: number): Ban | undefined {
    return this.bans().find((ban) => ban.memberId === memberId);
  }

  bans(): Ban[] {
    return this.all("SELECT * FROM bans ORDER BY created_at DESC").map((row) => ({
      memberId: Number(row.member_id),
      username: String(row.username),
      reason: String(row.reason),
      bannedBy: String(row.banned_by),
      createdAt: Number(row.created_at),
    }));
  }

  // Text

  /**
   * Stores a message with the unsent attachments `attachmentIds`, together.
   * New messages are sealed with an empty `body`; a plain body is only for
   * tests and rows from before encryption.
   */
  addMessage(channelId: string, authorId: number, body: string | Sealed, attachmentIds: string[] = [], replyTo: number | null = null, mentions: Mentions | null = null): Message {
    let id = 0;
    const sealed = typeof body === "string" ? null : JSON.stringify(body);
    this.transaction(() => {
      const { lastInsertRowid } = this.run(
        "INSERT INTO messages (channel_id, author_id, body, sealed, created_at, reply_to, mentions) VALUES (?, ?, ?, ?, ?, ?, ?)",
        channelId, authorId, typeof body === "string" ? body : "", sealed, Date.now(), replyTo, mentions ? JSON.stringify(mentions) : null,
      );
      id = Number(lastInsertRowid);
      attachmentIds.forEach((attachment, position) => {
        this.run("UPDATE attachments SET message_id = ?, position = ? WHERE id = ? AND message_id IS NULL", id, position, attachment);
      });
    });
    return this.message(id)!;
  }

  message(id: number): Message | undefined {
    const row = this.one(`${MESSAGE_SELECT} WHERE g.id = ?`, id);
    return row && this.withAttachments([toMessage(row)])[0];
  }

  /**
   * A page of history, oldest first: the latest `limit` messages, or those
   * before or after a message id, or around one (up to half before it, the
   * rest from it on). `hasBefore` and `hasAfter` say whether there is more
   * either side of the page. A number is `before`, as older callers pass it.
   */
  history(channelId: string, cursor: HistoryCursor | number | null, limit: number): { messages: Message[]; hasBefore: boolean; hasAfter: boolean; hasMore: boolean } {
    const at: HistoryCursor = typeof cursor === "number" ? { before: cursor } : cursor ?? {};
    const older = (below: number, count: number) => count <= 0 ? [] : this.all(`${MESSAGE_SELECT} WHERE g.channel_id = ? AND g.id < ? ORDER BY g.id DESC LIMIT ?`, channelId, below, count).reverse();
    const newer = (from: number, count: number) => count <= 0 ? [] : this.all(`${MESSAGE_SELECT} WHERE g.channel_id = ? AND g.id >= ? ORDER BY g.id LIMIT ?`, channelId, from, count);
    let rows: Row[];
    if (at.after !== undefined) rows = newer(at.after + 1, limit);
    else if (at.around !== undefined) rows = [...older(at.around, Math.floor(limit / 2)), ...newer(at.around, limit - Math.floor(limit / 2))];
    else rows = older(at.before ?? Number.MAX_SAFE_INTEGER, limit);
    const exists = (sql: string, value: number) => Boolean(this.one(`SELECT 1 AS found FROM messages WHERE channel_id = ? AND ${sql} LIMIT 1`, channelId, value));
    let hasBefore: boolean;
    let hasAfter: boolean;
    if (rows.length > 0) {
      hasBefore = exists("id < ?", Number(rows[0].id));
      hasAfter = exists("id > ?", Number(rows.at(-1)!.id));
    } else if (at.after !== undefined) {
      hasBefore = exists("id <= ?", at.after);
      hasAfter = false;
    } else if (at.around !== undefined) {
      hasBefore = exists("id < ?", at.around);
      hasAfter = exists("id >= ?", at.around);
    } else {
      hasBefore = false;
      hasAfter = at.before !== undefined && exists("id >= ?", at.before);
    }
    return { messages: this.withAttachments(rows.map(toMessage)), hasBefore, hasAfter, hasMore: hasBefore };
  }

  /** Replaces a message's text with `sealed` and its mention metadata; any old plain text goes. */
  editMessage(id: number, sealed: Sealed, mentions: Mentions | null = null): Message | undefined {
    this.run("UPDATE messages SET body = '', sealed = ?, mentions = ?, edited_at = ? WHERE id = ? AND deleted_at IS NULL", JSON.stringify(sealed), mentions ? JSON.stringify(mentions) : null, Date.now(), id);
    return this.message(id);
  }

  /** Keeps the row so the conversation still reads in order; the text, reactions, pin and mentions go. */
  deleteMessage(id: number): Message | undefined {
    this.run("UPDATE messages SET body = '', sealed = NULL, mentions = NULL, pinned_at = NULL, pinned_by = NULL, deleted_at = ? WHERE id = ? AND deleted_at IS NULL", Date.now(), id);
    this.run("DELETE FROM reactions WHERE message_id = ?", id);
    return this.message(id);
  }

  // Pins

  pin(messageId: number, by: number | null): void {
    this.run("UPDATE messages SET pinned_at = ?, pinned_by = ? WHERE id = ? AND pinned_at IS NULL", Date.now(), by, messageId);
  }

  unpin(messageId: number): void {
    this.run("UPDATE messages SET pinned_at = NULL, pinned_by = NULL WHERE id = ?", messageId);
  }

  pinCount(channelId: string): number {
    return Number(this.one("SELECT COUNT(*) AS count FROM messages WHERE channel_id = ? AND pinned_at IS NOT NULL", channelId)?.count ?? 0);
  }

  /** A channel's pinned messages, newest pin first. */
  pins(channelId: string): Message[] {
    return this.withAttachments(this.all(`${MESSAGE_SELECT} WHERE g.channel_id = ? AND g.pinned_at IS NOT NULL ORDER BY g.pinned_at DESC, g.id DESC`, channelId).map(toMessage));
  }

  // Mentions and read markers

  /**
   * Records that a message mentions `memberIds`. Someone already recorded is
   * not counted again (an edit never re-notifies). For the rest, their count
   * goes up when the message is after their read marker. Returns who was counted.
   */
  addMentions(messageId: number, channelId: string, memberIds: number[]): number[] {
    return this.transaction(() => {
      const counted: number[] = [];
      for (const memberId of memberIds) {
        if (this.run("INSERT OR IGNORE INTO message_mentions (message_id, member_id) VALUES (?, ?)", messageId, memberId).changes === 0) continue;
        const marker = this.one("SELECT last_read_id FROM read_markers WHERE member_id = ? AND channel_id = ?", memberId, channelId);
        if (marker && Number(marker.last_read_id) >= messageId) continue;
        this.run(
          `INSERT INTO read_markers (member_id, channel_id, last_read_id, mentions) VALUES (?, ?, 0, 1)
           ON CONFLICT (member_id, channel_id) DO UPDATE SET mentions = mentions + 1`,
          memberId, channelId,
        );
        counted.push(memberId);
      }
      return counted;
    });
  }

  /** A deleted message mentions nobody any more: unread counts it was in go down. Returns whose changed. */
  dropMentions(messageId: number, channelId: string): number[] {
    return this.transaction(() => {
      const who = this.all("SELECT member_id FROM message_mentions WHERE message_id = ?", messageId).map((row) => Number(row.member_id));
      const changed: number[] = [];
      for (const memberId of who) {
        const result = this.run("UPDATE read_markers SET mentions = MAX(mentions - 1, 0) WHERE member_id = ? AND channel_id = ? AND last_read_id < ? AND mentions > 0", memberId, channelId, messageId);
        if (result.changes > 0) changed.push(memberId);
      }
      this.run("DELETE FROM message_mentions WHERE message_id = ?", messageId);
      return changed;
    });
  }

  readMarker(memberId: number, channelId: string): ReadMarker {
    const row = this.one("SELECT * FROM read_markers WHERE member_id = ? AND channel_id = ?", memberId, channelId);
    return { channelId, lastReadId: Number(row?.last_read_id ?? 0), mentions: Number(row?.mentions ?? 0) };
  }

  readMarkers(memberId: number): ReadMarker[] {
    return this.all("SELECT * FROM read_markers WHERE member_id = ? ORDER BY channel_id", memberId)
      .map((row) => ({ channelId: String(row.channel_id), lastReadId: Number(row.last_read_id), mentions: Number(row.mentions) }));
  }

  /** Moves a read marker forward to `messageId` (never back) and counts the mentions after it again. */
  markRead(memberId: number, channelId: string, messageId: number): ReadMarker {
    return this.transaction(() => {
      const last = Math.max(this.readMarker(memberId, channelId).lastReadId, messageId);
      const mentions = Number(this.one(
        `SELECT COUNT(*) AS count FROM message_mentions x JOIN messages g ON g.id = x.message_id
         WHERE x.member_id = ? AND g.channel_id = ? AND g.id > ? AND g.deleted_at IS NULL`,
        memberId, channelId, last,
      )?.count ?? 0);
      this.run(
        `INSERT INTO read_markers (member_id, channel_id, last_read_id, mentions) VALUES (?, ?, ?, ?)
         ON CONFLICT (member_id, channel_id) DO UPDATE SET last_read_id = excluded.last_read_id, mentions = excluded.mentions`,
        memberId, channelId, last, mentions,
      );
      return { channelId, lastReadId: last, mentions };
    });
  }

  // End-to-end encryption: devices, text epochs and wrapped epoch secrets

  /** Every device bundle of people who are not banned, oldest first per person. */
  deviceBundles(): DeviceBundle[] {
    return this.all(`SELECT bundle FROM devices d WHERE NOT EXISTS (SELECT 1 FROM bans b WHERE b.member_id = d.user_id)
      ORDER BY d.user_id, d.created_at, d.device_id`).map((row) => JSON.parse(String(row.bundle)) as DeviceBundle);
  }

  device(deviceId: string): { userId: number; bundle: DeviceBundle } | undefined {
    const row = this.one("SELECT user_id, bundle FROM devices WHERE device_id = ?", deviceId);
    return row && { userId: Number(row.user_id), bundle: JSON.parse(String(row.bundle)) as DeviceBundle };
  }

  /** Device ids a person has registered. */
  devicesOf(userId: number): string[] {
    return this.all("SELECT device_id FROM devices WHERE user_id = ? ORDER BY created_at", userId).map((row) => String(row.device_id));
  }

  /** Device ids of everyone who is not banned: who a new text epoch is for. */
  eligibleDevices(): string[] {
    return this.deviceBundles().map((bundle) => bundle.deviceId);
  }

  saveDevice(bundle: DeviceBundle): void {
    const now = Date.now();
    this.run(
      `INSERT INTO devices (device_id, user_id, bundle, created_at, last_seen) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (device_id) DO UPDATE SET bundle = excluded.bundle, last_seen = excluded.last_seen`,
      bundle.deviceId, bundle.userId, JSON.stringify(bundle), now, now,
    );
  }

  /** Forgets a device and every wrap addressed to it. */
  removeDevice(deviceId: string): void {
    this.transaction(() => {
      this.run("DELETE FROM epoch_wraps WHERE device_id = ?", deviceId);
      this.run("DELETE FROM devices WHERE device_id = ?", deviceId);
    });
  }

  /** Marks devices as seen now (ones still connected). */
  touchDevices(deviceIds: string[]): void {
    const now = Date.now();
    for (const id of deviceIds) this.run("UPDATE devices SET last_seen = ? WHERE device_id = ?", now, id);
  }

  /** Devices last seen before `before`. */
  staleDevices(before: number): string[] {
    return this.all("SELECT device_id FROM devices WHERE last_seen < ?", before).map((row) => String(row.device_id));
  }

  /** The newest text epoch of a channel; 0 before the first. */
  latestEpoch(channelId: string): number {
    return Number(this.one("SELECT COALESCE(MAX(epoch), 0) AS latest FROM text_epochs WHERE channel_id = ?", channelId)?.latest ?? 0);
  }

  hasEpoch(channelId: string, epoch: number): boolean {
    return Boolean(this.one("SELECT 1 AS found FROM text_epochs WHERE channel_id = ? AND epoch = ?", channelId, epoch));
  }

  /** Channels that have at least one text epoch. */
  epochChannels(): string[] {
    return this.all("SELECT DISTINCT channel_id FROM text_epochs").map((row) => String(row.channel_id));
  }

  /**
   * Stores a text commit: a new epoch (`create`) or a share into an existing
   * one. Wraps for devices that already hold one are skipped. Returns the
   * wraps that were stored.
   */
  saveTextCommit(commit: CommitHeader, wraps: Wrap[], create: boolean): Wrap[] {
    return this.transaction(() => {
      if (create) {
        this.run(
          "INSERT INTO text_epochs (channel_id, epoch, sender, created_at, header) VALUES (?, ?, ?, ?, ?)",
          commit.channelId, commit.epoch, commit.sender, Date.now(), JSON.stringify(commit),
        );
      }
      const stored: Wrap[] = [];
      for (const wrap of wraps) {
        const result = this.run(
          `INSERT OR IGNORE INTO epoch_wraps (channel_id, epoch, device_id, wrap, sender, sig, created_at, pairs)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          commit.channelId, commit.epoch, wrap.device, JSON.stringify(wrap), commit.sender, commit.sig, commit.createdAt, JSON.stringify(commit.pairs),
        );
        if (result.changes > 0) stored.push(wrap);
      }
      return stored;
    });
  }

  /** The epochs of a channel `deviceId` holds a wrap for, each as the commit that carried it with only that wrap. */
  epochsFor(channelId: string, deviceId: string): DeliveredCommit[] {
    return this.all("SELECT * FROM epoch_wraps WHERE channel_id = ? AND device_id = ? ORDER BY epoch", channelId, deviceId).map((row) => ({
      scope: "text",
      channelId,
      epoch: Number(row.epoch),
      sender: String(row.sender),
      createdAt: Number(row.created_at),
      pairs: JSON.parse(String(row.pairs)) as [string, string][],
      sig: String(row.sig),
      wraps: [JSON.parse(String(row.wrap)) as Wrap],
    }));
  }

  /** Forgets every wrap addressed to `deviceId` (the history device being turned off). */
  deleteWrapsFor(deviceId: string): void {
    this.run("DELETE FROM epoch_wraps WHERE device_id = ?", deviceId);
  }

  /** Which of `epochs` in a channel each device holds a wrap for. */
  holders(channelId: string, epochs: number[]): Map<string, number[]> {
    const held = new Map<string, number[]>();
    if (epochs.length === 0) return held;
    const rows = this.all(`SELECT device_id, epoch FROM epoch_wraps WHERE channel_id = ? AND epoch IN (${epochs.map(() => "?").join(",")}) ORDER BY epoch`, channelId, ...epochs);
    for (const row of rows) held.set(String(row.device_id), [...(held.get(String(row.device_id)) ?? []), Number(row.epoch)]);
    return held;
  }

  // Audit

  audit(actor: string, action: string, detail = ""): void {
    this.run("INSERT INTO audit_log (at, actor, action, detail) VALUES (?, ?, ?, ?)", Date.now(), actor, action, detail);
  }

  auditLog(limit = 200): AuditEntry[] {
    return this.all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", limit).map((row) => ({
      id: Number(row.id),
      at: Number(row.at),
      actor: String(row.actor),
      action: String(row.action),
      detail: String(row.detail),
    }));
  }
}
