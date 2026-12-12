// Everything the server remembers, in one SQLite file: settings, channels,
// text history, the people who have connected, roles, bans and privilege keys.

import { createHash, randomBytes } from "node:crypto";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

/** Voice channels are joined to talk and also keep a chat; text channels only chat. */
export type ChannelKind = "voice" | "text";
export const CHANNEL_KINDS: readonly ChannelKind[] = ["voice", "text"];

export interface Channel {
  id: string;
  name: string;
  /** Fixed when the channel is made. */
  kind: ChannelKind;
  topic: string;
  position: number;
  /** Reserved for sub-channels; always null for now. */
  parentId: string | null;
  codec: "opus";
  /** Target audio bitrate in bits a second. */
  bitrate: number;
  screenshare: boolean;
  isDefault: boolean;
}

export interface Member {
  id: number;
  username: string;
  avatar: string | null;
  firstSeen: number;
  lastSeen: number;
  serverMuted: boolean;
  admin: boolean;
}

/** Text sealed by the app (docs/e2ee.md): the server stores it and cannot read it. */
export interface Sealed {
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
export const ADMIN_ROLE = "admin";

/** Every setting, with its default. Stored as text. */
export const DEFAULT_SETTINGS = {
  serverName: "Invid Voice Server",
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
  /** The address media is advertised on; empty lets LiveKit discover it. */
  publicIp: "",
  rtcUdpPort: "7882",
  rtcTcpPort: "7881",
  /** Whether the voice service should be running; survives a restart. */
  voiceEnabled: "1",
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
};
export type SettingKey = keyof typeof DEFAULT_SETTINGS;

const SCHEMA = [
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

function toChannel(row: Row): Channel {
  return {
    id: String(row.id),
    name: String(row.name),
    kind: row.kind === "text" ? "text" : "voice",
    topic: String(row.topic),
    position: Number(row.position),
    parentId: row.parent_id === null ? null : String(row.parent_id),
    codec: "opus",
    bitrate: Number(row.bitrate),
    screenshare: Boolean(row.screenshare),
    isDefault: Boolean(row.is_default),
  };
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
  };
}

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
  };
}

function toAttachment(row: Row): Attachment {
  return { id: String(row.id), kind: String(row.kind) as Attachment["kind"], type: String(row.type), name: String(row.name), size: Number(row.size) };
}

const MEMBER_SELECT = `SELECT m.*, EXISTS (
  SELECT 1 FROM member_roles r WHERE r.member_id = m.id AND r.role_id = 'admin'
) AS admin FROM members m`;
const MESSAGE_SELECT = `SELECT g.*, m.username, m.avatar FROM messages g JOIN members m ON m.id = g.author_id`;

export class Store {
  private readonly db: DatabaseSync;

  /** `path` is a file, or ":memory:" in tests. */
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    // secure_delete overwrites deleted rows (messages, keys, secrets) with zeros
    // instead of leaving them in free pages of the file.
    this.db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;");
    this.migrate();
    this.seed();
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

  channels(): Channel[] {
    return this.all("SELECT * FROM channels ORDER BY position, created_at").map(toChannel);
  }

  channel(id: string): Channel | undefined {
    const row = this.one("SELECT * FROM channels WHERE id = ?", id);
    return row && toChannel(row);
  }

  createChannel(input: { name: string; kind?: ChannelKind; topic?: string; bitrate?: number; screenshare?: boolean }): Channel {
    const id = `ch_${randomId(12)}`;
    const kind = input.kind ?? "voice";
    // People land in the default channel, so only a voice channel can be it.
    const hasDefault = Boolean(this.one("SELECT 1 FROM channels WHERE is_default = 1"));
    const position = Number(this.one("SELECT COALESCE(MAX(position), -1) + 1 AS p FROM channels")!.p);
    this.run(
      "INSERT INTO channels (id, name, kind, topic, position, bitrate, screenshare, is_default, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      id, input.name, kind, input.topic ?? "", position, input.bitrate ?? BITRATES.default, input.screenshare === false ? 0 : 1, !hasDefault && kind === "voice" ? 1 : 0, Date.now(),
    );
    return this.channel(id)!;
  }

  updateChannel(id: string, change: Partial<Pick<Channel, "name" | "topic" | "bitrate" | "screenshare" | "isDefault">>): Channel | undefined {
    const current = this.channel(id);
    if (!current) return undefined;
    const next = { ...current, ...change };
    this.transaction(() => {
      if (change.isDefault) this.run("UPDATE channels SET is_default = 0");
      this.run(
        "UPDATE channels SET name = ?, topic = ?, bitrate = ?, screenshare = ?, is_default = ? WHERE id = ?",
        next.name, next.topic, next.bitrate, next.screenshare ? 1 : 0, change.isDefault ? 1 : current.isDefault ? 1 : 0, id,
      );
    });
    return this.channel(id);
  }

  /** Deletes a channel and its text. The default channel stays. */
  deleteChannel(id: string): boolean {
    return this.run("DELETE FROM channels WHERE id = ? AND is_default = 0", id).changes > 0;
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
  /** Bytes held on disk: channel files, chat attachments and emoji. */
  filesSize(): number {
    return Number(this.one(`SELECT (SELECT COALESCE(SUM(size), 0) FROM files)
      + (SELECT COALESCE(SUM(size), 0) FROM attachments)
      + (SELECT COALESCE(SUM(size), 0) FROM emojis) AS total`)?.total ?? 0);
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
          body: deleted ? "" : String(row.body).slice(0, REPLY_PREVIEW),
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
  }

  // Members

  /** Records a sign-in, keeping the name and picture Invid.au vouched for. */
  touchMember(id: number, username: string, avatar: string | null): Member {
    const now = Date.now();
    this.run(
      `INSERT INTO members (id, username, avatar, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET username = excluded.username, avatar = excluded.avatar, last_seen = excluded.last_seen`,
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

  setServerMuted(id: number, muted: boolean): void {
    this.run("UPDATE members SET server_muted = ? WHERE id = ?", muted ? 1 : 0, id);
  }

  // Roles

  /** The permissions a member holds across their roles. "*" is everything. */
  permissions(memberId: number): string[] {
    const rows = this.all(
      "SELECT r.permissions FROM member_roles m JOIN roles r ON r.id = m.role_id WHERE m.member_id = ?",
      memberId,
    );
    return [...new Set(rows.flatMap((row) => JSON.parse(String(row.permissions)) as string[]))];
  }

  grantRole(memberId: number, roleId: string, grantedBy: string): void {
    this.run(
      "INSERT OR IGNORE INTO member_roles (member_id, role_id, granted_at, granted_by) VALUES (?, ?, ?, ?)",
      memberId, roleId, Date.now(), grantedBy,
    );
  }

  revokeRole(memberId: number, roleId: string): void {
    this.run("DELETE FROM member_roles WHERE member_id = ? AND role_id = ?", memberId, roleId);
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
  }

  unban(memberId: number): boolean {
    return this.run("DELETE FROM bans WHERE member_id = ?", memberId).changes > 0;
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
  addMessage(channelId: string, authorId: number, body: string | Sealed, attachmentIds: string[] = [], replyTo: number | null = null): Message {
    let id = 0;
    const sealed = typeof body === "string" ? null : JSON.stringify(body);
    this.transaction(() => {
      const { lastInsertRowid } = this.run(
        "INSERT INTO messages (channel_id, author_id, body, sealed, created_at, reply_to) VALUES (?, ?, ?, ?, ?, ?)",
        channelId, authorId, typeof body === "string" ? body : "", sealed, Date.now(), replyTo,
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

  /** A page of history, oldest first, ending before message `before`. */
  history(channelId: string, before: number | null, limit: number): { messages: Message[]; hasMore: boolean } {
    const rows = this.all(
      `${MESSAGE_SELECT} WHERE g.channel_id = ? AND g.id < ? ORDER BY g.id DESC LIMIT ?`,
      channelId, before ?? Number.MAX_SAFE_INTEGER, limit + 1,
    );
    return { messages: this.withAttachments(rows.slice(0, limit).reverse().map(toMessage)), hasMore: rows.length > limit };
  }

  /** Replaces a message's text with `sealed`; any old plain text goes. */
  editMessage(id: number, sealed: Sealed): Message | undefined {
    this.run("UPDATE messages SET body = '', sealed = ?, edited_at = ? WHERE id = ? AND deleted_at IS NULL", JSON.stringify(sealed), Date.now(), id);
    return this.message(id);
  }

  /** Keeps the row so the conversation still reads in order; the text goes. */
  deleteMessage(id: number): Message | undefined {
    this.run("UPDATE messages SET body = '', sealed = NULL, deleted_at = ? WHERE id = ? AND deleted_at IS NULL", Date.now(), id);
    this.run("DELETE FROM reactions WHERE message_id = ?", id);
    return this.message(id);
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
