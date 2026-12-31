// The panel's API on the daemon (src/panelServer.ts). Same origin, cookie session.

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function api<T>(path: string, options: { method?: string; body?: object } = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method: options.method ?? (options.body ? "POST" : "GET"),
      headers: options.body ? { "Content-Type": "application/json" } : undefined,
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(0, "The server is not answering. It may be restarting.");
  }
  const data = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, data?.message || `The server returned an error (${response.status}).`);
  // A change that would let whoever has a bot's token do more than they may ends that token.
  const bots = data?.botsNeedToken as { name: string }[] | undefined;
  if (bots?.length) {
    alert(`${bots.map((bot) => bot.name).join(", ")}: the token no longer works, because whoever has it may do less here than the bot. Someone who may do at least as much makes a new one in the app, under the server's bots.`);
  }
  return data as T;
}

export interface Presence {
  id: number;
  username: string;
  channelId: string | null;
  muted: boolean;
  deafened: boolean;
  serverMuted: boolean;
  admin: boolean;
  /** What they are called on this server; left out when it is their account name. */
  nickname?: string;
  /** Only there for a bot. */
  kind?: "bot";
}

export interface Overview {
  server: { id: string; name: string; version: string };
  voice: { state: "stopped" | "starting" | "running" | "failed"; startedAt: number; lastError: string; enabled: boolean };
  tls: { mode: string; fingerprint: string; expiresAt: number; problem: string };
  connect: { port: number; /** The domain or public address from Settings; null when neither is set. */ address: { host: string; port: number } | null; /** On its own network. */ addresses: string[] };
  online: Presence[];
  counts: { members: number; admins: number; channels: number; bans: number };
  initialKey: string;
  /** Things the operator should act on, such as a certificate problem. */
  warnings: string[];
}

export interface Channel {
  id: string;
  name: string;
  /** Voice is joined to talk and has a chat; text is chat only. Fixed once made. */
  kind: "voice" | "text";
  topic: string;
  bitrate: number;
  audioMode: "voice" | "music";
  screenshare: boolean;
  isDefault: boolean;
  /** Seconds between one person's messages; 0 is off. */
  slowmode: number;
  /** The category it is listed under, or null. */
  categoryId: string | null;
  /** May hold line breaks. */
  description: string;
  /** The most people in a voice channel at once; 0 is no limit. */
  userLimit: number;
  /** Whether joining needs a password. The password itself is never sent. */
  hasPassword: boolean;
  /** The AFK channel, where idle people are moved and nobody talks; at most one. */
  isAfk?: boolean;
  /** On the AFK channel only: minutes idle before someone is moved there. */
  afkMinutes?: number;
}

/** A heading channels are grouped under in the app. */
export interface Category {
  id: string;
  name: string;
  /** A Material Symbols name, from the server's list. */
  icon: string;
  position: number;
  /** The uploaded icon the app shows instead of `icon`, as a path (it works on the panel's port too); null when none. */
  image: string | null;
}

export interface Role {
  id: string;
  name: string;
  colour: string | null;
  /** Higher is higher: everyone is 0, Admin the top. */
  position: number;
  permissions: string[];
  mentionable: boolean;
  hoist: boolean;
}

/** The permission keys the server knows, by where they apply. */
export interface PermissionKeys {
  server: string[];
  channel: string[];
}

export interface Override {
  channelId: string;
  /** "everyone" or a role id. */
  target: string;
  allow: string[];
  deny: string[];
}

export interface Member {
  id: number;
  username: string;
  lastSeen: number;
  serverMuted: boolean;
  admin: boolean;
  online: boolean;
  channelId: string | null;
  /** Role ids, not counting everyone. */
  roles: string[];
  /** Devices connected now. */
  devices: number;
  timeoutUntil: number | null;
  /** What they are called on this server; left out when it is their account name. */
  nickname?: string;
  /** Only there for a bot. */
  kind?: "bot";
}

/** An invite link's token and what it allows. `link.ts` builds the link. */
export interface Invite {
  token: string;
  /** Id 0 is the panel. */
  creator: { id: number; username: string };
  /** The channel it leads to, or null for the server. */
  channelId: string | null;
  createdAt: number;
  expiresAt: number | null;
  maxUses: number | null;
  uses: number;
  revoked: boolean;
  /** Why it doesn't work for now: its maker is banned, or may no longer make invites. */
  paused?: "banned" | "permission";
  /** Its short web links by the address they lead to, as `host:port`; left out when none was made. */
  links?: Record<string, string>;
}

/** A name another program posts under in one channel. Its token is never shown here. */
export interface Webhook {
  id: number;
  name: string;
  channelId: string;
  creator: { id: number; username: string };
  createdAt: number;
  /** Null until its first post. */
  lastUsed: number | null;
  /** Whether the server holds the channel's text key, without which it can't pass a post on. */
  ready: boolean;
}

/** A program that takes part as a member. Its token is never shown here. */
export interface Bot {
  id: number;
  name: string;
  creator: { id: number; username: string };
  createdAt: number;
  /** Who was told the token, and may have kept it. */
  tokenBy: { id: number; username: string };
  /** Its token stopped working, and it needs a new one from the app. */
  needsToken: boolean;
  devices: { id: string; createdAt: number; lastSeen: number; connected: boolean }[];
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

export interface Settings {
  serverName: string;
  /** #rrggbb for names whose roles have no colour; "" for the app's own text colour. */
  nameColour: string;
  hasServerPassword: boolean;
  maxUsers: number;
  clientPort: number;
  voiceFrameMs: number;
  panelPort: number;
  /** Where other programs post to webhooks; 0 is off. */
  integrationsPort: number;
  /** Fetch the pictures webhook posts name, so that apps can show them. */
  webhookPictures: boolean;
  panelHost: string;
  tlsMode: string;
  domain: string;
  acmeEmail: string;
  certFile: string;
  keyFile: string;
  publicIp: string;
  /** The website that makes short invite links; "" to make none. */
  inviteSite: string;
  maxFileMb: number;
  filesQuotaMb: number;
  maxImageMb: number;
  maxVideoMb: number;
  maxAudioMb: number;
  /** The server holds a history device so newcomers read text history straight away. */
  historyEscrow: boolean;
  /** Install signed updates as soon as they are published. */
  autoUpdate: boolean;
  /** Anti-spam; 0 switches each off. */
  spamMessages: number;
  spamMentions: number;
  spamAttachments: number;
  spamNewMemberMinutes: number;
  /** The AFK channel's id, or "" for none. */
  afkChannel: string;
  /** Minutes idle before someone is moved to the AFK channel, 1 to 240. */
  afkMinutes: number;
}

export interface Emoji {
  id: string;
  name: string;
  type: string;
  size: number;
}

export interface LogLine {
  at: number;
  level: "info" | "warn" | "error";
  source: string;
  text: string;
}

export interface AuditEntry {
  id: number;
  at: number;
  actor: string;
  action: string;
  detail: string;
}

/** Updates (src/updater.ts): what the privileged update check last found or did. */
export interface UpdateInfo {
  current: string;
  /** Installed from a release package, so it can update itself. */
  packaged: boolean;
  auto: boolean;
  status: {
    state: "checking" | "current" | "available" | "downloading" | "installing" | "done" | "failed";
    current: string;
    latest: string | null;
    target: string | null;
    message: string;
    checkedAt: number | null;
    at: number;
  } | null;
  checkNow: { available: boolean; reason: string };
}

/** How the server is run (src/service.ts). */
export interface ServiceInfo {
  platform: "windows" | "linux" | "other";
  /** How this server process was started. */
  running: "service" | "tray" | "manual";
  packaged: boolean;
  /** Windows: the mode chosen at install or by the last switch. */
  mode: "service" | "tray" | null;
  /** Windows: the account whose tray runs or controls the server. */
  user: string | null;
  service: { installed: boolean; state: "running" | "starting" | "stopping" | "stopped" | "failed" | "paused" | "unknown"; startAtBoot: boolean | null };
  /** Moving to the other mode: whether the panel can do it, else the command to run. */
  switchTo: { mode: "service" | "tray"; available: boolean; reason: string; command: string } | null;
  /** Linux: starting at boot. */
  boot: { canChange: boolean; enableCommand: string; disableCommand: string } | null;
  lastSwitch: { state: "requested" | "working" | "done" | "failed"; target: "service" | "tray"; message: string; at: number } | null;
}
