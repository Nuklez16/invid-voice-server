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
}

export interface Overview {
  server: { id: string; name: string; version: string };
  voice: { state: "stopped" | "starting" | "running" | "failed"; startedAt: number; lastError: string; enabled: boolean };
  tls: { mode: string; fingerprint: string; expiresAt: number; problem: string };
  connect: { port: number; domain: string; addresses: string[] };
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
  screenshare: boolean;
  isDefault: boolean;
}

export interface Member {
  id: number;
  username: string;
  lastSeen: number;
  serverMuted: boolean;
  admin: boolean;
  online: boolean;
  channelId: string | null;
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
  hasServerPassword: boolean;
  maxUsers: number;
  clientPort: number;
  panelPort: number;
  panelHost: string;
  tlsMode: string;
  domain: string;
  acmeEmail: string;
  certFile: string;
  keyFile: string;
  publicIp: string;
  rtcUdpPort: number;
  rtcTcpPort: number;
  maxFileMb: number;
  filesQuotaMb: number;
  maxImageMb: number;
  maxVideoMb: number;
  maxAudioMb: number;
  /** The server holds a history device so newcomers read text history straight away. */
  historyEscrow: boolean;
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
