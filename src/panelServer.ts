// The web panel: first-run setup, then a signed-in operator can start and
// stop voice, manage channels, people, bans, privilege keys and settings.
// It listens on its own port: plain HTTP on the loopback, TLS when exposed.

import { existsSync, readFileSync, statSync } from "node:fs";
import { createServer as createHttp, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createHttps } from "node:https";
import { isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { extname, join, normalize, sep } from "node:path";
import { Attempts, checkPasswordAsync, hashPassword, PANEL_PASSWORD_COST, randomToken, sameText } from "./auth.ts";
import { HttpError, readJson, remoteAddress, sendFailure, sendJson } from "./http.ts";
import { CATEGORY_ICONS, DESCRIPTION_MAX, PANEL, USER_LIMIT_MAX, type Hub } from "./hub.ts";
import { log, recentLogs } from "./log.ts";
import type { NativeRelay } from "./nativeRelay.ts";
import { CHANNEL_KEYS, SERVER_KEYS } from "./permissions.ts";
import { requestModeSwitch, serviceInfo, setStartAtBoot } from "./service.ts";
import { BITRATES, DEFAULT_SETTINGS, type SettingKey, type Store } from "./store.ts";
import type { Certificate } from "./tls.ts";
import { tlsPolicy } from "./tlsPolicy.ts";
import { requestUpdate, syncAutoUpdate, updateInfo } from "./updater.ts";

const SESSION_TTL_MS = 12 * 3600_000;
/** The label of the privilege key made on first start. */
export const FIRST_KEY_LABEL = "First start";
const COOKIE = "invid_voice_panel";
const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".woff2": "font/woff2",
  ".json": "application/json",
};
const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; img-src 'self' data: https://invid.au; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

export interface PanelContext {
  store: Store;
  /** The data folder: the update request and, on Linux, the update status live there. */
  dataDir: string;
  hub: Hub;
  voice: Pick<NativeRelay, "state" | "startedAt" | "lastError" | "start" | "restart" | "stop">;
  version: string;
  /** Built panel files (panel/dist). */
  assets: string;
  certificate: () => Certificate & { problem: string };
  /** Restarts the whole server in place, to apply ports and certificates. */
  restart: () => void;
}

export const isLoopback = (host: string) => host === "localhost" || host === "::1" || host.startsWith("127.");
const isWildcard = (host: string) => host === "0.0.0.0" || host === "::" || host === "";

function addresses(): string[] {
  const found: string[] = [];
  for (const list of Object.values(networkInterfaces())) {
    for (const address of list ?? []) {
      if (!address.internal && address.family === "IPv4") found.push(address.address);
    }
  }
  return found;
}

function port(value: unknown, what: string): string {
  const number = Number(value);
  if (!Number.isInteger(number) || number < 1 || number > 65535) throw new HttpError(400, "invalid", `${what} must be a port between 1 and 65535.`);
  return String(number);
}

/** An uploaded emoji or category icon: base64 in `data`. */
const imageData = (body: Record<string, unknown>): Buffer => (typeof body.data === "string" ? Buffer.from(body.data, "base64") : Buffer.alloc(0));

/** Sends an emoji or category icon as the image type its bytes proved, never as anything a browser would run. */
function sendImage(response: ServerResponse, type: string, file: string): void {
  response.writeHead(200, {
    "Content-Type": type,
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "Cache-Control": "private, max-age=86400",
  });
  response.end(readFileSync(file));
}

/** Settings the panel may read back. Password hashes never leave the server. */
export function settingsView(store: Store) {
  return {
    serverName: store.setting("serverName"),
    nameColour: store.setting("nameColour"),
    hasServerPassword: Boolean(store.setting("serverPassword")),
    maxUsers: Number(store.setting("maxUsers")),
    clientPort: Number(store.setting("clientPort")),
    voiceFrameMs: Number(store.setting("voiceFrameMs")),
    panelPort: Number(store.setting("panelPort")),
    panelHost: store.setting("panelHost"),
    tlsMode: store.setting("tlsMode"),
    domain: store.setting("domain"),
    acmeEmail: store.setting("acmeEmail"),
    certFile: store.setting("certFile"),
    keyFile: store.setting("keyFile"),
    publicIp: store.setting("publicIp"),
    maxFileMb: Number(store.setting("maxFileMb")),
    maxImageMb: Number(store.setting("maxImageMb")),
    maxVideoMb: Number(store.setting("maxVideoMb")),
    maxAudioMb: Number(store.setting("maxAudioMb")),
    filesQuotaMb: Number(store.setting("filesQuotaMb")),
    historyEscrow: store.setting("historyEscrow") === "1",
    autoUpdate: store.setting("autoUpdate") === "1",
    spamMessages: Number(store.setting("spamMessages")),
    spamMentions: Number(store.setting("spamMentions")),
    spamAttachments: Number(store.setting("spamAttachments")),
    spamNewMemberMinutes: Number(store.setting("spamNewMemberMinutes")),
  };
}

/** The anti-spam settings: what each is called in errors, and its range (0 switches it off). */
const SPAM_LIMITS = {
  spamMessages: ["Messages per 10 seconds", 1000],
  spamMentions: ["Mentions per message", 1000],
  spamAttachments: ["Attachments per minute", 1000],
  spamNewMemberMinutes: ["The new member wait", 10_080],
} as const;

/** Validates and saves settings. Returns which kind of restart they need. */
export function saveSettings(store: Store, input: Record<string, unknown>): { restart: boolean; renamed: boolean } {
  const next: Partial<Record<SettingKey, string>> = {};
  const string = (key: SettingKey, max: number) => {
    if (input[key] === undefined) return;
    const value = String(input[key]).trim();
    if (value.length > max) throw new HttpError(400, "invalid", `${key} is too long.`);
    next[key] = value;
  };
  if (input.serverName !== undefined) {
    const name = String(input.serverName).trim();
    if (!name || name.length > 60) throw new HttpError(400, "invalid", "The server name must be 1 to 60 characters.");
    next.serverName = name;
  }
  if (input.nameColour !== undefined) {
    const colour = input.nameColour === null ? "" : String(input.nameColour).trim().toLowerCase();
    if (colour && !/^#[0-9a-f]{6}$/.test(colour)) throw new HttpError(400, "invalid", "The name colour must be #rrggbb, or empty for none.");
    next.nameColour = colour;
  }
  if (input.maxUsers !== undefined) {
    const max = Number(input.maxUsers);
    if (!Number.isInteger(max) || max < 1 || max > 1000) throw new HttpError(400, "invalid", "The user limit must be between 1 and 1000.");
    next.maxUsers = String(max);
  }
  // null or "" removes the password; a string sets it; undefined leaves it.
  if (input.serverPassword !== undefined) {
    const password = input.serverPassword === null ? "" : String(input.serverPassword);
    if (password.length > 128) throw new HttpError(400, "invalid", "That password is too long.");
    next.serverPassword = password ? hashPassword(password) : "";
  }
  if (input.panelPassword !== undefined) {
    const password = String(input.panelPassword);
    if (password.length < 10 || password.length > 128) throw new HttpError(400, "invalid", "The panel password must be at least 10 characters.");
    next.panelPassword = hashPassword(password, PANEL_PASSWORD_COST);
  }
  if (input.maxFileMb !== undefined) {
    const mb = Number(input.maxFileMb);
    if (!Number.isInteger(mb) || mb < 0 || mb > 4096) throw new HttpError(400, "invalid", "The file size limit must be between 0 (off) and 4096 MB.");
    next.maxFileMb = String(mb);
  }
  for (const [key, label] of [["maxImageMb", "image"], ["maxVideoMb", "video"], ["maxAudioMb", "sound"]] as const) {
    if (input[key] === undefined) continue;
    const mb = Number(input[key]);
    if (!Number.isInteger(mb) || mb < 0 || mb > 4096) throw new HttpError(400, "invalid", `The ${label} size limit must be between 0 (off) and 4096 MB.`);
    next[key] = String(mb);
  }
  if (input.autoUpdate !== undefined) {
    const on = input.autoUpdate;
    if (![true, false, "1", "0", "true", "false"].includes(on as never)) throw new HttpError(400, "invalid", "autoUpdate is on or off.");
    next.autoUpdate = on === true || on === "1" || on === "true" ? "1" : "0";
  }
  if (input.historyEscrow !== undefined) {
    const on = input.historyEscrow;
    if (![true, false, "1", "0", "true", "false"].includes(on as never)) throw new HttpError(400, "invalid", "historyEscrow is on or off.");
    next.historyEscrow = on === true || on === "1" || on === "true" ? "1" : "0";
  }
  for (const [key, [label, max]] of Object.entries(SPAM_LIMITS) as [keyof typeof SPAM_LIMITS, (typeof SPAM_LIMITS)[keyof typeof SPAM_LIMITS]][]) {
    if (input[key] === undefined) continue;
    const value = Number(input[key]);
    if (!Number.isInteger(value) || value < 0 || value > max) throw new HttpError(400, "invalid", `${label} must be between 0 (off) and ${max}.`);
    next[key] = String(value);
  }
  if (input.filesQuotaMb !== undefined) {
    const mb = Number(input.filesQuotaMb);
    if (!Number.isInteger(mb) || mb < 1 || mb > 1_000_000) throw new HttpError(400, "invalid", "The file storage limit must be at least 1 MB.");
    next.filesQuotaMb = String(mb);
  }
  for (const key of ["clientPort", "panelPort"] as const) {
    if (input[key] !== undefined) next[key] = port(input[key], key);
  }
  if (input.voiceFrameMs !== undefined) {
    const ms = String(input.voiceFrameMs);
    if (ms !== "5" && ms !== "10") throw new HttpError(400, "invalid", "Choose 5 or 10 ms for voice frames.");
    next.voiceFrameMs = ms;
  }
  if (input.panelHost !== undefined) {
    const host = String(input.panelHost).trim();
    if (!isIP(host)) throw new HttpError(400, "invalid", "The panel address must be an IP address, such as 127.0.0.1 or 0.0.0.0.");
    next.panelHost = host;
  }
  if (input.tlsMode !== undefined) {
    if (!["self-signed", "acme", "files"].includes(String(input.tlsMode))) throw new HttpError(400, "invalid", "Unknown certificate mode.");
    next.tlsMode = String(input.tlsMode);
  }
  if (input.domain !== undefined) {
    const domain = String(input.domain).trim().toLowerCase();
    if (domain && !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(domain)) throw new HttpError(400, "invalid", "That domain does not look right.");
    next.domain = domain;
  }
  if (input.publicIp !== undefined) {
    const ip = String(input.publicIp).trim();
    if (ip && !isIP(ip)) throw new HttpError(400, "invalid", "The public address must be an IP address, or empty to detect it.");
    next.publicIp = ip;
  }
  string("acmeEmail", 200);
  string("certFile", 500);
  string("keyFile", 500);
  if ((next.tlsMode ?? store.setting("tlsMode")) === "acme" && !(next.domain ?? store.setting("domain"))) {
    throw new HttpError(400, "invalid", "A Let's Encrypt certificate needs a domain.");
  }

  const live: SettingKey[] = ["serverName", "nameColour", "maxUsers", "serverPassword", "panelPassword", "maxFileMb", "filesQuotaMb", "maxImageMb", "maxVideoMb", "maxAudioMb", "historyEscrow", "autoUpdate", "spamMessages", "spamMentions", "spamAttachments", "spamNewMemberMinutes"];
  let restart = false;
  let renamed = false;
  for (const [key, value] of Object.entries(next) as [SettingKey, string][]) {
    if (store.setting(key) === value) continue;
    store.setSetting(key, value);
    if (!live.includes(key)) restart = true;
    if (key === "serverName" || key === "nameColour") renamed = true;
  }
  // renamed: what connected apps are told of the server (its name, the name colour) changed.
  return { restart, renamed };
}

export interface PanelServer {
  server: Server;
  url: string;
  /** Serves a renewed certificate from now on; nothing for the plain-HTTP loopback panel. */
  setCertificate(certificate: Certificate): void;
  close(): Promise<void>;
}

export function startPanelServer(context: PanelContext): Promise<PanelServer> {
  const { store, hub, voice } = context;
  const sessions = new Map<string, number>();
  const attempts = new Attempts();
  const host = store.setting("panelHost");
  const secure = !isLoopback(host);
  /**
   * The first-start privilege key, moved out of the database at setup so it
   * is not kept at rest. Shown on the Overview until used or the server restarts.
   */
  let initialKey = "";

  function signedIn(request: IncomingMessage): boolean {
    const token = (request.headers.cookie ?? "").split(";").map((part) => part.trim().split("="))
      .find(([name]) => name === COOKIE)?.[1];
    const expiresAt = token ? sessions.get(token) : undefined;
    return Boolean(expiresAt && expiresAt > Date.now());
  }

  function signIn(response: ServerResponse): void {
    const token = randomToken();
    sessions.set(token, Date.now() + SESSION_TTL_MS);
    response.setHeader("Set-Cookie", `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secure ? "; Secure" : ""}`);
  }

  /** A page on another site must not be able to drive the panel. */
  function sameOrigin(request: IncomingMessage): boolean {
    const origin = request.headers.origin;
    if (!origin) return true;
    try {
      return new URL(origin).host === request.headers.host;
    } catch {
      return false;
    }
  }

  function overview() {
    const certificate = context.certificate();
    const members = store.members();
    return {
      server: { id: store.serverId, name: store.setting("serverName"), version: context.version },
      voice: { state: voice.state, startedAt: voice.startedAt, lastError: voice.lastError, enabled: store.setting("voiceEnabled") === "1" },
      tls: { mode: certificate.mode, fingerprint: certificate.fingerprint, expiresAt: certificate.expiresAt, problem: certificate.problem },
      connect: {
        port: Number(store.setting("clientPort")),
        domain: store.setting("tlsMode") === "self-signed" ? "" : store.setting("domain"),
        addresses: [store.setting("publicIp"), ...addresses()].filter(Boolean),
      },
      online: hub.presence(),
      counts: { members: members.length, admins: members.filter((member) => member.admin).length, channels: store.channels().length, bans: store.bans().length },
      // Shown until someone redeems it.
      initialKey: store.privilegeKeys().some((key) => key.label === FIRST_KEY_LABEL && !key.usedAt) ? initialKey || store.peekSecret("initialPrivilegeKey") || "" : "",
      // Things the operator should act on, such as a certificate that fell back to self-signed.
      warnings: certificate.problem ? [`Certificate problem: ${certificate.problem}`] : [],
    };
  }

  async function api(request: IncomingMessage, response: ServerResponse, path: string): Promise<void> {
    const method = request.method ?? "GET";
    const who = remoteAddress(request);
    const reads = method === "GET";
    if (!reads && !sameOrigin(request)) throw new HttpError(403, "forbidden", "Cross-site request refused.");
    // An emoji or category icon arrives as base64 in JSON, so its route takes a larger body.
    const image = path === "/emojis" || /^\/categories\/[\w-]+\/image$/.test(path);
    const body = reads || method === "DELETE" ? {} : await readJson(request, image ? 512 * 1024 : undefined);
    const needsSetup = !store.setting("panelPassword");

    if (reads && path === "/state") return sendJson(response, 200, { setup: needsSetup, signedIn: !needsSetup && signedIn(request), version: context.version });

    if (method === "POST" && path === "/setup") {
      if (!needsSetup) throw new HttpError(409, "invalid", "This server is already set up.");
      if (attempts.blocked(who)) throw new HttpError(429, "slow_down", "Too many failed attempts. Try again in a few minutes.");
      const code = store.secret("setupCode", () => randomToken(9));
      if (typeof body.code !== "string" || !sameText(body.code.trim(), code)) {
        attempts.fail(who);
        throw new HttpError(403, "forbidden", "That setup code is wrong. It is printed in the server's log on first start.");
      }
      if (typeof body.password !== "string") throw new HttpError(400, "invalid", "Choose a panel password.");
      saveSettings(store, { panelPassword: body.password, ...(body.serverName ? { serverName: body.serverName } : {}) });
      // Neither the setup code nor the first privilege key stays in the database.
      store.clearSecret("setupCode");
      initialKey = store.peekSecret("initialPrivilegeKey") ?? "";
      store.clearSecret("initialPrivilegeKey");
      store.audit(PANEL.name, "panel.setup");
      hub.renamed();
      signIn(response);
      return sendJson(response, 200, { ok: true });
    }

    if (method === "POST" && path === "/login") {
      if (attempts.blocked(who)) throw new HttpError(429, "slow_down", "Too many failed attempts. Try again in a few minutes.");
      if (needsSetup || !(await checkPasswordAsync(body.password, store.setting("panelPassword")))) {
        attempts.fail(who);
        throw new HttpError(403, "forbidden", "That password is wrong.");
      }
      attempts.clear(who);
      signIn(response);
      return sendJson(response, 200, { ok: true });
    }

    if (!signedIn(request)) throw new HttpError(401, "signed_out", "Sign in to the panel.");

    if (method === "POST" && path === "/logout") {
      sessions.clear();
      response.setHeader("Set-Cookie", `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
      return sendJson(response, 200, { ok: true });
    }

    if (reads && path === "/overview") return sendJson(response, 200, overview());

    if (method === "POST" && path === "/voice") {
      const action = body.action;
      if (action !== "start" && action !== "stop" && action !== "restart") throw new HttpError(400, "invalid", "Unknown action.");
      store.setSetting("voiceEnabled", action === "stop" ? "0" : "1");
      store.audit(PANEL.name, `voice.${action}`);
      log.info("panel", `Voice service: ${action}`);
      await voice[action]();
      return sendJson(response, 200, { ok: true, voice: { state: voice.state, lastError: voice.lastError } });
    }

    if (method === "POST" && path === "/restart") {
      store.audit(PANEL.name, "server.restart");
      sendJson(response, 200, { ok: true });
      setTimeout(context.restart, 200);
      return;
    }

    // Updates: the status the privileged side wrote, and the admin's requests.
    if (reads && path === "/update") return sendJson(response, 200, updateInfo(context.dataDir, store.setting("autoUpdate") === "1"));
    if (method === "POST" && path === "/update") {
      const install = body.action === "install";
      if (body.action !== "check" && !install) throw new HttpError(400, "invalid", "action is check or install.");
      await requestUpdate(context.dataDir, install);
      store.audit(PANEL.name, install ? "update.install" : "update.check");
      log.info("panel", install ? "Install update now" : "Check for updates now");
      return sendJson(response, 200, { ok: true, update: updateInfo(context.dataDir, store.setting("autoUpdate") === "1") });
    }

    // How the server is run (service, tray or by hand). The panel sends only a
    // mode's name; the switch itself runs in an elevated helper (src/service.ts).
    if (reads && path === "/service") return sendJson(response, 200, await serviceInfo());
    if (method === "POST" && path === "/service/mode") {
      const mode = await requestModeSwitch(body.mode, Number(store.setting("clientPort")));
      store.audit(PANEL.name, "service.mode", mode);
      log.info("panel", `Switching to ${mode} mode`);
      return sendJson(response, 200, { ok: true, service: await serviceInfo() });
    }
    if (method === "POST" && path === "/service/boot") {
      await setStartAtBoot(body.enabled);
      store.audit(PANEL.name, "service.boot", body.enabled ? "on" : "off");
      return sendJson(response, 200, { ok: true, service: await serviceInfo() });
    }

    // Channels
    if (reads && path === "/channels") {
      return sendJson(response, 200, { channels: store.channels(), bitrates: BITRATES, limits: { description: DESCRIPTION_MAX, userLimit: USER_LIMIT_MAX } });
    }
    if (method === "POST" && path === "/channels") return sendJson(response, 200, { ok: true, channel: hub.createChannel(PANEL, body) });
    if (method === "POST" && path === "/channels/order") {
      hub.reorderChannels(PANEL, body.ids);
      return sendJson(response, 200, { ok: true });
    }
    const overrides = /^\/channels\/([\w-]+)\/overrides$/.exec(path);
    if (overrides && reads) return sendJson(response, 200, { overrides: store.overrides(overrides[1]) });
    if (overrides && method === "PUT") {
      hub.setOverride(PANEL, overrides[1], body.target, body.allow, body.deny);
      return sendJson(response, 200, { ok: true, overrides: store.overrides(overrides[1]) });
    }
    const channel = /^\/channels\/([\w-]+)$/.exec(path);
    if (channel && method === "PATCH") return sendJson(response, 200, { ok: true, channel: await hub.updateChannel(PANEL, channel[1], body) });
    if (channel && method === "DELETE") {
      await hub.deleteChannel(PANEL, channel[1]);
      return sendJson(response, 200, { ok: true });
    }

    // Categories
    if (reads && path === "/categories") return sendJson(response, 200, { categories: store.categories(), icons: CATEGORY_ICONS });
    if (method === "POST" && path === "/categories") return sendJson(response, 200, { ok: true, category: hub.createCategory(PANEL, body) });
    const icon = /^\/categories\/([\w-]+)\/image$/.exec(path);
    if (icon && method === "PUT") return sendJson(response, 200, { ok: true, category: hub.setCategoryImage(PANEL, icon[1], imageData(body)) });
    if (icon && method === "DELETE") return sendJson(response, 200, { ok: true, category: hub.setCategoryImage(PANEL, icon[1], null) });
    // The same path the app is given, so the panel shows `category.image` as it is.
    const shown = /^\/category-icons\/([\w-]+)$/.exec(path);
    if (shown && reads) {
      const { image: found, path: file } = hub.openCategoryImage(shown[1]);
      return sendImage(response, found.type, file);
    }
    const category = /^\/categories\/([\w-]+)$/.exec(path);
    if (category && method === "PATCH") return sendJson(response, 200, { ok: true, category: hub.updateCategory(PANEL, category[1], body) });
    if (category && method === "DELETE") {
      hub.deleteCategory(PANEL, category[1]);
      return sendJson(response, 200, { ok: true });
    }

    // People
    if (reads && path === "/members") {
      const online = new Map(hub.presence().map((entry) => [entry.id, entry]));
      // People who left (or were removed as inactive) are listed again once they connect.
      const left = store.leftServerIds();
      return sendJson(response, 200, {
        members: store.members().filter((member) => !left.has(member.id)).map((member) => ({
          ...member,
          online: online.has(member.id),
          channelId: online.get(member.id)?.channelId ?? null,
          roles: store.memberRoles(member.id),
          devices: online.get(member.id)?.devices ?? 0,
        })),
      });
    }
    // Removing inactive members: how many a threshold would remove, then removing them.
    const inactive = /^\/members\/inactive\/(\d+)$/.exec(path);
    if (reads && inactive) return sendJson(response, 200, { count: hub.inactiveMembers(Number(inactive[1])).length });
    if (method === "POST" && path === "/members/prune") return sendJson(response, 200, { ok: true, removed: hub.pruneInactive(PANEL, body.days) });
    const member = /^\/members\/(\d+)\/(admin|roles|kick|ban|mute|move|timeout)$/.exec(path);
    if (member && method === "POST") {
      const [, id, action] = member;
      if (action === "admin") hub.setAdmin(PANEL, id, Boolean(body.admin));
      if (action === "roles") hub.setMemberRoles(PANEL, id, body.roleIds);
      if (action === "timeout") hub.timeout(PANEL, id, body.minutes);
      if (action === "kick") hub.kick(PANEL, id, body.reason);
      if (action === "ban") hub.ban(PANEL, id, body.reason);
      if (action === "mute") await hub.serverMute(PANEL, id, Boolean(body.muted));
      if (action === "move") await hub.move(PANEL, id, body.channelId);
      return sendJson(response, 200, { ok: true });
    }
    // Roles
    if (reads && path === "/roles") return sendJson(response, 200, { roles: store.roles(), keys: { server: SERVER_KEYS, channel: CHANNEL_KEYS } });
    if (method === "POST" && path === "/roles") return sendJson(response, 200, { ok: true, role: hub.createRole(PANEL, body) });
    if (method === "POST" && path === "/roles/order") {
      hub.reorderRoles(PANEL, body.roleIds);
      return sendJson(response, 200, { ok: true });
    }
    const role = /^\/roles\/([\w-]+)$/.exec(path);
    if (role && method === "PATCH") return sendJson(response, 200, { ok: true, role: hub.updateRole(PANEL, role[1], body) });
    if (role && method === "DELETE") {
      hub.deleteRole(PANEL, role[1]);
      return sendJson(response, 200, { ok: true });
    }

    if (reads && path === "/bans") return sendJson(response, 200, { bans: store.bans() });
    const ban = /^\/bans\/(\d+)$/.exec(path);
    if (ban && method === "DELETE") {
      hub.unban(PANEL, ban[1]);
      return sendJson(response, 200, { ok: true });
    }

    // Privilege keys
    if (reads && path === "/keys") return sendJson(response, 200, { keys: store.privilegeKeys() });
    if (method === "POST" && path === "/keys") {
      const label = typeof body.label === "string" ? body.label.trim().slice(0, 60) : "";
      const made = store.createPrivilegeKey(label);
      store.audit(PANEL.name, "key.create", label);
      return sendJson(response, 200, { ok: true, ...made });
    }
    const key = /^\/keys\/([\w-]+)$/.exec(path);
    if (key && method === "DELETE") {
      if (!store.revokePrivilegeKey(key[1])) throw new HttpError(404, "not_found", "That key was already used or removed.");
      return sendJson(response, 200, { ok: true });
    }

    // Emoji
    if (reads && path === "/emojis") return sendJson(response, 200, { emojis: store.emojis() });
    if (method === "POST" && path === "/emojis") {
      return sendJson(response, 200, { ok: true, emoji: hub.addEmoji(PANEL, body.name, imageData(body)) });
    }
    const emoji = /^\/emojis\/([\w-]+)$/.exec(path);
    if (emoji && method === "GET") {
      const { emoji: found, path: file } = hub.openEmoji(emoji[1]);
      return sendImage(response, found.type, file);
    }
    if (emoji && method === "DELETE") {
      hub.deleteEmoji(PANEL, emoji[1]);
      return sendJson(response, 200, { ok: true });
    }

    // Settings and logs
    if (reads && path === "/settings") return sendJson(response, 200, { settings: settingsView(store), defaults: DEFAULT_SETTINGS });
    if (method === "PUT" && path === "/settings") {
      const result = saveSettings(store, body);
      store.audit(PANEL.name, "settings.update", Object.keys(body).filter((name) => !/password/i.test(name)).join(", "));
      if (result.renamed) hub.renamed();
      hub.syncHistory();
      syncAutoUpdate(context.dataDir, store.setting("autoUpdate") === "1");
      return sendJson(response, 200, { ok: true, restartNeeded: result.restart, settings: settingsView(store) });
    }
    if (reads && path === "/logs") return sendJson(response, 200, { lines: recentLogs(300) });
    if (reads && path === "/audit") return sendJson(response, 200, { entries: store.auditLog(200) });

    throw new HttpError(404, "not_found", "Not found.");
  }

  function asset(request: IncomingMessage, response: ServerResponse, pathname: string): void {
    if (request.method !== "GET" && request.method !== "HEAD") {
      response.writeHead(405).end();
      return;
    }
    const wanted = normalize(join(context.assets, decodeURIComponent(pathname)));
    const inside = wanted === context.assets || wanted.startsWith(context.assets + sep);
    const file = inside && existsSync(wanted) && statSync(wanted).isFile() ? wanted : join(context.assets, "index.html");
    if (!existsSync(file)) {
      response.writeHead(503, { "Content-Type": "text/plain; charset=utf-8" }).end("The panel has not been built. Run: npm run build:panel\n");
      return;
    }
    const hashed = /[\\/]assets[\\/]/.test(file);
    response.writeHead(200, {
      "Content-Type": TYPES[extname(file)] ?? "application/octet-stream",
      "Cache-Control": hashed ? "public, max-age=31536000, immutable" : "no-cache",
      ...SECURITY_HEADERS,
    });
    response.end(request.method === "HEAD" ? undefined : readFileSync(file));
  }

  const handler = (request: IncomingMessage, response: ServerResponse) => {
    let pathname: string;
    try {
      pathname = new URL(request.url ?? "/", "http://panel").pathname;
    } catch {
      response.writeHead(400).end();
      return;
    }
    if (pathname.startsWith("/api/")) {
      api(request, response, pathname.slice(4)).catch((failure) => sendFailure(response, failure));
    } else {
      try {
        asset(request, response, pathname);
      } catch {
        response.writeHead(400).end();
      }
    }
  };

  const certificate = context.certificate();
  const server = secure ? createHttps({ ...tlsPolicy, cert: certificate.cert, key: certificate.key }, handler) : createHttp(handler);
  const panelPort = Number(store.setting("panelPort"));
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(panelPort, host, () => {
      server.off("error", reject);
      resolve({
        server,
        // The address it is bound to; for "every address", one of this machine's.
        url: `${secure ? "https" : "http"}://${isLoopback(host) ? "127.0.0.1" : isWildcard(host) ? addresses()[0] ?? host : host}:${panelPort}`,
        setCertificate: (next) => {
          if (secure) (server as ReturnType<typeof createHttps>).setSecureContext({ ...tlsPolicy, cert: next.cert, key: next.key });
        },
        close: () => new Promise((done) => {
          server.close(() => done());
          server.closeAllConnections();
        }),
      });
    });
  });
}
