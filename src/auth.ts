// Who is connecting. A person proves their Invid account with a voice pass:
// a one-minute token signed by Invid.au and addressed to this server
// (docs/protocol.md). Passwords for the server and the panel are scrypt hashes.

import { createPublicKey, randomBytes, scrypt, scryptSync, timingSafeEqual, verify, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { log } from "./log.ts";

export const PASS_ISSUER = "https://invid.au";
export const DEFAULT_KEYS_URL = "https://invid.au/.well-known/invid-voice-keys.json";
/** Clocks drift; a pass may be this many seconds early or late. */
const LEEWAY_SECONDS = 30;
const KEYS_MAX_AGE_MS = 60 * 60_000;
/** An unknown key id triggers a refetch, but not more often than this. */
const KEYS_RETRY_MS = 60_000;

export interface Identity {
  id: number;
  username: string;
  avatar: string | null;
}

interface Jwk {
  kty: string;
  crv: string;
  x: string;
  kid: string;
}

export class PassError extends Error {}

function importKeys(document: unknown): Map<string, KeyObject> {
  const keys = new Map<string, KeyObject>();
  const list = (document as { keys?: Jwk[] })?.keys;
  for (const jwk of Array.isArray(list) ? list : []) {
    if (jwk?.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.kid !== "string" || typeof jwk.x !== "string") continue;
    try {
      keys.set(jwk.kid, createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: jwk.x }, format: "jwk" }));
    } catch {
      // A malformed key is skipped; the others still load.
    }
  }
  return keys;
}

/**
 * Invid.au's public keys. `source` is the JWKS address, or a file path for a
 * development server that trusts a local key. `bundled` is the copy shipped
 * with the package, used until the first fetch succeeds.
 */
export class PassKeys {
  private keys = new Map<string, KeyObject>();
  private fetchedAt = 0;
  private triedAt = 0;
  private loading?: Promise<void>;
  private readonly source: string;

  constructor(source: string = DEFAULT_KEYS_URL, bundled?: string) {
    this.source = source;
    if (bundled) {
      try {
        this.keys = importKeys(JSON.parse(readFileSync(bundled, "utf8")));
      } catch {
        // No bundled copy; the first connection fetches the keys.
      }
    }
  }

  private async load(): Promise<void> {
    this.triedAt = Date.now();
    try {
      let document: unknown;
      if (/^https?:\/\//.test(this.source)) {
        const response = await fetch(this.source, { signal: AbortSignal.timeout(10_000), redirect: "error" });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        document = await response.json();
      } else {
        document = JSON.parse(readFileSync(this.source, "utf8"));
      }
      const keys = importKeys(document);
      if (keys.size === 0) throw new Error("no usable keys");
      this.keys = keys;
      this.fetchedAt = Date.now();
    } catch (error) {
      log.warn("identity", `Could not load Invid's voice keys from ${this.source}: ${(error as Error).message}`);
    }
  }

  async get(kid: string): Promise<KeyObject | undefined> {
    const now = Date.now();
    const stale = now - this.fetchedAt > KEYS_MAX_AGE_MS;
    if ((stale || !this.keys.has(kid)) && now - this.triedAt > KEYS_RETRY_MS) {
      this.loading ??= this.load().finally(() => { this.loading = undefined; });
      // Stale keys still verify; only a missing one has to wait.
      if (!this.keys.has(kid)) await this.loading;
    }
    return this.keys.get(kid);
  }
}

/** Passes seen until they expire, so one cannot be presented twice. */
const seen = new Map<string, number>();

function decodePart(part: string): Record<string, unknown> {
  const value: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  if (!value || typeof value !== "object") throw new Error("not an object");
  return value as Record<string, unknown>;
}

/** Checks a voice pass and returns who it names. Throws PassError otherwise. */
export async function verifyPass(pass: unknown, serverId: string, keys: PassKeys, now = Date.now()): Promise<Identity> {
  if (typeof pass !== "string" || pass.length > 4096) throw new PassError("The voice pass is missing.");
  const parts = pass.split(".");
  if (parts.length !== 3) throw new PassError("The voice pass is malformed.");
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = decodePart(parts[0]);
    claims = decodePart(parts[1]);
  } catch {
    throw new PassError("The voice pass is malformed.");
  }
  if (header.alg !== "EdDSA" || typeof header.kid !== "string") throw new PassError("The voice pass uses an unsupported signature.");
  const key = await keys.get(header.kid);
  if (!key) throw new PassError("The voice pass was signed with a key this server does not know.");
  const signature = Buffer.from(parts[2], "base64url");
  if (!verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, signature)) throw new PassError("The voice pass signature is wrong.");

  const seconds = now / 1000;
  const { iss, aud, sub, name, avatar, exp, iat, jti } = claims;
  if (iss !== PASS_ISSUER) throw new PassError("The voice pass was not issued by Invid.");
  if (aud !== serverId) throw new PassError("The voice pass is for a different server.");
  if (typeof exp !== "number" || exp + LEEWAY_SECONDS < seconds) throw new PassError("The voice pass has expired.");
  if (typeof iat !== "number" || iat - LEEWAY_SECONDS > seconds) throw new PassError("The voice pass is not valid yet.");
  const id = Number(sub);
  if (typeof sub !== "string" || !Number.isSafeInteger(id) || id <= 0) throw new PassError("The voice pass names no account.");
  if (typeof name !== "string" || !name || name.length > 64) throw new PassError("The voice pass names no account.");
  if (typeof jti !== "string" || !jti) throw new PassError("The voice pass is malformed.");

  for (const [old, expiry] of seen) if (expiry < seconds) seen.delete(old);
  if (seen.has(jti)) throw new PassError("The voice pass was already used.");
  seen.set(jti, exp + LEEWAY_SECONDS);

  const picture = typeof avatar === "string" && /^https:\/\//.test(avatar) && avatar.length <= 512 ? avatar : null;
  return { id, username: name, avatar: picture };
}

// Passwords
//
// Stored as `scrypt$N=<N>,r=<r>,p=<p>$<salt>$<hash>` (base64url). Hashes from
// before the parameters were written down, `scrypt$<salt>$<hash>`, used Node's
// defaults (N=2^14, r=8, p=1) and still verify with those.

export interface ScryptCost {
  N: number;
  r: number;
  p: number;
}

/** Node's defaults, which hashes without parameters were made with. */
const LEGACY_COST: ScryptCost = { N: 2 ** 14, r: 8, p: 1 };
/** The server password is checked on every connect, so it stays cheap enough not to stall the server. */
export const SERVER_PASSWORD_COST: ScryptCost = LEGACY_COST;
/** The panel password guards everything: 128 MiB and a few hundred milliseconds a guess. */
export const PANEL_PASSWORD_COST: ScryptCost = { N: 2 ** 17, r: 8, p: 1 };

const scryptOptions = (cost: ScryptCost) => ({ ...cost, maxmem: 256 * cost.N * cost.r + 1024 * 1024 });

export function hashPassword(password: string, cost: ScryptCost = SERVER_PASSWORD_COST): string {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, 32, scryptOptions(cost));
  return `scrypt$N=${cost.N},r=${cost.r},p=${cost.p}$${salt.toString("base64url")}$${hash.toString("base64url")}`;
}

/** A stored hash's parts, or null when it is not one of ours or asks for an absurd cost. */
function parseHash(stored: string): { cost: ScryptCost; salt: Buffer; expected: Buffer } | null {
  const parts = stored.split("$");
  if (parts[0] !== "scrypt" || (parts.length !== 3 && parts.length !== 4)) return null;
  let cost = LEGACY_COST;
  if (parts.length === 4) {
    const match = /^N=(\d+),r=(\d+),p=(\d+)$/.exec(parts[1]);
    if (!match) return null;
    cost = { N: Number(match[1]), r: Number(match[2]), p: Number(match[3]) };
    if (cost.N < 2 || cost.N > 2 ** 20 || (cost.N & (cost.N - 1)) !== 0 || cost.r < 1 || cost.r > 32 || cost.p < 1 || cost.p > 16) return null;
  }
  const [salt, hash] = parts.slice(-2);
  if (!salt || !hash) return null;
  return { cost, salt: Buffer.from(salt, "base64url"), expected: Buffer.from(hash, "base64url") };
}

/** Checks a password against a stored hash, by the cost it was made with. Blocks; see checkPasswordAsync. */
export function checkPassword(password: unknown, stored: string): boolean {
  const parsed = parseHash(stored);
  if (typeof password !== "string" || !parsed || parsed.expected.length === 0) return false;
  const given = scryptSync(password, parsed.salt, parsed.expected.length, scryptOptions(parsed.cost));
  return timingSafeEqual(given, parsed.expected);
}

/** checkPassword off the main thread, for costly hashes such as the panel's. */
export async function checkPasswordAsync(password: unknown, stored: string): Promise<boolean> {
  const parsed = parseHash(stored);
  if (typeof password !== "string" || !parsed || parsed.expected.length === 0) return false;
  const given = await new Promise<Buffer>((resolve, reject) => {
    scrypt(password, parsed.salt, parsed.expected.length, scryptOptions(parsed.cost), (error, key) => (error ? reject(error) : resolve(key)));
  });
  return timingSafeEqual(given, parsed.expected);
}

export function sameText(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

export const randomToken = (bytes = 32) => randomBytes(bytes).toString("base64url");

// Permissions. One role exists today (admin, with "*"); the actions are named
// so later roles can hold some of them.

export type Action =
  | "channel.manage"
  | "member.kick"
  | "member.move"
  | "member.mute"
  | "member.ban"
  | "role.grant"
  | "message.moderate"
  | "file.manage";

export function can(permissions: string[], action: Action): boolean {
  return permissions.includes("*") || permissions.includes(action);
}

/** Slows password guessing: `max` failures per address inside `windowMs`. */
export class Attempts {
  private readonly failures = new Map<string, number[]>();
  private readonly max: number;
  private readonly windowMs: number;

  constructor(max = 8, windowMs = 10 * 60_000) {
    this.max = max;
    this.windowMs = windowMs;
  }

  blocked(who: string, now = Date.now()): boolean {
    const recent = (this.failures.get(who) ?? []).filter((at) => now - at < this.windowMs);
    if (recent.length) this.failures.set(who, recent);
    else this.failures.delete(who);
    return recent.length >= this.max;
  }

  fail(who: string, now = Date.now()): void {
    this.failures.set(who, [...(this.failures.get(who) ?? []), now]);
  }

  clear(who: string): void {
    this.failures.delete(who);
  }
}
