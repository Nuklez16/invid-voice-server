// Shape checks for end-to-end encryption (docs/e2ee.md). The server is only a
// delivery service: it checks that bundles, commits and sealed text are well
// formed and that signatures verify against the public keys it holds, then
// stores and relays them. It never sees a key that decrypts anything.

import { createHash, createPublicKey, verify } from "node:crypto";
import { refuse } from "./refusal.ts";
import type { CommitHeader, DeviceBundle, Sealed, Wrap } from "./store.ts";

/** Sizes in bytes, decoded. */
export const SIZES = { deviceId: 16, x25519: 32, mlkem: 1184, ed25519: 32, sig: 64, kem: 1088, iv: 12, wrapCt: 48 };
/** The most wraps one commit carries; larger groups send a commit and then shares. */
export const WRAPS_MAX = 1000;
/** A sealed message's ciphertext, as base64url characters. */
export const SEALED_CT_MAX = 16 * 1024;
/** A sealed channel file record (`meta`), as base64url characters of its ciphertext. */
export const META_CT_MAX = 2 * 1024;

const B64URL = /^[A-Za-z0-9_-]*$/;

/** A base64url value (no padding) of `bytes` bytes, or between `[min, max]`. */
export function b64(value: unknown, bytes: number | [number, number], what: string): string {
  const [min, max] = Array.isArray(bytes) ? bytes : [bytes, bytes];
  if (typeof value !== "string" || value.length > Math.ceil((max * 4) / 3) || !B64URL.test(value)) {
    return refuse("invalid", `${what} is not valid base64url.`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length < min || decoded.length > max || decoded.toString("base64url") !== value) {
    return refuse("invalid", `${what} has the wrong length.`);
  }
  return value;
}

const integer = (value: unknown, min: number, what: string): number =>
  Number.isSafeInteger(value) && Number(value) >= min ? Number(value) : refuse("invalid", `${what} is not valid.`);

const object = (value: unknown, what: string): Record<string, unknown> =>
  value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : refuse("invalid", `${what} is missing.`);

/** Checks an Ed25519 signature made by the raw public key `publicKey` (base64url). */
export function verifySignature(publicKey: string, data: Buffer, signature: string): boolean {
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: publicKey }, format: "jwk" });
    return verify(null, data, key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

export function bundleSignedBytes(bundle: Omit<DeviceBundle, "sig">): Buffer {
  return Buffer.from(`invid-e2ee-device-v1\n${JSON.stringify([bundle.v, bundle.userId, bundle.deviceId, bundle.x25519, bundle.mlkem, bundle.ed25519, bundle.createdAt])}`);
}

/** A device bundle for `userId`, checked and signed by its own key. Unknown fields are dropped. */
export function parseBundle(value: unknown, userId: number): DeviceBundle {
  const input = object(value, "The device bundle");
  if (input.v !== 1) refuse("invalid", "This server understands device bundles of version 1.");
  if (input.userId !== userId) refuse("forbidden", "A device bundle can only be registered for your own account.");
  const bundle: DeviceBundle = {
    v: 1,
    userId,
    deviceId: b64(input.deviceId, SIZES.deviceId, "The device id"),
    x25519: b64(input.x25519, SIZES.x25519, "The X25519 key"),
    mlkem: b64(input.mlkem, SIZES.mlkem, "The ML-KEM key"),
    ed25519: b64(input.ed25519, SIZES.ed25519, "The Ed25519 key"),
    createdAt: integer(input.createdAt, 0, "The bundle's time"),
    sig: b64(input.sig, SIZES.sig, "The bundle's signature"),
  };
  if (!verifySignature(bundle.ed25519, bundleSignedBytes(bundle), bundle.sig)) refuse("invalid", "The device bundle's signature is wrong.");
  return bundle;
}

function parseWrap(value: unknown): Wrap {
  const input = object(value, "A wrap");
  return {
    device: b64(input.device, SIZES.deviceId, "A wrap's device"),
    eph: b64(input.eph, SIZES.x25519, "A wrap's ephemeral key"),
    kem: b64(input.kem, SIZES.kem, "A wrap's ML-KEM ciphertext"),
    iv: b64(input.iv, SIZES.iv, "A wrap's IV"),
    ct: b64(input.ct, SIZES.wrapCt, "A wrap's ciphertext"),
  };
}

/** `[[device, b64(SHA-256(eph ‖ kem ‖ iv ‖ ct))], ...]` sorted by device in plain string (code unit) order. */
export function commitPairs(wraps: Wrap[]): [string, string][] {
  return wraps
    .map((wrap): [string, string] => [wrap.device, createHash("sha256").update(Buffer.concat([wrap.eph, wrap.kem, wrap.iv, wrap.ct].map((part) => Buffer.from(part, "base64url")))).digest("base64url")])
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
}

export function commitSignedBytes(header: Omit<CommitHeader, "sig">): Buffer {
  return Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify([header.scope, header.channelId, header.epoch, header.sender, header.createdAt, header.pairs])}`);
}

/**
 * A commit's shape: its signed header and its wraps. `pairs` must list every
 * wrap, strictly sorted by device, each with the hash of that wrap. The
 * signature is checked by the caller, who knows the sender's key.
 */
export function parseCommit(value: unknown): { header: CommitHeader; wraps: Wrap[]; share: boolean } {
  const input = object(value, "The commit");
  if (input.scope !== "text" && input.scope !== "voice") refuse("invalid", "A commit's scope is text or voice.");
  if (typeof input.channelId !== "string" || input.channelId.length > 64) refuse("invalid", "The commit names no channel.");
  if (!Array.isArray(input.wraps) || input.wraps.length === 0 || input.wraps.length > WRAPS_MAX) {
    refuse("invalid", `A commit carries 1 to ${WRAPS_MAX} wraps.`);
  }
  const wraps = (input.wraps as unknown[]).map(parseWrap);
  if (new Set(wraps.map((wrap) => wrap.device)).size !== wraps.length) refuse("invalid", "A commit has two wraps for one device.");
  const pairs = input.pairs;
  if (!Array.isArray(pairs) || pairs.length !== wraps.length
    || !pairs.every((pair) => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === "string" && typeof pair[1] === "string")) {
    refuse("invalid", "A commit lists a signed hash for each of its wraps in pairs.");
  }
  const listed = pairs as [string, string][];
  for (let index = 1; index < listed.length; index += 1) {
    if (!(listed[index - 1][0] < listed[index][0])) refuse("invalid", "A commit's pairs must be sorted by device.");
  }
  const computed = commitPairs(wraps);
  if (computed.some(([device, hash], index) => listed[index][0] !== device || listed[index][1] !== hash)) {
    refuse("invalid", "A wrap does not match its signed hash.");
  }
  const header: CommitHeader = {
    scope: input.scope as CommitHeader["scope"],
    channelId: input.channelId as string,
    epoch: integer(input.epoch, 1, "The commit's epoch"),
    sender: b64(input.sender, SIZES.deviceId, "The commit's sender"),
    createdAt: integer(input.createdAt, 0, "The commit's time"),
    pairs: computed,
    sig: b64(input.sig, SIZES.sig, "The commit's signature"),
  };
  return { header, wraps, share: input.share === true };
}

/** Text sealed by an app: a message (`sealed`) or a channel file record (`meta`). */
export function parseSealed(value: unknown, ctMax: number, what: string): Sealed {
  const input = object(value, what);
  return {
    epoch: integer(input.epoch, 1, `${what}'s epoch`),
    device: b64(input.device, SIZES.deviceId, `${what}'s device`),
    iv: b64(input.iv, SIZES.iv, `${what}'s IV`),
    // At least the 16-byte GCM tag.
    ct: b64(input.ct, [16, Math.floor((ctMax * 3) / 4)], `${what}'s ciphertext`),
  };
}
