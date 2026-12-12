// A stand-in for Invid.au: makes a signing key, a JWKS file the server can
// trust, and voice passes signed the way services/voice/voicePassService.js
// on the site signs them.

import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, type KeyObject } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface Issuer {
  keysFile: string;
  pass(serverId: string, user: { id: number; name: string; avatar?: string | null }, change?: Record<string, unknown>): string;
}

export function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), `invid-voice-${prefix}-`));
}

export function makeIssuer(): Issuer {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const kid = createHash("sha256").update(Buffer.from(jwk.x!, "base64url")).digest("hex").slice(0, 16);
  const keysFile = join(tempDir("keys"), "keys.json");
  writeFileSync(keysFile, JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", x: jwk.x, kid, use: "sig", alg: "EdDSA" }] }));
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return {
    keysFile,
    pass(serverId, user, change = {}) {
      const now = Math.floor(Date.now() / 1000);
      const head = part({ alg: "EdDSA", typ: "JWT", kid });
      const body = part({
        iss: "https://invid.au", aud: serverId, sub: String(user.id), name: user.name, avatar: user.avatar ?? null,
        iat: now, exp: now + 60, jti: randomUUID(), ...change,
      });
      return `${head}.${body}.${sign(null, Buffer.from(`${head}.${body}`), privateKey).toString("base64url")}`;
    },
  };
}

// End-to-end encryption, as an app would do it (docs/e2ee.md). The server
// never decrypts, so wraps and ciphertexts are random bytes of the right size;
// only the signatures are real.

const random = (bytes: number) => randomBytes(bytes).toString("base64url");

export interface TestDevice {
  deviceId: string;
  bundle: Record<string, unknown>;
  privateKey: KeyObject;
  /** The device's keys in the form src/history.ts takes, to open wraps addressed to it. */
  keys: { bundle: any; x25519: string; mlkem: string; ed25519: string };
}

const pkcs8 = (key: KeyObject) => key.export({ format: "der", type: "pkcs8" }).toString("base64url");

/** A device with real keys, as an app makes one; `change` alters the bundle before it is signed. */
export function makeDevice(userId: number, change: Record<string, unknown> = {}): TestDevice {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const x = generateKeyPairSync("x25519");
  const kem = generateKeyPairSync("ml-kem-768");
  const fields = {
    v: 1, userId, deviceId: random(16), x25519: x.publicKey.export({ format: "jwk" }).x!,
    mlkem: (kem.publicKey.export({ format: "jwk" }) as { pub: string }).pub, ed25519: publicKey.export({ format: "jwk" }).x!,
    createdAt: Date.now(), ...change,
  };
  const signed = Buffer.from(`invid-e2ee-device-v1\n${JSON.stringify([fields.v, fields.userId, fields.deviceId, fields.x25519, fields.mlkem, fields.ed25519, fields.createdAt])}`);
  const bundle = { ...fields, sig: sign(null, signed, privateKey).toString("base64url") };
  return { deviceId: fields.deviceId, privateKey, bundle, keys: { bundle, x25519: pkcs8(x.privateKey), mlkem: pkcs8(kem.privateKey), ed25519: pkcs8(privateKey) } };
}

/** A signed commit from `device` wrapping a (pretend) epoch secret for `recipients`. */
export function makeCommit(device: TestDevice, scope: "text" | "voice", channelId: string, epoch: number, recipients: string[], createdAt = Date.now()) {
  const wraps = recipients.map((recipient) => ({ device: recipient, eph: random(32), kem: random(1088), iv: random(12), ct: random(48) }));
  const pairs = wraps
    .map((wrap) => [wrap.device, createHash("sha256").update(Buffer.concat([wrap.eph, wrap.kem, wrap.iv, wrap.ct].map((part) => Buffer.from(part, "base64url")))).digest("base64url")])
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  const signed = Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify([scope, channelId, epoch, device.deviceId, createdAt, pairs])}`);
  return { scope, channelId, epoch, sender: device.deviceId, createdAt, pairs, wraps, sig: sign(null, signed, device.privateKey).toString("base64url") };
}

/** Sealed text (a message or a file record) as `device` would send it. */
export const makeSealed = (device: TestDevice, epoch: number, ctBytes = 64) => ({ epoch, device: device.deviceId, iv: random(12), ct: random(ctBytes) });
