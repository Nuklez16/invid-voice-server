// The history device (docs/e2ee.md, "History for newcomers"): when the
// operator turns it on, the server holds one device of its own, `userId` 0,
// that apps wrap every text epoch for. When someone lacks older epochs the
// server unwraps them with this device and shares them, signed by it. This is
// the one place the server holds keys that can read text history, and only
// while the operator has chosen it.

import {
  createCipheriv, createDecipheriv, createHmac, createPrivateKey, createPublicKey, decapsulate, diffieHellman,
  encapsulate, generateKeyPairSync, randomBytes, sign, type KeyObject,
} from "node:crypto";
import { bundleSignedBytes, commitPairs, commitSignedBytes } from "./e2ee.ts";
import type { CommitHeader, DeviceBundle, Wrap } from "./store.ts";

/** What the server stores for its history device: the public bundle and the private keys (PKCS#8, base64url). */
export interface HistoryKeys {
  bundle: DeviceBundle;
  x25519: string;
  mlkem: string;
  ed25519: string;
}

/** Who a wrap is between, which its key derivation and AAD are bound to. */
export interface WrapContext {
  scope: "text" | "voice";
  channelId: string;
  epoch: number;
  sender: string;
}

const pkcs8 = (key: KeyObject) => key.export({ format: "der", type: "pkcs8" }).toString("base64url");
const privateKey = (value: string) => createPrivateKey({ key: Buffer.from(value, "base64url"), format: "der", type: "pkcs8" });

export function createHistoryDevice(createdAt = Date.now()): HistoryKeys {
  const x = generateKeyPairSync("x25519");
  const kem = generateKeyPairSync("ml-kem-768");
  const ed = generateKeyPairSync("ed25519");
  const unsigned = {
    v: 1 as const,
    userId: 0,
    deviceId: randomBytes(16).toString("base64url"),
    x25519: x.publicKey.export({ format: "jwk" }).x!,
    mlkem: (kem.publicKey.export({ format: "jwk" }) as { pub: string }).pub,
    ed25519: ed.publicKey.export({ format: "jwk" }).x!,
    createdAt,
  };
  const bundle: DeviceBundle = { ...unsigned, sig: sign(null, bundleSignedBytes(unsigned), ed.privateKey).toString("base64url") };
  return { bundle, x25519: pkcs8(x.privateKey), mlkem: pkcs8(kem.privateKey), ed25519: pkcs8(ed.privateKey) };
}

/** HKDF-SHA-384 (RFC 5869) from HMAC, with an empty salt: Node's hkdf refuses an `info` over 1024 bytes, and a wrap's is about 1.2 KB. */
export function hkdf384(ikm: Buffer, info: Buffer, length = 32): Buffer {
  const prk = createHmac("sha384", Buffer.alloc(48)).update(ikm).digest();
  const blocks: Buffer[] = [];
  let previous = Buffer.alloc(0);
  for (let counter = 1; blocks.length * 48 < length; counter += 1) {
    previous = createHmac("sha384", prk).update(Buffer.concat([previous, info, Buffer.from([counter])])).digest();
    blocks.push(previous);
  }
  prk.fill(0);
  return Buffer.concat(blocks).subarray(0, length);
}

function wrapInfo(context: WrapContext, recipient: string, eph: Buffer, kem: Buffer): Buffer {
  const head = JSON.stringify([context.scope, context.channelId, context.epoch, context.sender, recipient]);
  return Buffer.concat([Buffer.from(`invid-e2ee-wrap-v1\0${head}`), eph, kem]);
}

const x25519Public = (raw: string) => createPublicKey({ key: { kty: "OKP", crv: "X25519", x: raw }, format: "jwk" });

/** Wraps a 32-byte secret for `recipient` (hybrid X25519 + ML-KEM-768, HKDF-SHA-384, AES-256-GCM). */
export function wrapSecret(secret: Buffer, recipient: DeviceBundle, context: WrapContext): Wrap {
  const eph = generateKeyPairSync("x25519");
  const ss1 = diffieHellman({ privateKey: eph.privateKey, publicKey: x25519Public(recipient.x25519) });
  const mlkem = createPublicKey({ key: { kty: "AKP", alg: "ML-KEM-768", pub: recipient.mlkem }, format: "jwk" } as never);
  const { ciphertext: kem, sharedKey: ss2 } = encapsulate(mlkem);
  const ephPublic = Buffer.from(eph.publicKey.export({ format: "jwk" }).x!, "base64url");
  const info = wrapInfo(context, recipient.deviceId, ephPublic, kem);
  const key = hkdf384(Buffer.concat([ss1, ss2]), info);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv).setAAD(info);
  const ct = Buffer.concat([cipher.update(secret), cipher.final(), cipher.getAuthTag()]);
  ss1.fill(0);
  ss2.fill(0);
  key.fill(0);
  return { device: recipient.deviceId, eph: ephPublic.toString("base64url"), kem: kem.toString("base64url"), iv: iv.toString("base64url"), ct: ct.toString("base64url") };
}

/** Opens a wrap addressed to the history device. Throws when anything was altered. */
export function unwrapSecret(keys: HistoryKeys, wrap: Wrap, context: WrapContext): Buffer {
  if (wrap.device !== keys.bundle.deviceId) throw new Error("That wrap is for another device.");
  const eph = Buffer.from(wrap.eph, "base64url");
  const kem = Buffer.from(wrap.kem, "base64url");
  const sealed = Buffer.from(wrap.ct, "base64url");
  const ss1 = diffieHellman({ privateKey: privateKey(keys.x25519), publicKey: x25519Public(wrap.eph) });
  const ss2 = decapsulate(privateKey(keys.mlkem), kem);
  const info = wrapInfo(context, keys.bundle.deviceId, eph, kem);
  const key = hkdf384(Buffer.concat([ss1, ss2]), info);
  ss1.fill(0);
  ss2.fill(0);
  const decipher = createDecipheriv("aes-256-gcm", key, Buffer.from(wrap.iv, "base64url")).setAAD(info);
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  const secret = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]);
  key.fill(0);
  return secret;
}

/** A share of text epoch `epoch` for `recipient`, signed by the history device. */
export function historyShare(keys: HistoryKeys, channelId: string, epoch: number, secret: Buffer, recipient: DeviceBundle): { header: CommitHeader; wraps: Wrap[] } {
  const sender = keys.bundle.deviceId;
  const wraps = [wrapSecret(secret, recipient, { scope: "text", channelId, epoch, sender })];
  const unsigned = { scope: "text" as const, channelId, epoch, sender, createdAt: Date.now(), pairs: commitPairs(wraps) };
  const sig = sign(null, commitSignedBytes(unsigned), privateKey(keys.ed25519)).toString("base64url");
  return { header: { ...unsigned, sig }, wraps };
}
