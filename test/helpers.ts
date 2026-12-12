// A stand-in for Invid.au: makes a signing key, a JWKS file the server can
// trust, and voice passes signed the way services/voice/voicePassService.js
// on the site signs them.

import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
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
