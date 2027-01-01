// Node 24, openssl and a built invid-control. Optional second executable
// exercises the desktop core with the same database identity and TLS pin.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Store } from "../../../src/store.ts";

const { version } = JSON.parse(readFileSync(new URL("../../../package.json", import.meta.url), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "invid-discovery-"));
const db = join(dir, "voice.db");
const cert = join(dir, "chain.pem");
const key = join(dir, "key.pem");
let child;
try {
  const store = new Store(db);
  const serverId = store.serverId;
  store.setSetting("serverName", "Local test");
  store.setSetting("maxUsers", "96");
  store.setSetting("serverPassword", "fixture-only");
  store.close();
  const original = readFileSync(db);
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
    "-keyout", key, "-out", cert], { stdio: "ignore" });
  const ca = readFileSync(cert);
  child = spawn(process.argv[2], ["serve-discovery", db, cert, key], { stdio: ["ignore", "pipe", "inherit"] });
  const [address] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
  assert.match(String(address), /^127\.0\.0\.1:\d+\n$/);
  const port = Number(String(address).split(":")[1]);
  const host = "127.0.0.1";
  function call(options = {}) {
    return new Promise((resolve, reject) => {
      request({ host, port, ca, agent: false, path: "/api/info", minVersion: "TLSv1.3",
        ecdhCurve: "X25519MLKEM768", signal: AbortSignal.timeout(5000), ...options }, res => {
        let body = "";
        res.on("data", chunk => { body += chunk; });
        res.on("error", reject);
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
      }).on("error", reject).end();
    });
  }
  const res = await call();
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body), { protocol: 2, serverId, name: "Local test",
    passwordRequired: true, online: 0, maxUsers: 96, version, features: ["categories", "channel.description", "channel.limit", "members.list", "member.leave", "category.image", "share.viewers", "channel.password", "poll.create", "watch", "watch.stop", "member.gone", "share.feedback", "voice.red", "watch.sync", "channel.afk", "link.preview", "member.nickname", "member.status", "invite", "invite.member", "voice.record", "voice.priority", "voice.whisper", "watch.twitch", "server.address", "invite.open", "client.info", "server.icon", "server.update", "voice.device", "webhook", "bot", "command"] });
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal((await call({ method: "OPTIONS" })).status, 204);
  assert.equal((await call({ method: "POST", path: "/api/session" })).status, 404);
  await assert.rejects(call({ ecdhCurve: "X25519" }), /handshake failure|no suitable key share/i);
  await assert.rejects(call({ minVersion: "TLSv1.2", maxVersion: "TLSv1.2", ecdhCurve: "X25519" }), /protocol version/i);
  await assert.rejects(call({ ciphers: "TLS_AES_128_GCM_SHA256" }), /handshake failure/i);
  if (process.argv[3]) {
    const pin = new X509Certificate(ca).fingerprint256;
    const probe = extra => execFileSync(process.argv[3], {
      input: JSON.stringify([{ host, port, serverId, pin, name: "Test", ...extra }]),
      timeout: 15000, encoding: "utf8",
    }).trim();
    assert.equal(probe({}), "0 96 true");
    assert.equal(probe({ pin: undefined }), "Untrusted");
    assert.equal(probe({ pin: "aa".repeat(32) }), "Identity(ChangedCertificate)");
    assert.equal(probe({ serverId: "changed" }), "Identity(ChangedServer)");
  }
  assert.deepEqual(readFileSync(db), original);
  console.log("Discovery and TLS policy passed");
} finally {
  if (child?.pid && child.exitCode === null && child.signalCode === null) {
    child.kill();
    await once(child, "exit");
  }
  rmSync(dir, { recursive: true, force: true });
}
