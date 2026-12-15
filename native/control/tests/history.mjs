// The history device on the native server: a device the 1.0.0 server made
// keeps working after the upgrade, a newcomer gets older text epochs at once,
// signed by it, and turning it off and on again from the panel deletes it and
// makes a new one that the apps fill again.
//   node history.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { createHistoryDevice, unwrapSecret, wrapSecret } from "../../../src/history.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-history-"));
const data = join(dir, "data");
const issuer = makeIssuer();
const peers = [];
let child;
async function freePort() {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  probe.close();
  return port;
}
const cli = (...args) => {
  const done = spawnSync(program, ["--data", data, ...args], { encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  return done.stdout.trim();
};
const secretOf = () => {
  const db = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
  try {
    return db.prepare("SELECT value FROM settings WHERE key='secret.historyDevice'").get()?.value;
  } finally {
    db.close();
  }
};
/** A real commit: the secret wrapped for each recipient bundle, signed by `device`. */
function commitFor(device, channelId, epoch, secret, recipients, share = false) {
  const sender = device.deviceId;
  const wraps = recipients.map(bundle => wrapSecret(secret, bundle, { scope: "text", channelId, epoch, sender }));
  const pairs = wraps
    .map(wrap => [wrap.device, createHash("sha256").update(Buffer.concat([wrap.eph, wrap.kem, wrap.iv, wrap.ct].map(part => Buffer.from(part, "base64url")))).digest("base64url")])
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  const createdAt = Date.now();
  const signed = Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify(["text", channelId, epoch, sender, createdAt, pairs])}`);
  return { scope: "text", channelId, epoch, sender, createdAt, pairs, wraps, sig: sign(null, signed, device.privateKey).toString("base64url"), ...(share ? { share: true } : {}) };
}
/** Checks a share from the history device and opens it as its recipient. */
function openShare(commit, history, recipient) {
  const { sig, wraps, ...header } = commit;
  const signed = Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify([header.scope, header.channelId, header.epoch, header.sender, header.createdAt, header.pairs])}`);
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: history.ed25519 }, format: "jwk" });
  assert.equal(header.sender, history.deviceId);
  assert(verify(null, signed, key, Buffer.from(sig, "base64url")), "the share's signature is not the history device's");
  assert.equal(wraps.length, 1);
  return unwrapSecret(recipient.keys, wraps[0], { scope: "text", channelId: header.channelId, epoch: header.epoch, sender: header.sender });
}

try {
  // A server that ran 1.0.0 with the history device on.
  mkdirSync(data);
  const [clientPort, panelPort] = [await freePort(), await freePort()];
  const old = createHistoryDevice();
  const store = new Store(join(data, "voice.db"));
  store.setSetting("historyEscrow", "1");
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  store.secret("historyDevice", () => JSON.stringify(old));
  store.close();
  const code = cli("setup-code");
  const log = [];
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
  createInterface({ input: child.stdout }).on("line", line => log.push(line));
  for (const end = Date.now() + 15000; !log.some(line => line.includes("Web panel: ")); await sleep(50)) assert(Date.now() < end, log.join("\n"));
  const cert = readFileSync(join(data, "tls/self-signed.crt"), "utf8");
  assert.equal(JSON.parse(secretOf()).bundle.deviceId, old.bundle.deviceId, "the 1.0.0 history device was replaced");

  let cookie = "";
  async function api(method, path, body) {
    const response = await fetch(`http://127.0.0.1:${panelPort}/api${path}`, { method,
      headers: { ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(cookie ? { Cookie: cookie } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const set = response.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    return { status: response.status, ...(await response.json()) };
  }
  assert.equal((await api("POST", "/setup", { code, password: "correct horse battery" })).ok, true);
  const https = (method, path, body) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: clientPort, path, method, ca: cert, agent: false, servername: "localhost",
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, ...JSON.parse(text) }));
    }).on("error", reject);
    req.end(body && JSON.stringify(body));
  });
  const info = await https("GET", "/api/info");
  async function connect(id, name) {
    const device = makeDevice(id);
    const grant = await https("POST", "/api/session", { pass: issuer.pass(info.serverId, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    peers.push(process);
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { device,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          pending ??= lines.next();
          const result = await Promise.race([pending, sleep(Math.max(1, end - Date.now()), null, { ref: false })]);
          if (result) pending = undefined;
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.devices)).slice(-700)}`);
          seen.push(JSON.parse(result.value));
        }
      },
      async ask(record) {
        const id = ++n;
        client.send({ id, ...record });
        return client.next(r => r.re === id);
      },
    };
    client.send({ cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.channels = (await client.next(r => r.event === "channels")).channels;
    client.history = (await client.next(r => r.event === "history")).history;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }

  // The 1.0.0 history device is offered to the apps unchanged.
  const ana = await connect(1, "ana");
  assert.deepEqual(ana.history, old.bundle);
  const lobby = ana.channels[0].id;
  const first = randomBytes(32);
  const made = await ana.ask({ op: "e2ee.commit", commit: commitFor(ana.device, lobby, 1, first, [ana.device.bundle, old.bundle]) });
  assert.deepEqual([made.created, [...made.stored].sort()], [true, [ana.device.deviceId, old.bundle.deviceId].sort()], JSON.stringify(made));

  // A newcomer gets epoch 1 at once, shared and signed by the history device.
  const ben = await connect(2, "ben");
  const keys = await ben.ask({ op: "e2ee.keys", channelId: lobby });
  assert.equal(keys.latest, 1);
  assert.equal(keys.epochs.length, 1, JSON.stringify(keys));
  assert(openShare(keys.epochs[0], old.bundle, ben.device).equals(first), "the share does not open to the epoch's key");
  assert(openShare((await ben.next(r => r.event === "e2ee.commit")).commit, old.bundle, ben.device).equals(first));
  // Asked again, nothing new is made.
  assert.equal((await ben.ask({ op: "e2ee.keys", channelId: lobby })).epochs.length, 1);

  // Off from the panel: its keys and wraps go, and the apps are told.
  assert.equal((await api("PUT", "/settings", { historyEscrow: false })).ok, true);
  assert.equal((await ana.next(r => r.event === "history")).history, null);
  assert.equal(secretOf(), undefined);
  const db = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
  assert.equal(db.prepare("SELECT count(*) AS n FROM epoch_wraps WHERE device_id=?").get(old.bundle.deviceId).n, 0);
  db.close();
  // Without it, a newcomer waits for an app to share.
  const cy = await connect(3, "cy");
  assert.equal(cy.history, null);
  assert.deepEqual((await cy.ask({ op: "e2ee.keys", channelId: lobby })).epochs, []);
  const asked = await ana.next(r => r.event === "e2ee.need" && r.device === cy.device.deviceId);
  assert.deepEqual(asked.epochs, [1]);

  // On again: a new device, made here, that the apps fill.
  assert.equal((await api("PUT", "/settings", { historyEscrow: true })).ok, true);
  const fresh = (await ana.next(r => r.event === "history")).history;
  assert(fresh && fresh.deviceId !== old.bundle.deviceId && fresh.userId === 0);
  const need = await ana.next(r => r.event === "e2ee.need" && r.device === fresh.deviceId);
  assert.deepEqual([need.channelId, need.epochs], [lobby, [1]]);
  const shared = await ana.ask({ op: "e2ee.commit", commit: commitFor(ana.device, lobby, 1, first, [fresh], true) });
  assert.deepEqual(shared.stored, [fresh.deviceId], JSON.stringify(shared));
  // Its stored keys are in the form 1.0.0 reads.
  const stored = JSON.parse(secretOf());
  assert.deepEqual(stored.bundle, fresh);
  const probe = randomBytes(32);
  const context = { scope: "text", channelId: "x", epoch: 9, sender: ana.device.deviceId };
  assert(unwrapSecret(stored, wrapSecret(probe, fresh, context), context).equals(probe), "1.0.0 cannot open with the native server's history keys");
  // And it shares with the next newcomer.
  const dee = await connect(4, "dee");
  assert.deepEqual(dee.history, fresh);
  const got = await dee.ask({ op: "e2ee.keys", channelId: lobby });
  assert(openShare(got.epochs[0], fresh, dee.device).equals(first));

  // After a restart it is the same device.
  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  assert.deepEqual(JSON.parse(secretOf()).bundle, fresh);
  console.log("The history device carried over from 1.0.0, shared history, and was removed and made again from the panel");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
