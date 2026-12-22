// Link previews in channel chat (`link.preview`): a thumbnail uploaded as an
// attachment and named by `previewIds` on `text.send`. It comes back as
// `previews`, never among `attachments`; it is fetched as attachments are,
// goes with its message, can be taken away by an edit, and is swept unsent.
//   node preview.mjs <invid-control> <peer>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { existsSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice, makeCommit } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-preview-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  // Only the crew (ana and ben) can see Chat, and pin there; cy cannot see it.
  const chat = store.createChannel({ name: "Chat", kind: "text" });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  const crew = store.createRole({ name: "Crew", colour: null, permissions: [], mentionable: false, hoist: false });
  store.grantRole(1, crew.id, "fixture");
  store.grantRole(2, crew.id, "fixture");
  store.setOverride(chat.id, "everyone", [], ["channel.view"]);
  store.setOverride(chat.id, crew.id, ["channel.view", "text.manage"], []);
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  /** Starts the server, on `fixed` when restarting it where it was. */
  async function start(fixed) {
    child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
      { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, INVID_VOICE_SWEEP_MS: "500", ...(fixed ? { INVID_STAGED_PORT: String(fixed) } : {}) } });
    const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
    return Number(String(line).split(":")[1]);
  }
  const port = await start();

  const login = body => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path: "/api/session", method: "POST", ca: pair.cert, agent: false,
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, ...JSON.parse(text) }));
    }).on("error", reject);
    req.end(JSON.stringify(body));
  });
  const http = (method, path, { token, headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method, ca: pair.cert, agent: false, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { "Content-Length": body.length } : {}), ...headers },
      signal: AbortSignal.timeout(8000) }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => {
        const data = Buffer.concat(chunks);
        const json = /json/.test(res.headers["content-type"] ?? "") && data.length ? JSON.parse(data) : null;
        resolve({ status: res.statusCode, headers: res.headers, data, json });
      });
    }).on("error", reject);
    req.end(body);
  });

  async function connect(id, name, device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { id, device, token: grant.token, process, seen,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          const left = end - Date.now();
          pending ??= lines.next();
          const result = left > 0 && await Promise.race([pending, sleep(left, null, { ref: false })]);
          if (result) pending = undefined;
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.channels && !r.devices && !r.categories && !r.permissions)).slice(-900)}`);
          seen.push(JSON.parse(result.value));
        }
      },
      async ask(record) {
        const id = ++n;
        client.send({ id, ...record });
        return client.next(r => r.re === id);
      },
      async quiet(matches, wait = 400) {
        try { await client.next(matches, wait); return false; } catch { return true; }
      },
    };
    clients.push(client);
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    client.hello = hello;
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(ana.hello.features.includes("link.preview"));

  // A text key and a confirmed text group for Chat.
  const confirmation = Buffer.alloc(32, 1).toString("base64url");
  const commit = makeCommit(ana.device, "text", chat.id, 1, [ana.device.deviceId, ben.device.deviceId]);
  assert.equal((await ana.ask({ op: "e2ee.commit", commit })).ok, true);
  const prepared = await ana.ask({ op: "text.prepare", channelId: chat.id });
  assert.equal(prepared.ok, true, JSON.stringify(prepared));
  const { generation, roster } = await ana.next(r => r.event === "text.roster" && r.generation === prepared.generation);
  const members = roster.map(r => clients.find(c => c.device.deviceId === r.device));
  assert.deepEqual(members.map(m => m.id).sort(), [1, 2]);
  const [leader, ...rest] = members;
  const step = { channelId: chat.id, generation };
  assert.equal((await leader.ask({ op: "text.package", ...step, package: null })).ok, true);
  for (const m of rest) assert.equal((await m.ask({ op: "text.package", ...step, package: "cGFja2FnZQ" })).ok, true);
  assert.equal((await leader.next(r => r.event === "text.packages" && r.generation === generation)).packages.length, rest.length);
  assert.equal((await leader.ask({ op: "text.welcome", ...step, welcome: "d2VsY29tZQ" })).ok, true);
  for (const m of rest) await m.next(r => r.event === "text.welcome" && r.generation === generation);
  for (const m of members) assert.equal((await m.ask({ op: "text.confirm", ...step, confirmation })).ok, true);
  for (const m of members) await m.next(r => r.event === "text.ready" && r.generation === generation);

  const bytes = n => Buffer.alloc(n, 7).toString("base64url");
  const seal = client => ({ epoch: 1, device: client.device.deviceId, iv: bytes(12), ct: bytes(40), v: 2, generation, mls: bytes(64) });
  const octets = { "Content-Type": "application/octet-stream" };
  const stored = id => existsSync(join(dir, "files", id));
  const upload = async (client, size, kind = "image") => {
    const done = (await http("POST", `/api/attachments?channel=${chat.id}&kind=${kind}`, { token: client.token, body: Buffer.alloc(size, 3), headers: octets })).json;
    assert.equal(done.ok, true, JSON.stringify(done));
    return done.attachment;
  };

  // An old app's message has no `previews` at all.
  const plain = (await ana.ask({ op: "text.send", channelId: chat.id, sealed: seal(ana) })).message;
  assert.equal("previews" in plain, false);
  assert.deepEqual(plain.attachments, []);
  await ben.next(r => r.event === "message" && r.message.id === plain.id);

  // Four attachments and a preview: the preview stands apart.
  const pictures = [];
  for (let i = 0; i < 4; i += 1) pictures.push(await upload(ana, 10 + i));
  const thumb = await upload(ana, 2000);
  const sent = await ana.ask({ op: "text.send", channelId: chat.id, sealed: seal(ana), attachmentIds: pictures.map(p => p.id), previewIds: [thumb.id] });
  assert.equal(sent.ok, true, JSON.stringify(sent));
  const message = sent.message;
  console.log("A message with a preview: " + JSON.stringify(message));
  assert.deepEqual(message.attachments, pictures);
  assert.deepEqual(message.previews, [{ id: thumb.id, kind: "image", type: "application/octet-stream", name: "attachment", size: 2000 }]);
  for (const reader of [ana, ben]) assert.deepEqual((await reader.next(r => r.event === "message" && r.message.id === message.id)).message, message);
  assert(await cy.quiet(r => r.event === "message"));
  const page = await ben.ask({ op: "text.history", channelId: chat.id });
  assert.deepEqual(page.messages.find(m => m.id === message.id), message);
  assert.equal("previews" in page.messages.find(m => m.id === plain.id), false);
  // Replies count only attachments.
  const answer = (await ben.ask({ op: "text.send", channelId: chat.id, sealed: seal(ben), replyTo: message.id })).message;
  assert.equal(answer.replyTo.attachments, 4);
  // Pins carry it too.
  const pinned = await ana.ask({ op: "message.pin", messageId: message.id });
  assert.equal(pinned.ok, true, JSON.stringify(pinned));
  const pins = await ben.ask({ op: "pins.list", channelId: chat.id });
  assert.deepEqual(pins.messages[0].previews, message.previews);

  // Fetched like an attachment: by anyone who can view the channel, nobody else.
  const media = `/api/attachments/${thumb.id}`;
  const fetched = await http("GET", media, { token: ben.token });
  assert.deepEqual([fetched.status, fetched.data.length], [200, 2000]);
  const refused = await http("GET", media, { token: cy.token });
  assert.deepEqual([refused.status, refused.json?.error], [404, "not_found"]);

  // Refusals: each sends nothing.
  const big = await upload(ana, 512 * 1024 + 1);
  const edge = await upload(ana, 512 * 1024);
  const sound = await upload(ana, 100, "audio");
  const bens = await upload(ben, 100);
  const spare = await upload(ana, 100);
  for (const [change, label] of [[{ previewIds: [big.id] }, "too large"], [{ previewIds: [sound.id] }, "not an image"],
    [{ previewIds: [bens.id] }, "someone else's"], [{ previewIds: [thumb.id] }, "already sent"], [{ previewIds: [spare.id, edge.id] }, "two"],
    [{ attachmentIds: [spare.id], previewIds: [spare.id] }, "also an attachment"], [{ previewIds: spare.id }, "not a list"], [{ previewIds: ["nope"] }, "unknown"]]) {
    const refusal = await ana.ask({ op: "text.send", channelId: chat.id, sealed: seal(ana), ...change });
    console.log(`Refused (${label}): ${JSON.stringify(refusal)}`);
    assert.deepEqual([refusal.ok, refusal.error], [false, "invalid"], JSON.stringify([change, refusal]));
  }
  assert(await ben.quiet(r => r.event === "message" && r.message.id > answer.id));
  // 512 KB exactly is fine, and an id that was refused alongside another is still unsent.
  const exact = (await ana.ask({ op: "text.send", channelId: chat.id, sealed: seal(ana), previewIds: [edge.id], attachmentIds: [spare.id] })).message;
  assert.deepEqual([exact.previews.map(p => p.id), exact.attachments.map(a => a.id)], [[edge.id], [spare.id]]);

  // An edit keeps the preview, may not add or swap one, and `[]` removes it.
  const kept = await ana.ask({ op: "text.edit", messageId: message.id, sealed: seal(ana) });
  assert.deepEqual(kept.message.previews, message.previews);
  const swap = await upload(ana, 100);
  const swapped = await ana.ask({ op: "text.edit", messageId: message.id, sealed: seal(ana), previewIds: [swap.id] });
  console.log("Refused (edit adding one): " + JSON.stringify(swapped));
  assert.equal(swapped.error, "invalid");
  const plainAdded = await ana.ask({ op: "text.edit", messageId: plain.id, sealed: seal(ana), previewIds: [swap.id] });
  assert.equal(plainAdded.error, "invalid");
  assert(stored(thumb.id));
  const dropped = await ana.ask({ op: "text.edit", messageId: message.id, sealed: seal(ana), previewIds: [] });
  assert.equal(dropped.ok, true, JSON.stringify(dropped));
  assert.equal("previews" in dropped.message, false);
  assert.deepEqual(dropped.message.attachments, pictures);
  const updated = await ben.next(r => r.event === "message.updated" && r.message.id === message.id && !("previews" in r.message));
  assert.deepEqual(updated.message.attachments, pictures);
  assert.equal((await http("GET", media, { token: ben.token })).status, 404);
  for (let i = 0; i < 40 && stored(thumb.id); i += 1) await sleep(50);
  assert(!stored(thumb.id));
  assert.equal((await ana.ask({ op: "text.edit", messageId: message.id, sealed: seal(ana), previewIds: [] })).ok, true);

  // Deleting a message deletes its preview.
  assert(stored(edge.id));
  assert.equal((await ana.ask({ op: "text.delete", messageId: exact.id })).ok, true);
  assert.equal((await http("GET", `/api/attachments/${edge.id}`, { token: ben.token })).status, 404);
  for (let i = 0; i < 40 && (stored(edge.id) || stored(spare.id)); i += 1) await sleep(50);
  assert(!stored(edge.id) && !stored(spare.id));

  // An upload never sent as a preview is swept after an hour, like any other; a sent one is not.
  const kept2 = await upload(ana, 100);
  const later = (await ana.ask({ op: "text.send", channelId: chat.id, sealed: seal(ana), previewIds: [kept2.id] })).message;
  const lonely = await upload(ana, 100);
  // Both made two hours ago, with the server stopped (it treats outside writes as tampering).
  for (const client of clients) client.process.kill();
  const stopped = once(child, "exit");
  child.kill();
  await stopped;
  const handle = new DatabaseSync(db);
  handle.prepare("UPDATE attachments SET created_at=created_at-2*60*60*1000 WHERE id IN (?, ?)").run(lonely.id, kept2.id);
  handle.close();
  assert.equal(await start(port), port);
  const reader = await connect(2, "ben", ben.device);
  for (let i = 0; i < 100 && stored(lonely.id); i += 1) await sleep(50);
  assert(!stored(lonely.id), "the unsent preview was not swept");
  assert(stored(kept2.id));
  assert.equal((await http("GET", `/api/attachments/${kept2.id}`, { token: reader.token })).status, 200);
  const history = await reader.ask({ op: "text.history", channelId: chat.id });
  assert.deepEqual(history.messages.find(m => m.id === later.id).previews.map(p => p.id), [kept2.id]);

  console.log("Link preview checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
