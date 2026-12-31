// Posting to a webhook (`webhook`): the server's webhook device gets the text
// key of each channel with one, seals posts with it, and nothing else of it
// can be used. The peers keep real keys and check every message they open.
//   node webhook-post.mjs <invid-control> <peer>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice, makeCommit, makeSealed } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-webhook-post-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const news = store.createChannel({ name: "News", kind: "text" }).id;
  const plain = store.createChannel({ name: "Plain", kind: "text" }).id;
  const secret = store.createChannel({ name: "Secret", kind: "text" }).id;
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  for (const id of [1, 3]) store.grantRole(id, ADMIN_ROLE, "fixture");
  const away = store.createRole({ name: "Away", colour: null, permissions: [], mentionable: false, hoist: false });
  store.setOverride(secret, "everyone", [], ["channel.view"]);
  store.setOverride(news, away.id, [], ["channel.view"]);
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  // A debug build takes posts on standard input, and says on standard output what became of each.
  const serve = () => spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
    { stdio: ["pipe", "pipe", "inherit"], env: { ...process.env, INVID_STAGED_POSTS: "1" } });
  child = serve();
  let output = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const line = async () => {
    const result = await Promise.race([output.next(), sleep(10000, null, { ref: false })]);
    assert(result && !result.done, "the server said nothing");
    return result.value;
  };
  let port = Number((await line()).split(":")[1]);
  /** Each webhook's token, as the reply that made it told it. */
  const tokens = new Map();
  const post = async record => {
    child.stdin.write(JSON.stringify({ token: tokens.get(record.webhookId), ...record }) + "\n");
    // Its log comes the same way.
    for (;;) {
      const text = await line();
      if (text.startsWith("{")) return JSON.parse(text);
    }
  };

  let from = 1;
  /** Each sign-in comes from its own loopback address, so refusals don't add up to `slow_down`. */
  const login = (body, localAddress = `127.0.0.${++from}`) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, localAddress, path: "/api/session", method: "POST", ca: pair.cert, agent: false,
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, ...JSON.parse(text) }));
    }).on("error", reject);
    req.end(JSON.stringify(body));
  });

  /** Signs in and registers a device whose text keys the peer keeps; `webhooks` is whether its app knows of them. */
  async function connect(id, name, webhooks, { device = makeDevice(id), silent = false, before = () => {} } = {}) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { id, name, device, process, seen,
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
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.datagram && !r.devices)).slice(-900)}`);
          seen.push(JSON.parse(result.value));
        }
      },
      async ask(record) {
        const id = ++n;
        client.send({ id, ...record });
        return client.next(r => r.re === id);
      },
      /** Whether nothing matching arrives within `wait` ms. */
      async quiet(matches, wait = 400) {
        try { await client.next(matches, wait); return false; } catch { return true; }
      },
    };
    clients.push(client);
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket, device: device.keys, webhooks, silent });
    client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, client.hello.challenge])), device.privateKey).toString("base64url");
    await before();
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.registered = await client.next(r => r.re === 1 || r.event === "closing", 5000).catch(() => null);
    if (client.registered?.ok) client.webhooks = await client.next(r => r.event === "webhooks");
    return client;
  }
  const read = (sql, ...values) => {
    const open = new DatabaseSync(db, { readOnly: true });
    try { return open.prepare(sql).all(...values).map(row => ({ ...row })); } finally { open.close(); }
  };
  const good = async (client, record) => {
    const { re, ok, ...reply } = await client.ask(record);
    assert.equal(ok, true, JSON.stringify([record, reply]));
    if (reply.token) tokens.set(reply.webhook.id, reply.token);
    return reply;
  };
  const refused = async (client, record, error) => {
    const reply = await client.ask(record);
    assert.deepEqual([reply.ok, reply.error], [false, error], JSON.stringify([record, reply]));
    return reply.message;
  };
  const caps = (client, ...list) => good(client, { op: "client.caps", caps: list });
  const ready = async (client, id) => (await good(client, { op: "webhook.list" })).webhooks.find(w => w.id === id).ready;
  const until = async (what, matches) => {
    for (const end = Date.now() + 15000; !(await matches()); await sleep(100)) assert(Date.now() < end, `never ${what}`);
  };
  /** Makes a text epoch for these clients, as its app would. */
  const start = async (client, channelId, epoch, to, more = {}) => {
    const id = `start ${channelId} ${epoch}`;
    client.send({ start: { id, channelId, epoch, to: to.map(c => c.device.bundle), ...more } });
    const reply = await client.next(r => r.re === id);
    assert.equal(reply.created, true, JSON.stringify(reply));
    return reply.stored;
  };
  const wraps = () => read("SELECT channel_id AS channel,epoch FROM epoch_wraps WHERE device_id=? ORDER BY channel_id,epoch", hook.deviceId);

  // Cy's app is from before webhooks: it neither answers for the device nor wraps for it.
  const cy = await connect(3, "cy", false);
  // Dee's knows of webhooks but answers nothing. She has been here longer than ben.
  const dee = await connect(4, "dee", true, { silent: true });
  const ben = await connect(2, "ben", true);
  for (const client of [dee, ben]) await caps(client, "webhook");
  assert.deepEqual([cy.webhooks.device, cy.webhooks.channels], [null, []]);
  await start(cy, news, 1, [ben, dee]);
  const { webhook } = await good(cy, { op: "webhook.create", name: "GitHub", channelId: news });
  assert.equal(webhook.ready, false);
  const told = await ben.next(r => r.event === "webhooks");
  const hook = told.device;
  assert.deepEqual([told.verified, told.channels, hook.userId], [true, [news], 2 ** 53 - 1]);
  // All three hold the key. Those whose apps can give it are asked, one at a time.
  const needs = r => r.event === "e2ee.need";
  const need = await dee.next(needs);
  assert.deepEqual([need.channelId, need.device, need.epochs], [news, hook.deviceId, [1]]);
  assert(await ben.quiet(needs, 2500), "two apps were asked at once");
  await until("ready", () => ready(cy, webhook.id));
  assert(ben.seen.some(needs) || await ben.next(needs));
  assert(await cy.quiet(needs) && await dee.quiet(needs));
  const given = read("SELECT actor,detail FROM audit_log WHERE action='webhook.key'");
  assert.deepEqual(given, [{ actor: "ben", detail: `News: the server got key 1 from device ${ben.device.deviceId}` }]);
  dee.process.stdin.end();
  assert.deepEqual(wraps(), [{ channel: news, epoch: 1 }]);
  console.log("The first webhook in a channel gets the server its key");

  // Without anyone who can give it, there is no key, and a post says so.
  const later = (await good(cy, { op: "webhook.create", name: "Later", channelId: plain })).webhook;
  assert.deepEqual(await post({ webhookId: later.id, body: "too soon" }), { refused: "NoKey" });
  await start(cy, plain, 1, []);
  assert(await cy.quiet(needs), "an app that knows nothing of webhooks was asked");
  assert.deepEqual(await post({ webhookId: later.id, body: "too soon" }), { refused: "NoKey" });
  assert.equal(await ready(cy, later.id), false);
  // An app that can connects, gets the key itself, says what it is, and is asked.
  const ana = await connect(1, "ana", true);
  assert.deepEqual([ana.webhooks.verified, ana.webhooks.channels, ana.webhooks.device], [true, [news, plain].sort(), hook]);
  for (const channelId of [news, plain]) {
    await good(ana, { op: "e2ee.keys", channelId });
    await ana.next(r => r.event === "e2ee.commit" && r.commit.channelId === channelId);
  }
  await caps(ana, "webhook");
  await until("ready", () => ready(ana, later.id));
  console.log("A later app gives the key that older ones could not");

  // Read by who can view the channel, and checked by them.
  const embeds = [{ title: "Build 42", fields: [{ name: "Took", value: "3 min", inline: true }], color: 3066993 }];
  const { message } = await post({ webhookId: webhook.id, body: "Deployed \u{1f680}", name: "CI", embeds });
  assert.deepEqual(message.author, { id: webhook.id, username: "GitHub", avatar: null, kind: "webhook" });
  assert.deepEqual([message.channelId, message.body, message.mentions, message.sealed.v, message.sealed.epoch, message.sealed.device], [news, "", null, 3, 1, hook.deviceId]);
  for (const client of [ana, ben]) {
    const { opened, ...got } = (await client.next(r => r.event === "message")).message;
    assert.deepEqual(got, message);
    assert(opened, `${client.name} could not open it`);
    assert.deepEqual([opened.v, opened.body, opened.webhook, opened.embeds, opened.pictures, opened.sentAt], [3, "Deployed \u{1f680}", { name: "CI", avatar: null }, embeds, [], message.createdAt]);
  }
  await cy.next(r => r.event === "message");
  // With another's token, or one that was replaced, nothing is posted.
  assert.deepEqual(await post({ webhookId: webhook.id, token: tokens.get(later.id), body: "x" }), { refused: "WrongToken" });
  const token = tokens.get(webhook.id);
  await good(ana, { op: "webhook.token", webhookId: webhook.id });
  assert.deepEqual(await post({ webhookId: webhook.id, token, body: "x" }), { refused: "WrongToken" });
  const page = await good(ben, { op: "text.history", channelId: news });
  assert.equal(page.messages[0].opened.body, "Deployed \u{1f680}");
  assert.equal((await good(ana, { op: "webhook.list" })).webhooks[0].lastUsed, message.createdAt);
  const hidden = (await good(ana, { op: "webhook.create", name: "Hidden", channelId: secret })).webhook;
  await ana.next(r => r.event === "webhooks" && r.channels.includes(secret));
  assert((await start(ana, secret, 1, [cy])).includes(hook.deviceId));
  assert.equal(await ready(ana, hidden.id), true);
  await post({ webhookId: hidden.id, body: "for admins" });
  assert.equal((await ana.next(r => r.event === "message")).message.opened.body, "for admins");
  await cy.next(r => r.event === "message");
  assert(await ben.quiet(r => r.event === "message" || JSON.stringify(r).includes(secret)), "ben heard of a channel he can't see");
  console.log("Posts reach those who can view the channel, and open");

  // A new key made without the device: one app is asked for it, and posts go on under the last one.
  for (const client of [ana, ben]) client.seen.splice(0);
  await start(cy, news, 2, [ben, ana]);
  await until("given the new key", () => wraps().some(w => w.channel === news && w.epoch === 2));
  for (const client of [ana, ben]) await client.quiet(() => false);
  assert.deepEqual([ana, ben].flatMap(c => c.seen.filter(needs)).map(r => [r.channelId, r.device, r.epochs]), [[news, hook.deviceId, [2]]]);
  // It keeps only the newest.
  assert.deepEqual(wraps().filter(w => w.channel === news), [{ channel: news, epoch: 2 }]);
  cy.send({ start: { id: "alone", channelId: news, epoch: 3, to: [] } });
  assert.equal((await cy.next(r => r.re === "alone")).created, true);
  const older = (await post({ webhookId: webhook.id, body: "meanwhile" })).message;
  assert.equal(older.sealed.epoch, 2);
  assert.equal((await ana.next(r => r.event === "message")).message.opened.body, "meanwhile");
  assert.equal(await ready(ana, webhook.id), true);
  console.log("Posts go on while a new key is on its way");

  // The device is nobody's to use.
  const hooked = (channelId, epoch) => makeCommit(ana.device, "text", channelId, epoch, [ana.device.deviceId, hook.deviceId]);
  const lobby = read("SELECT id FROM channels WHERE kind='voice'")[0].id;
  await refused(ana, { op: "e2ee.commit", commit: hooked(lobby, 1) }, "invalid");
  const { thread } = await good(ana, { op: "thread.create", channelId: news, messageId: message.id, name: "Why" });
  await refused(ana, { op: "e2ee.commit", commit: hooked(thread.id, 1) }, "invalid");
  await refused(ana, { op: "e2ee.commit", commit: makeCommit({ ...ana.device, deviceId: hook.deviceId }, "text", news, 4, [ana.device.deviceId]) }, "invalid");
  await refused(ana, { op: "device.remove", deviceId: hook.deviceId }, "not_found");
  // The refusal is the last thing said before the connection closes, and now and then is lost with it.
  const unregistered = async device => {
    for (let n = 0; n < 5; n++) {
      const { registered } = await connect(2, "ben", true, { device });
      assert.notEqual(registered?.ok, true, "that device was registered");
      if (registered?.error) return registered.error;
    }
  };
  assert.equal(await unregistered(makeDevice(2, { deviceId: hook.deviceId })), "forbidden");
  assert.equal(await unregistered({ ...makeDevice(2), privateKey: makeDevice(2).privateKey }), "invalid");
  assert.deepEqual(read("SELECT count(*) AS n FROM devices WHERE device_id=?", hook.deviceId), [{ n: 0 }]);
  // Everything about what ana sends is as it should be, but for the version.
  const prepared = await good(ana, { op: "text.prepare", channelId: news });
  const { generation, roster } = await ana.next(r => r.event === "text.roster" && r.generation === prepared.generation);
  const [leader, ...rest] = roster.map(r => [ana, ben, cy].find(c => c.device.deviceId === r.device));
  assert.equal(rest.length, 2);
  const step = { channelId: news, generation };
  await good(leader, { op: "text.package", ...step, package: null });
  for (const client of rest) await good(client, { op: "text.package", ...step, package: "cGFja2FnZQ" });
  await leader.next(r => r.event === "text.packages" && r.generation === generation);
  await good(leader, { op: "text.welcome", ...step, welcome: "d2VsY29tZQ" });
  for (const client of rest) await client.next(r => r.event === "text.welcome" && r.generation === generation);
  for (const client of [leader, ...rest]) await good(client, { op: "text.confirm", ...step, confirmation: Buffer.alloc(32, 1).toString("base64url") });
  await ana.next(r => r.event === "text.ready" && r.generation === generation);
  const sealed = { ...makeSealed(ana.device, 3), v: 2, generation, mls: Buffer.alloc(64, 7).toString("base64url") };
  const own = (await good(ana, { op: "text.send", channelId: news, sealed })).message;
  await refused(ana, { op: "text.send", channelId: news, sealed: { ...sealed, v: 3 } }, "invalid");
  await refused(ana, { op: "text.edit", messageId: own.id, sealed: { ...sealed, v: 3 } }, "invalid");
  await refused(ana, { op: "text.send", channelId: news, sealed: { ...sealed, device: hook.deviceId } }, "invalid");
  await refused(ana, { op: "text.send", channelId: news, sealed: message.sealed }, "invalid");
  await good(ana, { op: "text.send", channelId: news, sealed });
  for (const op of ["webhook.post", "webhook.keys", "webhook.owed", "webhook.tell"]) await refused(ana, { op, webhookId: webhook.id, body: "mine", users: [1] }, "unknown_op");
  await refused(ana, { op: "text.edit", messageId: message.id, sealed: message.sealed }, "forbidden");
  await refused(ben, { op: "text.delete", messageId: message.id }, "forbidden");
  assert.equal((await good(ben, { op: "reaction.add", messageId: message.id, emoji: "\u{1f44d}" })) && (await ana.next(r => r.event === "message.updated" && r.message.reactions.length)).message.opened.body, "Deployed \u{1f680}");
  await good(ana, { op: "text.delete", messageId: message.id });
  assert.deepEqual(await post({ webhookId: webhook.id, body: "a".repeat(12288) }), { refused: "TooLarge" });
  console.log("Nobody else can use the device or write as a webhook");

  // Someone loses sight of the channel: of the two who can make its next key, the app that knows webhooks is asked first.
  for (const client of [ana, ben, cy]) client.seen.splice(0);
  await good(ana, { op: "member.roles", userId: 2, roleIds: [away.id] });
  const rekey = await ana.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([rekey.channelId, rekey.epoch], [news, 4]);
  assert.deepEqual([...rekey.devices].sort(), [ana, cy, dee].map(c => c.device.deviceId).concat(hook.deviceId).sort());
  assert(!cy.seen.some(r => r.event === "e2ee.rekey"));
  assert(!(await ben.next(r => r.event === "webhooks")).channels.includes(news));
  assert((await start(ana, news, 4, [cy])).includes(hook.deviceId));
  assert.equal((await post({ webhookId: webhook.id, body: "new key" })).message.sealed.epoch, 4);
  assert.equal((await ana.next(r => r.event === "message")).message.opened.body, "new key");

  // The last webhook of a channel takes the server's keys there with it, and only that channel gets a new one.
  for (const client of [ana, cy]) client.seen.splice(0);
  await good(ana, { op: "webhook.delete", webhookId: webhook.id });
  assert.deepEqual((await ana.next(r => r.event === "webhooks")).channels, [plain, secret].sort());
  assert.deepEqual(wraps().map(w => w.channel), [plain, secret].sort());
  // Nothing there needs an app that knows webhooks any more, so whoever connected first is asked.
  const last = await cy.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([last.channelId, last.epoch, last.devices.includes(hook.deviceId)], [news, 5, false]);
  for (const client of [ana, cy]) assert(await client.quiet(r => r.event === "e2ee.rekey" || r.event === "e2ee.need"));
  assert(!(await start(cy, news, 5, [ana])).includes(hook.deviceId));
  assert.deepEqual(await post({ webhookId: webhook.id, body: "gone" }), { refused: "Gone" });
  await refused(ana, { op: "e2ee.commit", commit: hooked(news, 6) }, "invalid");

  // Someone making key after key without the device has one app asked now and then, not every app each time.
  await start(ana, plain, 2, [ben, cy]);
  await sleep(5500);
  for (const client of [ana, ben]) { await client.quiet(() => false); client.seen.splice(0); }
  for (let epoch = 3; epoch < 23; epoch++) await start(cy, plain, epoch, [ana, ben]);
  for (const client of [ana, ben]) await client.quiet(() => false);
  const flood = [ana, ben].flatMap(c => c.seen.filter(needs)).length;
  assert(flood >= 1 && flood <= 2, `${flood} requests for 20 keys`);
  await until("given the last of them", () => wraps().some(w => w.channel === plain && w.epoch === 22));

  // A webhook made while someone's sign-in is being saved is still told to them.
  const lock = new DatabaseSync(db);
  const eve = await connect(5, "eve", true, { before: async () => {
    lock.exec("BEGIN IMMEDIATE");
    setTimeout(() => ana.send({ id: "meanwhile", op: "webhook.create", name: "Meanwhile", channelId: news }), 100);
    setTimeout(() => lock.exec("ROLLBACK"), 300);
  } });
  lock.close();
  assert.equal((await ana.next(r => r.re === "meanwhile")).ok, true);
  assert.deepEqual(eve.webhooks.channels, [plain]);
  assert.deepEqual((await eve.next(r => r.event === "webhooks", 5000)).channels, [news, plain].sort());
  console.log("Nobody who signs in meanwhile misses a webhook");

  // A key owed because the last webhook left is asked for again after a restart.
  await good(ana, { op: "webhook.delete", webhookId: later.id });
  for (const client of [ana, ben, cy, eve]) client.process.kill();
  child.kill();
  await once(child, "exit");
  child = serve();
  output = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  port = Number((await line()).split(":")[1]);
  const back = await connect(1, "ana", true);
  const still = await back.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([still.channelId, still.epoch, still.devices.includes(hook.deviceId)], [plain, 23, false]);
  await start(back, plain, 23, []);
  assert.deepEqual(read("SELECT owed FROM text_rekeys WHERE channel_id=?", plain), [{ owed: 0 }]);
  console.log("Webhook posting checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
