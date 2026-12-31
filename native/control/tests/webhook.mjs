// Webhooks (`webhook`): made, listed, changed and deleted, who may, and that
// one is nobody: not listed, counted, moderated or a reader of any channel.
// Posting is in webhook-post.mjs.
//   node webhook.mjs <invid-control> <peer>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice, makeCommit } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-webhook-"));
const issuer = makeIssuer();
const clients = [];
/** The first id that is the server's own, and no account's. */
const FIRST = 2 ** 52;
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const news = store.createChannel({ name: "News", kind: "text" });
  const secret = store.createChannel({ name: "Secret", kind: "text" });
  const full = store.createChannel({ name: "Full", kind: "text" });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const makers = store.createRole({ name: "Makers", colour: null, permissions: ["webhook.manage"], mentionable: false, hoist: false });
  store.grantRole(2, makers.id, "fixture");
  store.setOverride(secret.id, "everyone", [], ["channel.view"]);
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
  const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
  const port = Number(String(line).split(":")[1]);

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

  /** Signs in, opens the QUIC session and registers a device. */
  async function connect(id, name, device = makeDevice(id)) {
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
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, client.hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const read = (sql, ...values) => {
    const open = new DatabaseSync(db, { readOnly: true });
    try { return open.prepare(sql).all(...values).map(row => ({ ...row })); } finally { open.close(); }
  };
  const good = async (client, record) => {
    const { re, ok, ...reply } = await client.ask(record);
    assert.equal(ok, true, JSON.stringify([record, reply]));
    return reply;
  };
  const refused = async (client, record, error) => {
    const reply = await client.ask(record);
    assert.deepEqual([reply.ok, reply.error], [false, error], JSON.stringify([record, reply]));
    return reply.message;
  };
  const list = async client => (await good(client, { op: "webhook.list" })).webhooks;

  // Nobody signs in as a webhook: the server's own ids are in no pass.
  for (const id of [FIRST, FIRST + 1, Number.MAX_SAFE_INTEGER]) {
    const answer = await login({ pass: issuer.pass(server, { id, name: "GitHub" }), protocol: 2, deviceId: makeDevice(id).deviceId });
    assert.equal(answer.status, 401, JSON.stringify(answer));
    assert.equal(answer.ok, false);
  }
  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(ana.hello.features.includes("webhook"));
  // Text keys in two channels, so there is something to remake.
  const everyone = [ana, ben, cy].map(client => client.device.deviceId);
  for (const channel of [lobby, news]) {
    assert.equal((await good(ana, { op: "e2ee.commit", commit: makeCommit(ana.device, "text", channel.id, 1, everyone) })).created, true);
  }
  const people = await good(cy, { op: "member.list" });
  assert.deepEqual(people.members.map(m => m.userId), [1, 2, 3]);

  // Made by those who may, in a channel they can see.
  const make = (client, name, channelId) => good(client, { op: "webhook.create", name, channelId });
  for (const op of ["create", "list", "update", "delete", "token"]) await refused(cy, { op: `webhook.${op}`, name: "No", channelId: news.id, webhookId: FIRST }, "forbidden");
  await refused(ben, { op: "webhook.create", name: "No", channelId: secret.id }, "not_found");
  await refused(ben, { op: "webhook.create", name: "No" }, "not_found");
  for (const name of [undefined, null, 5, "", " \n", "n".repeat(81)]) await refused(ben, { op: "webhook.create", name, channelId: news.id }, "invalid");
  assert.deepEqual(await list(ben), []);
  // Only ana's app knows of webhooks.
  await good(ana, { op: "client.caps", caps: ["webhook"] });
  // From here on, whatever anyone is told is kept for the check of keys below.
  for (const client of [ana, ben, cy]) {
    await client.quiet(() => false);
    client.seen.splice(0);
  }
  const { webhook, token } = await make(ben, "GitHub", news.id);
  console.log("  webhook:", JSON.stringify(webhook));
  assert.deepEqual(webhook, { id: FIRST, name: "GitHub", avatar: null, channelId: news.id, creator: { id: 2, username: "ben" },
    createdAt: webhook.createdAt, lastUsed: null, ready: false });
  assert.match(token, /^[\w-]{43}$/);
  const hidden = await make(ana, "Hidden", secret.id);
  assert.equal(hidden.webhook.id, FIRST + 1);
  const chat = await make(ana, "Chat", lobby.id);
  // Everyone's, but only where one can see them; the token is told once.
  assert.deepEqual(await list(ben), [webhook, chat.webhook]);
  assert.deepEqual(await list(ana), [webhook, hidden.webhook, chat.webhook]);
  console.log("Making and listing webhooks passed");

  // Only a hash of the token is on disk.
  const kept = () => read("SELECT token_hash FROM webhooks WHERE id=?", FIRST)[0].token_hash;
  const hash = text => createHash("sha256").update(text).digest("hex");
  assert.equal(kept(), hash(token));
  const renewed = await good(ben, { op: "webhook.token", webhookId: FIRST });
  assert.deepEqual(renewed.webhook, webhook);
  assert.notEqual(renewed.token, token);
  assert.equal(kept(), hash(renewed.token));
  const files = readdirSync(dir).filter(name => name.startsWith("voice.db"));
  assert(files.includes("voice.db"));
  for (const name of files) for (const each of [token, renewed.token, hidden.token, chat.token]) assert(!readFileSync(join(dir, name)).includes(each), `a token is in ${name}`);
  console.log("Tokens are kept only as hashes");

  // Changed by anyone who may, where they can see it.
  await refused(ben, { op: "webhook.update", webhookId: hidden.webhook.id, name: "Mine" }, "not_found");
  await refused(ben, { op: "webhook.token", webhookId: hidden.webhook.id }, "not_found");
  await refused(ben, { op: "webhook.delete", webhookId: hidden.webhook.id }, "not_found");
  await refused(ben, { op: "webhook.update", webhookId: chat.webhook.id, channelId: secret.id }, "not_found");
  await refused(ben, { op: "webhook.update", webhookId: chat.webhook.id }, "invalid");
  const moved = await good(ben, { op: "webhook.update", webhookId: chat.webhook.id, name: "CI", channelId: news.id });
  assert.deepEqual(moved.webhook, { ...chat.webhook, name: "CI", channelId: news.id });
  assert.deepEqual(read("SELECT username,kind FROM members WHERE id>=? ORDER BY id", FIRST),
    ["GitHub", "Hidden", "CI"].map(username => ({ username, kind: "webhook" })));
  console.log("Changing webhooks passed");

  // One is nobody: not in the member list, and not to be moderated or named.
  assert.deepEqual(await good(cy, { op: "member.list" }), people);
  assert.deepEqual((await good(cy, { op: "member.list", after: 3 })).members, []);
  const userId = FIRST;
  for (const record of [{ op: "member.roles", roleIds: [makers.id] }, { op: "member.admin", admin: true }, { op: "member.kick" }, { op: "member.ban" },
    { op: "member.mute", muted: true }, { op: "member.timeout", minutes: 5 }, { op: "member.move", channelId: lobby.id }, { op: "member.move", channelId: null },
    { op: "nickname.set", name: "Bot" }, { op: "member.poke" }]) {
    assert.equal(await refused(ana, { ...record, userId }, "invalid"), "That is a webhook, not a person.", record.op);
  }
  await refused(ana, { op: "member.unban", userId }, "not_found");
  await refused(ana, { op: "member.info", userId }, "not_found");
  assert.deepEqual(read("SELECT count(*) AS n FROM member_roles WHERE member_id>=?", FIRST), [{ n: 0 }]);
  assert.deepEqual(read("SELECT server_muted,timeout_until FROM members WHERE id=?", FIRST), [{ server_muted: 0, timeout_until: null }]);
  assert.deepEqual(read("SELECT count(*) AS n FROM bans"), [{ n: 0 }]);
  console.log("Moderation of a webhook is refused");

  // Nobody was told of a person or a person's device. The only key remade is
  // Lobby's, which its last webhook left when it moved: the server had to
  // lose it. News and Secret, where webhooks came, keep theirs.
  const rekeys = [];
  for (const client of [ana, ben, cy]) {
    await client.quiet(() => false);
    assert(!client.seen.some(r => r.event === "member.known" || r.event === "devices"), `${client.name} was told of a webhook as of a person`);
    rekeys.push(...client.seen.filter(r => r.event === "e2ee.rekey"));
    assert.equal(client.seen.some(r => r.event === "e2ee.need" && r.channelId === news.id), client === ana, `${client.name}: only an app that knows of webhooks is asked for the key of News`);
    client.seen.splice(0);
  }
  assert.deepEqual(rekeys.map(r => [r.channelId, r.epoch, [...r.devices].sort()]), [[lobby.id, 2, [...everyone].sort()]]);
  // A webhook is no reader: when only its own sight of a channel would change, no key is.
  const readers = (await good(ana, { op: "role.create", name: "Readers" })).role;
  await good(ana, { op: "member.roles", userId: 2, roleIds: [makers.id, readers.id] });
  await good(ana, { op: "member.roles", userId: 3, roleIds: [readers.id] });
  const permit = (target, allow, deny) => good(ana, { op: "channel.permissions", channelId: news.id, target, allow, deny });
  await permit(readers.id, ["channel.view"], []);
  await permit("everyone", [], ["channel.view"]);
  await permit("everyone", [], []);
  await permit(readers.id, [], []);
  for (const client of [ana, ben, cy]) assert(await client.quiet(r => r.event === "e2ee.rekey"), `${client.name} was asked for a needless key`);
  for (const channel of [lobby, news]) assert.equal((await good(cy, { op: "e2ee.keys", channelId: channel.id })).latest, 1);
  // The check would see one: hiding a channel from someone asks for its next key.
  await good(ana, { op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: [], deny: ["channel.view"] });
  const asked = await ana.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([asked.channelId, asked.epoch, asked.devices], [lobby.id, 2, [ana.device.deviceId]]);
  console.log("Webhooks have no other channel's keys remade");

  // Deleted for good; its author stays, and its id is not used again.
  await good(ben, { op: "webhook.delete", webhookId: FIRST });
  for (const op of ["delete", "token", "update"]) await refused(ana, { op: `webhook.${op}`, webhookId: FIRST, name: "Back" }, "not_found");
  assert.deepEqual((await list(ana)).map(w => w.id), [FIRST + 1, FIRST + 2]);
  assert.deepEqual(read("SELECT username,kind FROM members WHERE id=?", FIRST), [{ username: "GitHub", kind: "webhook" }]);
  // Those in a deleted channel go with it.
  await good(ana, { op: "channel.delete", channelId: secret.id });
  assert.deepEqual((await list(ana)).map(w => w.id), [FIRST + 2]);

  // At most fifteen in a channel, and twenty changes a minute, by person, refused ones included.
  await good(ana, { op: "member.roles", userId: 3, roleIds: [makers.id] });
  // Cy asked for four changes already, before being allowed any.
  for (let n = 0; n < 15; n++) assert.equal((await make(cy, `Hook ${n}`, full.id)).webhook.id, FIRST + 3 + n);
  assert.match(await refused(cy, { op: "webhook.create", name: "More", channelId: full.id }, "limit"), /up to 15 webhooks/);
  const slow = await cy.ask({ op: "webhook.delete", webhookId: FIRST + 3 });
  assert.deepEqual([slow.error, slow.message], ["slow_down", "You're changing webhooks too quickly."]);
  assert(slow.retryAfter > 0 && slow.retryAfter <= 60_000, JSON.stringify(slow));
  // Listing changes nothing, and is not held to it.
  assert.equal((await list(cy)).length, 16);
  console.log("Limits passed");

  child.kill();
  await once(child, "exit");
  const entries = read("SELECT actor,action,detail FROM audit_log WHERE action LIKE 'webhook.%' ORDER BY id").map(e => `${e.actor}|${e.action}|${e.detail}`);
  assert.deepEqual(entries.slice(0, 6), ["ben|webhook.create|GitHub in News", "ana|webhook.create|Hidden in Secret", "ana|webhook.create|Chat in Lobby",
    "ben|webhook.token|GitHub in News", "ben|webhook.update|Chat: renamed to CI, moved to News", "ben|webhook.delete|GitHub in News"]);
  assert.equal(entries.length, 21);
  console.log("Webhook checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
