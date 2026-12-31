// Bots (`bot`): made, renamed, deleted and given a new token by those who may;
// signed in with that token alone; members who read and post with keys of
// their own; and what they are refused whatever their roles.
//   node bot.mjs <invid-control> <peer>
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
import { hashPassword } from "../../../src/auth.ts";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-bot-"));
const issuer = makeIssuer();
const clients = [];
/** The first id that is the server's own, and no account's. */
const FIRST = 2 ** 52;
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice").id;
  const news = store.createChannel({ name: "News", kind: "text" }).id;
  const secret = store.createChannel({ name: "Secret", kind: "text" }).id;
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const role = (name, ...permissions) => store.createRole({ name, colour: null, permissions, mentionable: false, hoist: false }).id;
  // The first made is the higher.
  const managers = role("Managers", "server.manage", "role.manage", "member.kick", "member.ban", "member.mute", "member.move", "member.poke", "nickname.manage");
  const helpers = role("Helpers", "text.manage", "member.kick", "webhook.manage", "invite.create");
  store.grantRole(2, managers, "fixture");
  store.setOverride(secret, "everyone", [], ["channel.view"]);
  store.setOverride(secret, helpers, ["channel.view"], []);
  // A bot needs no password, and no place: three people fill this server.
  store.setSetting("serverPassword", hashPassword("sesame"));
  store.setSetting("maxUsers", "3");
  const { key } = store.createPrivilegeKey("test");
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  let log = "";
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile], { stdio: ["ignore", "pipe", "pipe"] });
  child.stderr.on("data", text => { log += text; });
  const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
  child.stdout.on("data", text => { log += text; });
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

  const enter = (body, device, localAddress) => login({ protocol: 2, deviceId: device.deviceId, ...body }, localAddress);
  const person = (id, name) => ({ pass: issuer.pass(server, { id, name }), password: "sesame" });

  /** Opens the session a sign-in gave and registers its device, whose text keys the peer keeps. */
  async function open(grant, id, name, device) {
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
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket, device: device.keys });
    client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, client.hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.registered = await client.next(r => r.re === 1);
    return client;
  }
  const connect = async (id, name) => {
    const device = makeDevice(id);
    const client = await open(await enter(person(id, name), device), id, name, device);
    assert.equal(client.registered.ok, true, JSON.stringify(client.registered));
    return client;
  };
  const connectBot = async (token, id, name, device = makeDevice(id)) => open(await enter({ bot: token }, device), id, name, device);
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
  const list = async client => (await good(client, { op: "bot.list" })).bots;
  const roster = async client => (await good(client, { op: "member.list" })).members;
  const start = async (client, channelId, epoch, to) => {
    client.send({ start: { id: `start ${epoch}`, channelId, epoch, to: to.map(c => c.device.bundle) } });
    const reply = await client.next(r => r.re === `start ${epoch}`);
    assert.equal(reply.created, true, JSON.stringify(reply));
  };
  /** Gathers a channel's connected readers in a text group, as their apps do before anyone writes, and gives its generation. */
  const gather = async (channelId, members) => {
    const { generation } = await good(members[0], { op: "text.prepare", channelId });
    const step = { channelId, generation };
    const { roster } = await members[0].next(r => r.event === "text.roster" && r.generation === generation);
    const [leader, ...rest] = roster.map(r => members.find(c => c.device.deviceId === r.device));
    assert(leader && rest.every(Boolean) && rest.length === members.length - 1, JSON.stringify(roster));
    await good(leader, { op: "text.package", ...step, package: null });
    for (const member of rest) await good(member, { op: "text.package", ...step, package: "cGFja2FnZQ" });
    await leader.next(r => r.event === "text.packages" && r.generation === generation);
    await good(leader, { op: "text.welcome", ...step, welcome: "d2VsY29tZQ" });
    for (const member of rest) await member.next(r => r.event === "text.welcome" && r.generation === generation);
    for (const member of members) await good(member, { op: "text.confirm", ...step, confirmation: Buffer.alloc(32, 1).toString("base64url") });
    for (const member of members) await member.next(r => r.event === "text.ready" && r.generation === generation);
    return generation;
  };
  /** Writes a message as an app seals one, and gives the server's answer. */
  const say = async (client, generation, body) => {
    const id = `say ${body}`;
    client.send({ seal: { id, channelId: news, epoch: 2, generation, body } });
    return client.next(r => r.re === id);
  };
  const heard = async (client, body) => (await client.next(r => r.event === "message" && r.message.opened?.body === body)).message;
  /** Waits for the server to end a session, and gives what it said of it. */
  const ended = async client => {
    const { reason, kind } = await client.next(r => r.event === "closing");
    if (client.process.exitCode === null) await once(client.process, "exit", { signal: AbortSignal.timeout(10000) });
    return { reason, kind };
  };

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(ana.hello.features.includes("bot"));
  await start(ana, news, 1, [ben, cy]);
  await start(ana, secret, 1, []);

  // Made by those who may manage the server.
  for (const op of ["create", "list", "update", "delete", "token"]) await refused(cy, { op: `bot.${op}`, name: "No", botId: FIRST }, "forbidden");
  for (const name of [undefined, null, 5, "", " \n", "n".repeat(65)]) await refused(ben, { op: "bot.create", name }, "invalid");
  const { bot, token } = await good(ben, { op: "bot.create", name: "Helper" });
  assert.deepEqual(bot, { id: FIRST, name: "Helper", avatar: null, creator: { id: 2, username: "ben" }, createdAt: bot.createdAt,
    tokenBy: { id: 2, username: "ben" }, needsToken: false, devices: [] });
  assert.match(token, /^[\w-]{43}$/);
  assert.deepEqual(await list(ben), [bot]);
  // Nor one that passes for someone else, or for what acts by itself.
  for (const name of ["Ana", "PANEL", "anti-spam", "afk timeout", " helper\n"]) await refused(ben, { op: "bot.create", name }, "invalid");
  const entry = (await cy.next(r => r.event === "member.known" && r.member.userId === FIRST)).member;
  assert.deepEqual([entry.name, entry.kind, entry.roleIds], ["Helper", "bot", []]);
  // People have no kind, so they read as they always have.
  assert.deepEqual((await roster(cy)).map(m => [m.userId, m.kind]), [[1, undefined], [2, undefined], [3, undefined], [FIRST, "bot"]]);
  const hash = text => createHash("sha256").update(text).digest("hex");
  assert.deepEqual(read("SELECT token_hash FROM bots"), [{ token_hash: hash(token) }]);
  console.log("Making and listing bots passed");

  // Its token is all it signs in with, and nothing beside it is taken.
  const spare = makeDevice(FIRST);
  for (const more of [person(1, "ana"), { password: "sesame" }, { invite: "x" }]) {
    assert.equal((await enter({ bot: token, ...more }, spare)).status, 400);
  }
  assert.equal((await enter({}, spare)).status, 400);
  for (const wrong of ["", "x", "A".repeat(43), hash(token)]) {
    const answer = await enter({ bot: wrong }, spare);
    assert.deepEqual([answer.status, answer.error, answer.message], [401, "bad_token", "That bot token isn't valid."]);
  }
  // No pass is one: the server's own ids are in none.
  for (const id of [FIRST, FIRST + 1]) assert.equal((await enter(person(id, "Helper"), spare)).status, 401);
  // The server is full, for people.
  assert.equal((await enter(person(4, "dee"), makeDevice(4))).error, "full");
  let helper = await connectBot(token, FIRST, "Helper");
  assert.equal(helper.registered.ok, true, JSON.stringify(helper.registered));
  assert.deepEqual(helper.hello.me, { id: FIRST, username: "Helper", avatar: null, kind: "bot" });
  const here = await cy.next(r => r.event === "presence" && r.members.some(m => m.id === FIRST));
  assert.deepEqual(here.members.map(m => [m.id, m.kind]).sort((a, b) => a[0] - b[0]), [[1, undefined], [2, undefined], [3, undefined], [FIRST, "bot"]]);
  const info = await new Promise((resolve, reject) => {
    request({ host: "127.0.0.1", port, path: "/api/info", ca: pair.cert, agent: false, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve(JSON.parse(text)));
    }).on("error", reject).end();
  });
  assert.equal(info.online, 3);
  const [shown] = (await list(ben))[0].devices;
  assert.deepEqual([shown.id, shown.connected, typeof shown.createdAt, typeof shown.lastSeen], [helper.device.deviceId, true, "number", "number"]);
  // Two devices, and no third.
  const second = await connectBot(token, FIRST, "Helper");
  assert.equal(second.registered.ok, true);
  const third = await connectBot(token, FIRST, "Helper");
  assert.deepEqual([third.registered.ok, third.registered.error, third.registered.message], [false, "full", "A bot can have up to 2 devices on this server."]);
  // Whoever manages bots frees one that is lost, without `member.ban`; no one else does.
  second.process.stdin.end();
  await refused(cy, { op: "device.remove", deviceId: second.device.deviceId }, "forbidden");
  for (const until = Date.now() + 10000;;) {
    const reply = await ben.ask({ op: "device.remove", deviceId: second.device.deviceId });
    if (reply.ok) break;
    assert(Date.now() < until, JSON.stringify(reply));
    await sleep(100);
  }
  console.log("Signing in as a bot passed");

  // It is given the keys there are as anyone new is, and reads and posts with them.
  const { epochs } = await good(helper, { op: "e2ee.keys", channelId: news });
  if (!epochs.length) await helper.next(r => r.event === "e2ee.commit" && r.commit.channelId === news);
  // The device that was removed asks for a new key, with the bot's other one among those it is for.
  const next = await ana.next(r => r.event === "e2ee.rekey" && r.channelId === news);
  assert.deepEqual([next.epoch, [...next.devices].sort()], [2, [ana, ben, cy, helper].map(c => c.device.deviceId).sort()]);
  await start(ana, news, 2, [ben, cy, helper]);
  let group = await gather(news, [ana, ben, cy, helper]);
  const first = await say(ana, group, "hello bot");
  assert.equal(first.ok, true, JSON.stringify(first));
  const asked = await heard(helper, "hello bot");
  assert.equal(asked.author.kind, undefined);
  assert.equal((await say(helper, group, "hello ana")).ok, true);
  const said = await heard(cy, "hello ana");
  assert.deepEqual(said.author, { id: FIRST, username: "Helper", avatar: null, kind: "bot" });
  const page = await good(helper, { op: "text.history", channelId: news });
  assert.deepEqual(page.messages.map(m => m.opened?.body).sort(), ["hello ana", "hello bot"]);
  assert.equal((await helper.ask({ op: "text.history", channelId: secret })).ok, false);
  // A person's app from before bots sees an ordinary author: `kind` is not "webhook".
  assert.notEqual(said.author.kind, "webhook");
  console.log("A bot reads and posts sealed messages");

  // Given a role, it sees what that shows: a new key is asked for with it among the readers.
  // Its token was told to Ben, who may do less than that, so it ends.
  ana.seen.splice(0);
  assert.deepEqual((await good(ana, { op: "member.roles", userId: FIRST, roleIds: [helpers] })).botsNeedToken, [{ id: FIRST, name: "Helper" }]);
  assert.deepEqual(await ended(helper), { reason: "This bot's token no longer works.", kind: "bot_token" });
  assert.equal((await enter({ bot: token }, helper.device)).error, "bad_token");
  assert.deepEqual([(await list(ana))[0].needsToken, (await list(ana))[0].devices.map(d => d.connected)], [true, [false]]);
  // Nor is a new one for him, though his role is the higher.
  assert.match(await refused(ben, { op: "bot.token", botId: FIRST }, "forbidden"), /may do things here that you may not/);
  const own = await good(ana, { op: "bot.token", botId: FIRST });
  assert.deepEqual([own.bot.tokenBy, own.bot.needsToken], [{ id: 1, username: "ana" }, false]);
  const opened = await ana.next(r => r.event === "e2ee.rekey" && r.channelId === secret);
  assert.deepEqual([opened.epoch, [...opened.devices].sort()], [2, [ana, helper].map(c => c.device.deviceId).sort()]);
  helper = await connectBot(own.token, FIRST, "Helper", helper.device);
  assert.deepEqual([helper.registered.ok, helper.hello.me.kind], [true, "bot"]);
  await start(ana, secret, 2, [helper]);
  await good(helper, { op: "text.history", channelId: secret });
  for (const until = Date.now() + 10000;; await sleep(50)) {
    const { epochs } = await good(helper, { op: "e2ee.keys", channelId: secret });
    if (epochs.some(e => e.epoch === 2)) break;
    assert(Date.now() < until, "the bot was given no key for the hidden channel");
  }
  await good(helper, { op: "e2ee.keys", channelId: news });
  const { invite } = await good(helper, { op: "invite.create" });
  const byInvite = () => enter({ pass: issuer.pass(server, { id: 3, name: "cy" }), invite: invite.token }, cy.device);
  group = await gather(news, [ana, ben, cy, helper]);
  // It moderates by its roles and rank, as anyone would.
  await good(helper, { op: "text.delete", messageId: asked.id });
  await refused(helper, { op: "member.kick", userId: 1 }, "forbidden");
  await refused(helper, { op: "member.kick", userId: 2 }, "forbidden");
  await refused(helper, { op: "member.ban", userId: 3 }, "forbidden");
  await good(helper, { op: "member.kick", userId: 3, reason: "test" });
  assert.equal((await cy.next(r => r.event === "kicked")).by, "Helper");
  const back = await connect(3, "cy");
  console.log("A bot moderates by its roles");

  // Whatever its roles, not these.
  await good(ana, { op: "member.roles", userId: FIRST, roleIds: [helpers, ADMIN_ROLE] });
  await helper.next(r => r.event === "me" && r.me.admin);
  // Whoever was told the token and gave the role is not asked for another.
  assert.equal((await list(ana))[0].needsToken, false);
  for (const op of ["create", "list", "update", "delete", "token"]) for (const kind of ["bot", "webhook"]) {
    assert.equal(await refused(helper, { op: `${kind}.${op}`, name: "x", channelId: news, botId: FIRST, webhookId: FIRST }, "forbidden"), "A bot can't do that.");
  }
  await refused(helper, { op: "key.redeem", key }, "forbidden");
  await refused(helper, { op: "member.leave" }, "forbidden");
  assert.equal(await refused(helper, { op: "channel.join", channelId: lobby }, "forbidden"), "A bot can't join voice.");
  // Nor may these be done to it: it is deleted instead.
  const userId = FIRST;
  for (const record of [{ op: "member.kick" }, { op: "member.ban" }, { op: "member.mute", muted: true }, { op: "member.timeout", minutes: 5 },
    { op: "member.move", channelId: lobby }, { op: "nickname.set", name: "Bot" }, { op: "member.poke" }]) {
    assert.match(await refused(ana, { ...record, userId }, "invalid"), /^That is a bot, not a person\./, record.op);
  }
  // Its token would be Admin's now, so only an Admin may ask for one.
  for (const op of ["token", "delete", "update"]) await refused(ben, { op: `bot.${op}`, botId: FIRST, name: "Mine" }, "forbidden");
  // An Admin may post as fast as they like; an Admin bot is stopped, then timed out.
  group = await gather(news, [ana, ben, back, helper]);
  const flood = [];
  for (let n = 0; n < 25; n++) flood.push((await say(helper, group, `flood ${n}`)).error);
  assert(flood.includes("slow_down") && flood.includes("timed_out"), JSON.stringify(flood));
  // Someone else lifts that, as for a person.
  await good(ana, { op: "member.timeout", userId: FIRST, minutes: 0 });
  await good(ana, { op: "member.roles", userId: FIRST, roleIds: [helpers] });
  console.log("What no bot may do is refused");

  // Without its role, the hidden channel gets a key that it isn't given.
  ana.seen.splice(0);
  await good(ana, { op: "member.roles", userId: FIRST, roleIds: [] });
  const without = await ana.next(r => r.event === "e2ee.rekey" && r.channelId === secret);
  assert.deepEqual([without.epoch, without.devices], [3, [ana.device.deviceId]]);
  await start(ana, secret, 3, []);
  await good(ana, { op: "member.roles", userId: FIRST, roleIds: [helpers] });

  // Renamed for everyone, itself included, and in the messages it wrote.
  helper.seen.splice(0);
  back.seen.splice(0);
  assert.equal((await good(ana, { op: "bot.update", botId: FIRST, name: "Robot" })).bot.name, "Robot");
  await helper.next(r => r.event === "me" && r.me.username === "Robot");
  await back.next(r => r.event === "member.known" && r.member.name === "Robot" && r.member.kind === "bot");
  assert.equal((await good(back, { op: "text.history", channelId: news })).messages.find(m => m.id === said.id).author.username, "Robot");

  // A new token ends the old one, and what it signed in. Its devices and keys stay.
  const renewed = await good(ana, { op: "bot.token", botId: FIRST });
  assert.notEqual(renewed.token, own.token);
  assert.deepEqual(await ended(helper), { reason: "This bot's token no longer works.", kind: "bot_token" });
  assert.equal((await enter({ bot: own.token }, helper.device)).error, "bad_token");
  // Nor do invites it made: those are looked after on their own.
  assert.equal((await byInvite()).status, 200);
  const again = await connectBot(renewed.token, FIRST, "Robot", helper.device);
  assert.equal(again.registered.ok, true, JSON.stringify(again.registered));
  assert.equal(again.hello.me.username, "Robot");
  assert((await good(again, { op: "e2ee.keys", channelId: news })).epochs.length > 0);
  console.log("A new token passed");

  // Changed while the bot signs in: it has the name of the end, and the old token leaves nothing behind.
  // Cy makes some of them, as a person may change bots only so often.
  await good(ana, { op: "member.roles", userId: 3, roleIds: [managers] });
  await back.next(r => r.event === "me" && r.me.roles.includes(managers));
  const made = await good(back, { op: "bot.create", name: "Racer" });
  const racer = made.bot.id, runner = makeDevice(racer);
  for (let n = 0; n < 3; n++) {
    const name = `Racer ${n}`;
    const [grant] = await Promise.all([enter({ bot: made.token }, runner), sleep(n).then(() => good(back, { op: "bot.update", botId: racer, name }))]);
    const client = await open(grant, racer, name, runner);
    assert.equal(client.registered.ok, true, JSON.stringify(client.registered));
    assert.equal(read("SELECT username FROM members WHERE id=?", racer)[0].username, name);
    const now = await ana.next(r => r.event === "presence" && r.members.some(m => m.id === racer && m.username === name));
    assert(now);
    client.process.stdin.end();
  }
  await good(back, { op: "bot.delete", botId: racer });
  for (const [op, maker] of [["bot.token", back], ["bot.delete", ana]]) for (let n = 0; n < 2; n++) {
    const { bot, token } = await good(maker, { op: "bot.create", name: "Loser" });
    const device = makeDevice(bot.id);
    const [grant] = await Promise.all([enter({ bot: token }, device), sleep(n).then(() => good(maker, { op, botId: bot.id, removeDevices: true }))]);
    if (grant.status === 200) {
      const client = await open(grant, bot.id, "Loser", device).catch(() => null);
      assert(!client?.registered.ok, "signed in with an old token");
    } else assert.equal(grant.error, "bad_token", JSON.stringify(grant));
    // And while a device of its registers.
    if (op === "bot.token") {
      const { token } = await good(maker, { op, botId: bot.id });
      const grant = await enter({ bot: token }, device);
      await Promise.all([open(grant, bot.id, "Loser", device).catch(() => null), sleep(n * 4).then(() => good(maker, { op, botId: bot.id, removeDevices: true }))]);
      await sleep(100);
      await good(maker, { op: "bot.delete", botId: bot.id });
    }
    assert.deepEqual(read("SELECT device_id FROM devices WHERE user_id=?", bot.id), []);
  }
  await good(ana, { op: "member.roles", userId: 3, roleIds: [] });
  console.log("Changes while a bot signs in passed");

  // One with an old token shuts out nobody else at its address, nor they it.
  const shared = "127.0.0.200", other = "127.0.0.201";
  // It counts once, however often it comes back.
  for (let n = 0; n < 12; n++) assert.equal((await enter({ bot: token }, spare, shared)).status, 401);
  const several = await Promise.all(Array.from({ length: 8 }, () => enter({ bot: renewed.token }, helper.device, shared)));
  assert(several.every(grant => grant.status === 200), JSON.stringify(several.map(grant => grant.status)));
  const tried = [];
  for (let n = 0; n < 9; n++) tried.push((await enter({ bot: `x${n}` }, spare, shared)).status);
  assert.deepEqual(tried, [...Array(7).fill(401), 429, 429]);
  assert.equal((await enter({ bot: renewed.token }, helper.device, shared)).status, 429);
  assert.equal((await enter(person(3, "cy"), back.device, shared)).status, 200);
  for (let n = 0; n < 9; n++) await enter({ pass: "x" }, spare, other);
  assert.equal((await enter({ pass: "x" }, spare, other)).status, 429);
  assert.equal((await enter({ bot: renewed.token }, helper.device, other)).status, 200);
  console.log("Bad tokens are counted apart from people's sign-ins");

  // Deleted: its session ends at once, and its keys are replaced. Its messages keep their author.
  ana.seen.splice(0);
  await good(ana, { op: "bot.delete", botId: FIRST });
  assert.deepEqual(await ended(again), { reason: "This bot was deleted.", kind: "bot_deleted" });
  await ana.next(r => r.event === "member.forgotten" && r.userId === FIRST);
  await ana.next(r => r.event === "devices" && !r.devices.some(d => d.deviceId === helper.device.deviceId));
  const rekey = await ana.next(r => r.event === "e2ee.rekey" && r.channelId === news && r.epoch >= 3);
  assert(!rekey.devices.includes(helper.device.deviceId), JSON.stringify(rekey));
  assert.equal((await enter({ bot: renewed.token }, helper.device)).error, "bad_token");
  assert.equal((await byInvite()).error, "invite_invalid");
  assert.deepEqual(await list(ana), []);
  assert.deepEqual((await roster(ana)).map(m => m.userId), [1, 2, 3]);
  assert.deepEqual((await good(back, { op: "text.history", channelId: news })).messages.find(m => m.id === said.id).author,
    { id: FIRST, username: "Robot", avatar: null, kind: "bot" });
  for (const op of ["delete", "token", "update"]) await refused(ana, { op: `bot.${op}`, botId: FIRST, name: "Back" }, "not_found");
  await refused(ana, { op: "member.roles", userId: FIRST, roleIds: [] }, "not_found");
  assert.deepEqual(read("SELECT username,kind FROM members WHERE id=?", FIRST), [{ username: "Robot", kind: "bot" }]);
  assert.equal((await good(ana, { op: "bot.create", name: "Next" })).bot.id > FIRST, true);
  console.log("Deleting a bot passed");

  // The tokens are nowhere: not on disk, in the audit log or in what the server printed.
  for (const name of readdirSync(dir).filter(name => name.startsWith("voice.db"))) {
    for (const each of [token, own.token, renewed.token]) assert(!readFileSync(join(dir, name)).includes(each), `a token is in ${name}`);
  }
  child.kill();
  await once(child, "exit");
  for (const each of [token, own.token, renewed.token]) assert(!log.includes(each), "a token was printed");
  assert.deepEqual(read("SELECT actor,action,detail FROM audit_log WHERE action LIKE 'bot.%' ORDER BY id").filter(e => !/^(Racer|Loser)/.test(e.detail)).map(e => `${e.actor}|${e.action}|${e.detail}`),
    ["ben|bot.create|Helper", "ana|bot.token|Helper: stopped working, as the bot may now do more than whoever had it", "ana|bot.token|Helper",
      "ana|bot.update|Helper: renamed to Robot", "ana|bot.token|Robot", "ana|bot.delete|Robot", "ana|bot.create|Next"]);
  assert.deepEqual(read("SELECT DISTINCT actor FROM audit_log WHERE actor LIKE 'Helper%'"), [{ actor: "Helper (bot)" }]);
  console.log("Bot checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
