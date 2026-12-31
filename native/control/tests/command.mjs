// Slash commands (`command`): a bot's list and who is told of it, and the
// sealed message that asks a bot for something: who may send one, what it
// says to everyone who gets it, and what is refused.
//   node command.mjs <invid-control> <peer>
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
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-command-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const news = store.createChannel({ name: "News", kind: "text" }).id;
  const secret = store.createChannel({ name: "Secret", kind: "text" }).id;
  const quiet = store.createChannel({ name: "Quiet", kind: "text" }).id;
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  store.setOverride(secret, "everyone", [], ["channel.view"]);
  store.setOverride(quiet, "everyone", [], ["command.use"]);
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
  const person = (id, name) => ({ pass: issuer.pass(server, { id, name }) });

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
  /** Writes a message as an app seals one, with `more` beside it, and gives the server's answer. */
  const say = async (client, generation, body, more = {}, channelId = news, epoch = 1) => {
    const id = `say ${body}`;
    client.send({ seal: { id, channelId, epoch, generation, body, ...more } });
    return client.next(r => r.re === id);
  };
  const heard = async (client, body) => (await client.next(r => r.event === "message" && r.message.opened?.body === body)).message;
  /** The next list of commands that says what is looked for. */
  const told = async (client, matches) => (await client.next(r => r.event === "commands" && matches(r.bots))).bots;

  const ana = await connect(1, "ana");
  assert(ana.hello.features.includes("command"));
  assert.deepEqual(await told(ana, () => true), []);
  const ben = await connect(2, "ben");
  await start(ana, news, 1, [ben]);
  await start(ana, secret, 1, []);
  await start(ana, quiet, 1, [ben]);
  const { bot, token } = await good(ana, { op: "bot.create", name: "Dice" });
  let dice = await connectBot(token, bot.id, "Dice");
  for (const channelId of [news, quiet]) {
    const { epochs } = await good(dice, { op: "e2ee.keys", channelId });
    if (!epochs.length) await dice.next(r => r.event === "e2ee.commit" && r.commit.channelId === channelId);
  }

  // Set by the bot itself, told to everyone with whether it is here.
  const roll = { name: "roll", description: "Roll dice", options: [{ name: "sides", description: "How many", type: "integer", required: true }] };
  const ping = { name: "ping", description: "Answer", options: [] };
  assert.equal(await refused(ana, { op: "command.set", commands: [ping] }, "forbidden"), "Only a bot sets its commands.");
  await refused(dice, { op: "command.set", commands: [{ name: "No", description: "x" }] }, "invalid");
  assert.deepEqual((await good(dice, { op: "command.set", commands: [roll, { name: "ping", description: "Answer" }] })).commands, [roll, ping]);
  const listed = { id: bot.id, name: "Dice", commands: [roll, ping] };
  for (const client of [ana, ben, dice]) assert.deepEqual(await told(client, bots => bots.length), [listed]);
  // The same again changes nothing.
  ben.seen.splice(0);
  await good(dice, { op: "command.set", commands: [roll, ping] });
  assert(await ben.quiet(r => r.event === "commands", 1500));
  // Someone who comes later is told as they sign in.
  const cy = await connect(3, "cy");
  assert.deepEqual(await told(cy, () => true), [listed]);
  console.log("Setting commands passed");

  // Asked with a sealed message like any other, which says so to everyone.
  const wrapped = async (client, channelId) => {
    for (const until = Date.now() + 10000;; await sleep(50)) {
      if ((await good(client, { op: "e2ee.keys", channelId })).epochs.length) return;
      assert(Date.now() < until, `${client.name} got no key`);
    }
  };
  await wrapped(cy, news);
  const group = await gather(news, [ana, ben, cy, dice]);
  const asked = { bot: bot.id, name: "roll" };
  const sent = await say(ben, group, "/roll sides:6", { command: { ...asked, options: { sides: 6 } } });
  assert.equal(sent.ok, true, JSON.stringify(sent));
  assert.deepEqual(sent.message.command, asked);
  assert(!JSON.stringify({ ...sent.message, opened: null }).includes("sides"));
  for (const client of [ana, dice]) assert.deepEqual((await heard(client, "/roll sides:6")).command, asked);
  const plain = await say(ben, group, "just words", { command: null });
  assert.equal("command" in plain.message, false);
  const page = await good(cy, { op: "text.history", channelId: news });
  assert.deepEqual(page.messages.map(m => m.command), [asked, undefined]);
  // An edit neither adds nor changes one, and leaves the one there is.
  const edit = (body, messageId, command) => say(ben, group, body, { op: "text.edit", messageId, command });
  assert.equal((await edit("late", plain.message.id, asked)).error, "invalid");
  assert.equal((await edit("other", sent.message.id, { ...asked, name: "ping" })).error, "invalid");
  assert.equal("command" in (await edit("words", plain.message.id)).message, false);
  assert.deepEqual((await edit("/roll sides:8", sent.message.id)).message.command, asked);
  // Pinned, it still says so, and in a thread too.
  await good(ana, { op: "message.pin", messageId: sent.message.id });
  const pins = await good(ben, { op: "pins.list", channelId: news });
  assert.deepEqual(pins.messages.map(m => m.command), [asked]);
  const { thread } = await good(ben, { op: "thread.create", channelId: news, name: "Rolls" });
  await start(ana, thread.id, 1, [ben, cy, dice]);
  for (const client of [ben, dice]) await wrapped(client, thread.id);
  const inside = await gather(thread.id, [ana, ben, cy, dice]);
  const threaded = await say(ben, inside, "/roll in a thread", { command: asked }, thread.id);
  assert.deepEqual(threaded.message?.command, asked, JSON.stringify(threaded));
  assert.deepEqual((await heard(dice, "/roll in a thread")).command, asked);
  console.log("Asking a bot passed");

  // What is refused: nothing of it is stored.
  const before = read("SELECT count(*) AS n FROM messages")[0].n;
  for (const [command, error] of [[{ ...asked, name: "none" }, "not_found"], [{ ...asked, bot: bot.id + 1 }, "not_found"], [{ ...asked, bot: 1 }, "not_found"],
    [{ ...asked, bot: "x" }, "invalid"], [{ bot: bot.id }, "invalid"], ["roll", "invalid"], [[], "invalid"], [true, "invalid"]]) {
    assert.equal((await say(ben, group, "refused", { command })).error, error, JSON.stringify(command));
  }
  const byBot = await say(dice, group, "myself", { command: asked });
  assert.deepEqual([byBot.error, byBot.message], ["forbidden", "A bot can't use commands."]);
  // Where commands are not allowed, words still are.
  await wrapped(cy, quiet);
  const hushed = await gather(quiet, [ana, ben, cy, dice]);
  const no = await say(ben, hushed, "/ping", { command: { bot: bot.id, name: "ping" } }, quiet);
  assert.deepEqual([no.error, no.message], ["forbidden", "You can't use commands in Quiet."]);
  assert.equal((await say(ben, hushed, "hm", {}, quiet)).ok, true);
  // A bot that can't see the channel isn't asked there.
  const unseen = await say(ana, hushed, "/ping", { command: { bot: bot.id, name: "ping" } }, secret);
  assert.deepEqual([unseen.error, unseen.message], ["not_found", "Dice can't see this channel."]);
  assert.equal(read("SELECT count(*) AS n FROM messages")[0].n, before + 1);
  console.log("Refusing commands passed");

  // Renamed, gone, back and deleted.
  await good(ana, { op: "bot.update", botId: bot.id, name: "Cup" });
  await told(ben, bots => bots[0]?.name === "Cup");
  // Who is here is in `presence`, for everyone; the lists are not sent again for it.
  ben.seen.splice(0);
  cy.seen.splice(0);
  dice.process.stdin.end();
  for (const client of [ben, cy]) await client.next(r => r.event === "presence" && !r.members.some(m => m.id === bot.id));
  // An app shows it as away; the server takes a message for it all the same.
  const waiting = await gather(news, [ana, ben, cy]);
  assert.equal((await say(ben, waiting, "/ping", { command: { bot: bot.id, name: "ping" } })).ok, true);
  dice = await connectBot(token, bot.id, "Cup", dice.device);
  await ben.next(r => r.event === "presence" && r.members.some(m => m.id === bot.id && m.kind === "bot"));
  assert(await ben.quiet(r => r.event === "commands", 1500));
  assert.deepEqual(await told(dice, () => true), [{ ...listed, name: "Cup" }]);
  // Of quick changes, everyone is left with the last.
  for (let n = 0; n < 6; n++) {
    const last = `last-${n}`;
    dice.send({ id: `a${n}`, op: "command.set", commands: [roll] });
    dice.send({ id: `b${n}`, op: "command.set", commands: [{ ...ping, name: last }] });
    for (const id of [`a${n}`, `b${n}`]) assert.equal((await dice.next(r => r.re === id)).ok, true);
    for (const client of [ben, cy]) await told(client, bots => bots[0].commands[0].name === last);
  }
  assert(await ben.quiet(r => r.event === "commands", 1500));
  // A deleted message is no command.
  await good(ben, { op: "text.delete", messageId: sent.message.id });
  assert.deepEqual(read("SELECT command FROM messages WHERE id=?", sent.message.id), [{ command: null }]);
  await good(ana, { op: "bot.delete", botId: bot.id });
  assert.deepEqual(await told(ben, bots => !bots.length), []);
  assert.deepEqual(read("SELECT actor,action,detail FROM audit_log WHERE action LIKE 'command.%'").map(e => `${e.actor}|${e.action}|${e.detail}`),
    ["Dice (bot)|command.set|2 commands", ...Array(12).fill("Cup (bot)|command.set|1 command")]);
  console.log("Command checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
