// The AFK channel (`channel.afk`): set, cleared and refused by `channel.update`,
// listed on channels, silent inside, and idle members moved there by the
// server. A "minute" here is 1 s (`INVID_TEST_AFK_UNIT_MS`, debug builds).
//   node afk.mjs <invid-control> <peer>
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
const dir = mkdtempSync(join(tmpdir(), "invid-afk-"));
const issuer = makeIssuer();
const clients = [];
const UNIT = 1000;
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const studio = store.createChannel({ name: "Studio", kind: "voice" });
  const away = store.createChannel({ name: "Away", kind: "voice" });
  const chat = store.createChannel({ name: "Chat", kind: "text" });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"], [4, "dee"], [5, "eve"], [6, "fred"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  // Dee may not join the AFK channel.
  const restless = store.createRole({ name: "Restless", colour: null, permissions: [], mentionable: false, hoist: false });
  store.grantRole(4, restless.id, "fixture");
  store.setOverride(away.id, restless.id, [], ["voice.connect"]);
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
    { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, INVID_TEST_AFK_UNIT_MS: String(UNIT) } });
  const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
  const port = Number(String(line).split(":")[1]);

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

  /** Signs in, opens the QUIC session and registers a device. */
  async function connect(id, name, device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending, beat;
    const client = { id, name, process, seen,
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
      /** Sends `activity` now and every 300 ms until `still()`. */
      active() {
        client.send({ id: ++n, op: "activity" });
        beat = setInterval(() => client.send({ id: ++n, op: "activity" }), 300);
      },
      still() { clearInterval(beat); },
    };
    clients.push(client);
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, client.hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  /** A channel change, waiting out the admin rate limit (10 at once, one a second). */
  async function update(client, change, op = "channel.update") {
    for (;;) {
      const reply = await client.ask({ op, ...change });
      if (reply.error !== "slow_down") return reply;
      await sleep(reply.retryAfter + 20);
    }
  }
  const refused = async (client, change, message) => {
    const reply = await update(client, change);
    assert.deepEqual([reply.ok, reply.error, reply.message], [false, "invalid", message], JSON.stringify(reply));
    return reply;
  };
  const afkOf = channels => channels.filter(c => "isAfk" in c || "afkMinutes" in c);
  const enter = async (client, channel) => assert.equal((await client.ask({ op: "channel.join", channelId: channel })).ok, true);
  const leave = async client => assert.equal((await client.ask({ op: "channel.leave" })).ok, true);
  const movedTo = (client, wait = 4 * UNIT) => client.next(r => r.event === "moved", wait);

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  assert(ana.hello.features.includes("channel.afk"));
  assert.deepEqual(afkOf(ana.hello.channels), []);

  // Every refusal, and nothing written by one.
  const NOT_VOICE = "Only a voice channel can be the AFK channel.";
  const NOT_DEFAULT = "The default channel can't be the AFK channel; everyone lands there when they connect.";
  const NO_PASSWORD = "A channel with a password can't be the AFK channel. Remove its password first.";
  const shown = await refused(ana, { channelId: chat.id, isAfk: true }, NOT_VOICE);
  console.log("  refusal:", JSON.stringify(shown));
  await refused(ana, { channelId: lobby.id, isAfk: true }, NOT_DEFAULT);
  await refused(ana, { channelId: away.id, isAfk: "yes" }, "isAfk is true or false.");
  await refused(ana, { channelId: away.id, isAfk: true, afkMinutes: 0 }, "The AFK timeout must be a whole number from 1 to 240.");
  await refused(ana, { channelId: away.id, isAfk: true, afkMinutes: 241 }, "The AFK timeout must be a whole number from 1 to 240.");
  await refused(ana, { channelId: studio.id, afkMinutes: 5 }, "Only the AFK channel has an AFK timeout.");
  assert.equal((await update(ana, { channelId: away.id, password: "secret" })).ok, true);
  await refused(ana, { channelId: away.id, isAfk: true }, NO_PASSWORD);
  assert.equal((await update(ana, { channelId: away.id, password: null })).ok, true);
  assert.equal((await ben.ask({ op: "channel.update", channelId: away.id, isAfk: true })).error, "forbidden");

  // Set: the reply, everyone's channel list and permissions say so.
  const set = await update(ana, { channelId: away.id, isAfk: true, afkMinutes: 1 });
  console.log("  channel:", JSON.stringify(set.channel));
  assert.deepEqual([set.ok, set.channel.isAfk, set.channel.afkMinutes], [true, true, 1]);
  const listed = await ben.next(r => r.event === "channels" && afkOf(r.channels).length === 1);
  assert.deepEqual(afkOf(listed.channels).map(c => [c.id, c.isAfk, c.afkMinutes]), [[away.id, true, 1]]);
  const rights = (await ben.next(r => r.event === "permissions" && !r.permissions[away.id]?.includes("voice.speak"))).permissions;
  for (const key of ["voice.speak", "voice.screenshare", "watch.start"]) {
    assert(!rights[away.id].includes(key), `${key} in the AFK channel`);
    assert(rights[studio.id].includes(key), `${key} elsewhere`);
  }
  assert(rights[away.id].includes("voice.connect") && rights[away.id].includes("text.send"));
  // While it is the AFK channel it takes no password and can't be the default.
  await refused(ana, { channelId: away.id, password: "secret" }, "The AFK channel can't have a password.");
  await refused(ana, { channelId: away.id, isDefault: true }, "The AFK channel can't be the default. Stop using it as the AFK channel first.");
  // The timeout alone, on the AFK channel.
  assert.equal((await update(ana, { channelId: away.id, afkMinutes: 2 })).channel.afkMinutes, 2);
  await ben.next(r => r.event === "channels" && r.channels.find(c => c.id === away.id).afkMinutes === 2);
  // Another channel replaces it; false clears it.
  assert.equal((await update(ana, { channelId: studio.id, isAfk: true })).channel.isAfk, true);
  const replaced = await ben.next(r => r.event === "channels" && r.channels.find(c => c.id === studio.id).isAfk);
  assert.deepEqual(afkOf(replaced.channels).map(c => [c.id, c.afkMinutes]), [[studio.id, 2]]);
  assert.equal((await update(ana, { channelId: away.id, isAfk: false })).ok, true);
  assert.equal((await update(ana, { channelId: studio.id, isAfk: false })).channel.isAfk, undefined);
  await ben.next(r => r.event === "channels" && afkOf(r.channels).length === 0);
  // Deleting the AFK channel leaves none.
  const temp = (await update(ana, { name: "Temp", kind: "voice" }, "channel.create")).channel;
  assert.equal((await update(ana, { channelId: temp.id, isAfk: true })).ok, true);
  await ben.next(r => r.event === "channels" && r.channels.find(c => c.id === temp.id)?.isAfk);
  assert.equal((await update(ana, { channelId: temp.id }, "channel.delete")).ok, true);
  const after = await ben.next(r => r.event === "channels" && !r.channels.some(c => c.id === temp.id));
  assert.deepEqual(afkOf(after.channels), []);
  assert.equal((await update(ana, { channelId: away.id, isAfk: true, afkMinutes: 1 })).ok, true);
  await ben.next(r => r.event === "channels" && r.channels.find(c => c.id === away.id).isAfk);
  console.log("AFK channel setting checks passed");

  // Inside, nobody speaks or shares, and watch together can't start.
  await enter(ben, away.id);
  const roster = await ben.next(r => r.event === "voice.roster" && r.channelId === away.id);
  const step = { channelId: away.id, generation: roster.generation };
  assert.equal((await ben.ask({ op: "voice.package", ...step, package: null })).ok, true);
  assert.equal((await ben.ask({ op: "voice.confirm", ...step, confirmation: Buffer.alloc(32, 1).toString("base64url") })).ok, true);
  const silent = await ben.next(r => r.event === "voice.grant" && r.room === roster.generation);
  console.log("  grant in the AFK channel:", JSON.stringify({ microphone: silent.microphone, screenshare: silent.screenshare }));
  assert.deepEqual([silent.microphone, silent.screenshare], [false, false]);
  assert.equal((await ana.ask({ op: "channel.join", channelId: away.id })).ok, true);
  assert.equal((await ana.ask({ op: "watch.add", url: "https://youtu.be/M7lc1UVf-VE", title: "Clip" })).error, "forbidden");
  await leave(ana);
  await leave(ben);
  console.log("Silence in the AFK channel checks passed");

  // Idle past the limit with activity reported once: moved, and others told why.
  await enter(ben, lobby.id);
  ben.send({ id: 900, op: "activity" });
  const began = Date.now();
  const moved = await movedTo(ben);
  const waited = Date.now() - began;
  console.log(`  moved after ${waited} ms:`, JSON.stringify(moved));
  assert.deepEqual(moved, { event: "moved", channelId: away.id, reason: "AFK timeout moved you to Away.", cause: "afk" });
  assert(waited >= UNIT * 0.9, `moved after ${waited} ms`);
  const told = await ana.next(r => r.event === "member.moved" && r.userId === 2);
  console.log("  member.moved:", JSON.stringify(told));
  assert.deepEqual(told, { event: "member.moved", userId: 2, channelId: away.id, by: "AFK timeout", cause: "afk" });
  await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.channelId === away.id);
  // Nobody is moved back, or again.
  assert(await ben.quiet(r => r.event === "moved", 2.5 * UNIT));
  await leave(ben);

  // At once: an app that never reports activity, someone who may not go
  // there, someone active, and someone idle on one device but active on another.
  const cy = await connect(3, "cy");
  const dee = await connect(4, "dee");
  const eve = await connect(5, "eve");
  const evePhone = await connect(5, "eve", makeDevice(5));
  const fred = await connect(6, "fred");
  await enter(cy, lobby.id);
  await enter(dee, lobby.id);
  dee.send({ id: 900, op: "activity" });
  await enter(eve, studio.id);
  eve.send({ id: 900, op: "activity" });
  evePhone.active();
  await enter(fred, studio.id);
  fred.active();
  await sleep(3.5 * UNIT);
  for (const client of [cy, dee, eve, fred]) assert(await client.quiet(r => r.event === "moved", 10), `${client.name} moved`);
  evePhone.still();
  fred.still();
  const [eveMoved, fredMoved] = await Promise.all([movedTo(eve), movedTo(fred)]);
  assert.deepEqual([eveMoved.channelId, eveMoved.cause, fredMoved.channelId, fredMoved.cause], [away.id, "afk", away.id, "afk"]);
  // The phone was not in voice, so it hears nothing of the move.
  assert(await evePhone.quiet(r => r.event === "moved" || r.event === "voice.elsewhere", 300));
  for (const client of [cy, dee]) assert(await client.quiet(r => r.event === "moved", 10), `${client.name} moved`);
  // Ana never reported activity either, and was never moved.
  assert(await ana.quiet(r => r.event === "moved", 10));
  for (const client of [cy, dee, eve, fred]) await leave(client);
  console.log("Idle moves and their exemptions passed");

  // Sharing to a viewer keeps the sharer; so does watch together playing.
  await enter(ben, lobby.id);
  ben.send({ id: 901, op: "activity" });
  await enter(ana, lobby.id);
  assert.equal((await ana.ask({ op: "share.watch", userId: 2, watching: true })).ok, true);
  await enter(fred, studio.id);
  fred.send({ id: 901, op: "activity" });
  await enter(cy, studio.id);
  assert.equal((await cy.ask({ op: "watch.add", url: "https://youtu.be/M7lc1UVf-VE", title: "Clip" })).ok, true);
  await sleep(3 * UNIT);
  assert(await ben.quiet(r => r.event === "moved", 10), "a sharer with a viewer moved");
  assert(await fred.quiet(r => r.event === "moved", 10), "moved while watch together plays");
  assert.equal((await ana.ask({ op: "share.watch", userId: 2, watching: false })).ok, true);
  assert.equal((await cy.ask({ op: "watch.pause", positionMs: 1000 })).ok, true);
  assert.equal((await movedTo(ben)).cause, "afk");
  assert.equal((await movedTo(fred)).cause, "afk");
  console.log("Sharing and watch together exemptions passed");

  child.kill();
  await once(child, "exit");
  const audit = new DatabaseSync(db, { readOnly: true });
  const entries = audit.prepare("SELECT actor,action,detail FROM audit_log ORDER BY at").all().map(e => `${e.actor}|${e.action}|${e.detail}`);
  audit.close();
  for (const entry of ["ana|channel.update|Away: AFK channel, AFK after 1 min", "ana|channel.update|Away: AFK after 2 min",
    "ana|channel.update|Studio: no longer the AFK channel", "AFK timeout|member.move|ben to Away", "AFK timeout|member.move|fred to Away"]) {
    assert(entries.includes(entry), `no audit entry ${entry}: ${entries.join("\n")}`);
  }
  console.log("AFK channel checks passed");
} finally {
  for (const client of clients) {
    client.still();
    if (client.process.exitCode === null) client.process.kill();
  }
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
