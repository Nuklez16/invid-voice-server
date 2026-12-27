// Nicknames (`member.nickname`) and custom statuses (`member.status`): who may
// set them, who is told, and a status that ends by itself.
//   node nickname.mjs <invid-control> <peer>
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
const dir = mkdtempSync(join(tmpdir(), "invid-nickname-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"], [4, "dee"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const mods = store.createRole({ name: "Mods", colour: null, permissions: ["nickname.manage"], mentionable: false, hoist: false });
  for (const id of [2, 4]) store.grantRole(id, mods.id, "fixture");
  store.addEmoji({ id: "em_pog", name: "pog_champ", type: "image/png", size: 1 });
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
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
    let n = 1, pending;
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
    };
    clients.push(client);
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, client.hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const refused = async (client, record, error, message) => {
    const reply = await client.ask(record);
    assert.deepEqual([reply.ok, reply.error, reply.message], [false, error, message], JSON.stringify(reply));
    return reply;
  };
  /** The next presence where member `id` passes `test`; older ones are dropped, so each call moves on. */
  const shows = async (client, id, test, wait) => {
    let seen;
    do seen = await client.next(r => r.event === "presence", wait); while (!seen.members.some(m => m.id === id && test(m)));
    return seen.members.find(m => m.id === id);
  };

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(["member.nickname", "member.status"].every(name => ana.hello.features.includes(name)));

  // Anyone names themselves; everyone is told, with the account name kept.
  assert.equal((await cy.ask({ op: "nickname.set", name: "  Cy the Great " })).ok, true);
  const known = await ana.next(r => r.event === "member.known" && r.member.nickname);
  console.log("  member.known:", JSON.stringify(known.member));
  assert.deepEqual([known.member.userId, known.member.name, known.member.nickname], [3, "cy", "Cy the Great"]);
  const seen = await shows(ana, 3, m => m.nickname);
  assert.deepEqual([seen.username, seen.nickname], ["cy", "Cy the Great"]);
  const { members } = await ana.ask({ op: "member.list" });
  assert.deepEqual(members.map(m => [m.userId, m.nickname, "nickname" in m]), [[1, undefined, false], [2, undefined, false], [3, "Cy the Great", true], [4, undefined, false]]);
  await refused(cy, { op: "nickname.set", name: "n".repeat(33) }, "invalid", "A nickname can be up to 32 characters.");
  await refused(cy, { op: "nickname.set", name: 5 }, "invalid", "A nickname is text, or null to remove it.");

  // Someone else's: the permission, and a role below one's own.
  await refused(cy, { op: "nickname.set", userId: 2, name: "Benny" }, "forbidden", "You don't have permission to do that.");
  await refused(ben, { op: "nickname.set", userId: 4, name: "Dee Dee" }, "forbidden", "dee's role is as high as yours or higher.");
  await refused(ben, { op: "nickname.set", userId: 1, name: "Annie" }, "forbidden", "ana's role is as high as yours or higher.");
  await refused(ben, { op: "nickname.set", userId: 77, name: "Who" }, "not_found", "That person has not connected to this server.");
  assert.equal((await ben.ask({ op: "nickname.set", userId: 3, name: "Sea" })).ok, true);
  await shows(cy, 3, m => m.nickname === "Sea");

  // It stays while they are away, for people who arrive later too.
  cy.process.stdin.end();
  await ana.next(r => r.event === "member.gone" && r.userId === 3);
  const dee = await connect(4, "dee");
  assert.equal((await dee.ask({ op: "member.list" })).members.find(m => m.userId === 3).nickname, "Sea");
  const back = await connect(3, "cy");
  await shows(dee, 3, m => m.nickname === "Sea");

  // Not while timed out, and at most five changes a minute.
  assert.equal((await ana.ask({ op: "member.timeout", userId: 3, minutes: 5 })).ok, true);
  const late = await refused(back, { op: "nickname.set", name: null }, "timed_out", "You are timed out and can't change your nickname for now.");
  assert(late.timeoutUntil > Date.now() && late.retryAfter > 0);
  assert.equal((await ana.ask({ op: "member.timeout", userId: 3, minutes: 0 })).ok, true);
  assert.equal((await back.ask({ op: "nickname.set", name: "" })).ok, true);
  await shows(dee, 3, m => !("nickname" in m));
  for (let n = 1; n <= 5; n++) assert.equal((await dee.ask({ op: "nickname.set", name: `Dee ${n}` })).ok, true);
  const slow = await refused(dee, { op: "nickname.set", name: "Dee 6" }, "slow_down", "You're changing nicknames too quickly.");
  assert(slow.retryAfter > 0 && slow.retryAfter <= 60_000);
  console.log("Nickname checks passed");

  // A status, beside `away`; left out of a later voice.state, it stays.
  const until = Date.now() + 3_600_000;
  assert.equal((await ben.ask({ op: "voice.state", status: { text: " Raiding ", emoji: "\u{1f3ae}", until } })).ok, true);
  const raiding = await shows(ana, 2, m => m.status);
  console.log("  status:", JSON.stringify(raiding.status));
  assert.deepEqual([raiding.status, raiding.away], [{ text: "Raiding", emoji: "\u{1f3ae}", until }, false]);
  assert.equal((await ben.ask({ op: "voice.state", muted: true, away: true, awayMessage: "Out" })).ok, true);
  const away = await shows(ana, 2, m => m.away);
  assert.deepEqual([away.muted, away.awayMessage, away.status.text], [true, "Out", "Raiding"]);
  // One that is refused changes nothing, the mute beside it included.
  await refused(ben, { op: "voice.state", muted: false, status: { text: "x".repeat(81) } }, "invalid", "A status can be up to 80 characters.");
  await refused(ben, { op: "voice.state", muted: false, status: { text: "x", emoji: "no" } }, "invalid", "That is not an emoji.");
  await refused(ben, { op: "voice.state", muted: false, status: { text: "x", until: Date.now() + 8 * 24 * 3_600_000 } }, "invalid", "A status can last up to 7 days.");
  assert(await ana.quiet(r => r.event === "presence" && r.members.some(m => m.id === 2 && !m.muted)));

  // Another server's emoji is no reason to refuse it: the text is kept without it.
  assert.equal((await ben.ask({ op: "voice.state", status: { text: "Raiding", emoji: ":elsewhere:", until } })).ok, true);
  assert.deepEqual((await shows(ana, 2, m => m.status && !m.status.emoji)).status, { text: "Raiding", until });
  // Nothing is left of an emoji alone.
  assert.equal((await ben.ask({ op: "voice.state", status: { text: "", emoji: ":elsewhere:" } })).ok, true);
  await shows(ana, 2, m => !("status" in m));
  assert.equal((await ben.ask({ op: "voice.state", status: { text: "Raiding", until } })).ok, true);
  await shows(ana, 2, m => m.status);

  // From the most recently active device that has one.
  const phone = await connect(2, "ben", makeDevice(2));
  assert.equal((await phone.ask({ op: "activity" })).ok, true);
  assert.equal((await shows(ana, 2, m => m.devices === 2)).status.text, "Raiding");
  assert.equal((await phone.ask({ op: "voice.state", status: { text: "On my phone", emoji: ":pog_champ:" } })).ok, true);
  assert.deepEqual((await shows(ana, 2, m => m.status?.text !== "Raiding")).status, { text: "On my phone", emoji: ":pog_champ:" });
  assert.equal((await ben.ask({ op: "activity" })).ok, true);
  assert.equal((await ben.ask({ op: "voice.state" })).ok, true);
  await shows(ana, 2, m => m.status?.text === "Raiding");
  assert.equal((await ben.ask({ op: "voice.state", status: null })).ok, true);
  await shows(ana, 2, m => m.status?.text === "On my phone");
  // Timed out, it stays and can be cleared, but none can be set; a mute alone still goes through.
  const status = (text, more = {}) => ({ op: "voice.state", status: { text }, ...more });
  assert.equal((await ben.ask(status("Before"))).ok, true);
  await shows(ana, 2, m => m.status?.text === "Before");
  assert.equal((await ana.ask({ op: "member.timeout", userId: 2, minutes: 5 })).ok, true);
  await shows(ana, 2, m => m.timeoutUntil);
  const silenced = await refused(ben, status("Rude", { muted: true }), "timed_out", "You are timed out and can't set a status for now.");
  assert(silenced.timeoutUntil > Date.now() && silenced.retryAfter > 0);
  assert.equal((await ben.ask({ op: "voice.state", muted: true })).ok, true);
  assert.equal((await shows(ana, 2, m => m.muted)).status.text, "Before");
  // Connecting again works as ever, the mute the app sends included.
  const tablet = await connect(2, "ben", makeDevice(2));
  assert.equal((await tablet.ask({ op: "voice.state", muted: true })).ok, true);
  await refused(tablet, status("Rude", { muted: true }), "timed_out", "You are timed out and can't set a status for now.");
  assert.equal((await tablet.ask({ op: "activity" })).ok, true);
  tablet.process.stdin.end();
  assert.equal((await ben.ask({ op: "voice.state", status: null })).ok, true);
  await shows(ana, 2, m => m.devices === 2 && m.status?.text === "On my phone");
  assert.equal((await ana.ask({ op: "member.timeout", userId: 2, minutes: 0 })).ok, true);
  assert.equal((await ben.ask(status("After"))).ok, true);
  await shows(ana, 2, m => m.status?.text === "After");
  assert.equal((await ben.ask({ op: "voice.state", status: null })).ok, true);
  // It is kept with the connection: gone with it.
  phone.process.stdin.end();
  await shows(ana, 2, m => m.devices === 1 && !("status" in m));

  // One that ends is dropped and announced within about 15 seconds.
  const ends = Date.now() + 1500;
  assert.equal((await dee.ask({ op: "voice.state", status: { text: "Back soon", until: ends } })).ok, true);
  await shows(ana, 4, m => m.status?.until === ends);
  await shows(ana, 4, m => !("status" in m), 18_000);
  const took = Date.now() - ends;
  console.log(`  an ended status went after ${took} ms`);
  assert(took >= 0 && took < 16_500);
  console.log("Custom status checks passed");

  child.kill();
  await once(child, "exit");
  const audit = new DatabaseSync(db, { readOnly: true });
  const entries = audit.prepare("SELECT actor,action,detail FROM audit_log ORDER BY id").all().map(e => `${e.actor}|${e.action}|${e.detail}`);
  audit.close();
  // Only what a moderator did to someone else is recorded.
  assert.deepEqual(entries.filter(e => e.includes("nickname")), ['ben|nickname.set|cy: "Sea"']);
  console.log("Nickname and status checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
