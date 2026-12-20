// Who watches a screen share, and channel passwords, on the native control plane.
//   node channel-access.mjs <invid-control> <peer>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-access-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const den = store.createChannel({ name: "Den", kind: "voice" });
  const notes = store.createChannel({ name: "notes", kind: "text" });
  store.touchMember(1, "ana", null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
    { stdio: ["ignore", "pipe", "inherit"] });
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
  const confirmation = Buffer.alloc(32, 1).toString("base64url");

  /** Signs in and registers a device that agrees every voice group it is put in by itself. */
  async function connect(id, name, device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const seen = [];
    let wake = () => {};
    let n = 1, auto = 0;
    process.stdin.on("error", () => {});
    const send = record => process.stdin.writable && process.stdin.write(JSON.stringify(record) + "\n");
    const step = (record, extra) => send({ id: `auto${++auto}`, channelId: record.channelId, generation: record.generation, ...extra });
    createInterface({ input: process.stdout }).on("line", text => {
      const record = JSON.parse(text);
      // Voice groups are agreed in the background, as an app does.
      if (record.event === "voice.roster") {
        const leader = record.roster[0].device === device.deviceId;
        step(record, { op: "voice.package", package: leader ? null : "cGFja2FnZQ" });
        if (leader && record.roster.length === 1) step(record, { op: "voice.confirm", confirmation });
      } else if (record.event === "voice.packages") {
        step(record, { op: "voice.welcome", welcome: "d2VsY29tZQ" });
        step(record, { op: "voice.confirm", confirmation });
      } else if (record.event === "voice.welcome") {
        step(record, { op: "voice.confirm", confirmation });
      }
      if (String(record.re).startsWith("auto")) return;
      seen.push(record);
      wake();
    });
    const client = { id, device, process, seen, send,
      /** The next record matching, among those not yet taken. */
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          const left = end - Date.now();
          assert(left > 0, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.channels && !r.devices && !r.categories && !r.permissions && !r.event?.startsWith("voice."))).slice(-900)}`);
          await Promise.race([new Promise(resolve => { wake = resolve; }), sleep(left, null, { ref: false })]);
        }
      },
      /** The reply to a request. A channel change over the person's ration waits and goes again. */
      async ask(record) {
        for (;;) {
          const id = ++n;
          client.lastId = id;
          send({ id, ...record });
          const reply = await client.next(r => r.re === id);
          if (reply.message !== "You're changing channels too quickly.") return reply;
          await sleep(reply.retryAfter);
        }
      },
      /** Whether nothing matching arrives within `wait` ms. */
      async quiet(matches, wait = 400) {
        try { await client.next(matches, wait); return false; } catch { return true; }
      },
      /** Closes the connection; the server keeps the seat as for any drop. */
      async kill() {
        process.stdin.end();
        await once(process, "exit", { signal: AbortSignal.timeout(8000) });
      },
    };
    clients.push(client);
    send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    client.hello = hello;
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.channels = (await client.next(r => r.event === "channels")).channels;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const join_ = async (client, channelId, extra = {}) => client.ask({ op: "channel.join", channelId, ...extra });
  const viewers = (client, sharer, list) => client.next(r => r.event === "share.viewers" && r.userId === sharer && r.viewers.join() === list.join());
  const quietViewers = client => client.quiet(r => r.event === "share.viewers");

  const ana = await connect(1, "ana");
  assert(ana.hello.features.includes("share.viewers") && ana.hello.features.includes("channel.password"), JSON.stringify(ana.hello.features));
  assert.deepEqual(ana.channels.map(c => c.hasPassword), ana.channels.map(() => false));
  const ben = await connect(2, "ben");
  const cal = await connect(3, "cal");
  const dan = await connect(4, "dan");
  for (const client of [ana, ben, cal]) assert.equal((await join_(client, lobby.id)).ok, true);
  assert.equal((await join_(dan, den.id)).ok, true);

  // Who watches a screen share: only someone in the sharer's channel, and never the sharer.
  const watch = (client, userId, watching = true) => client.ask({ op: "share.watch", userId, watching });
  assert.equal((await watch(ana, 1)).error, "invalid");
  assert.equal((await ben.ask({ op: "share.watch", userId: "ana", watching: true })).error, "invalid");
  assert.equal((await ben.ask({ op: "share.watch", userId: 1 })).error, "invalid");
  assert.equal((await watch(dan, 1)).error, "not_found");
  assert.equal((await watch(ben, 99)).error, "not_found");
  assert.equal((await watch(ben, 1)).ok, true);
  for (const client of [ana, ben, cal]) await viewers(client, 1, [2]);
  assert(await quietViewers(dan));
  // Watching again changes nothing.
  assert.equal((await watch(ben, 1)).ok, true);
  assert(await quietViewers(ana));
  assert.equal((await watch(cal, 1)).ok, true);
  for (const client of [ana, ben, cal]) await viewers(client, 1, [2, 3]);
  // Someone arriving is told who watches each share there.
  assert.equal((await join_(dan, lobby.id)).ok, true);
  await viewers(dan, 1, [2, 3]);
  assert(await quietViewers(dan));
  // Leaving the channel stops watching.
  assert.equal((await cal.ask({ op: "channel.leave" })).ok, true);
  for (const client of [ana, ben, dan]) await viewers(client, 1, [2]);
  assert(await quietViewers(cal));
  // As does saying so; an empty list is told once.
  assert.equal((await watch(ben, 1, false)).ok, true);
  for (const client of [ana, ben, dan]) await viewers(client, 1, []);
  assert.equal((await watch(ben, 1, false)).ok, true);
  assert(await quietViewers(ana));
  // As does moving to another channel, and a dropped connection, at once.
  assert.equal((await watch(ben, 1)).ok, true);
  await viewers(ana, 1, [2]);
  assert.equal((await watch(dan, 1)).ok, true);
  await viewers(ana, 1, [2, 4]);
  assert.equal((await join_(dan, den.id)).ok, true);
  await viewers(ana, 1, [2]);
  await ben.kill();
  await viewers(ana, 1, []);
  // One person counts once, whichever device watches.
  const ben2 = await connect(2, "ben");
  assert.equal((await join_(ben2, lobby.id)).ok, true);
  assert.equal((await watch(ben2, 1)).ok, true);
  await viewers(ana, 1, [2]);
  // When the sharer leaves, their viewers are cleared for the channel and for them.
  assert.equal((await join_(ana, den.id)).ok, true);
  await viewers(ben2, 1, []);
  await viewers(ana, 1, []);
  assert.equal((await watch(ben2, 1)).error, "not_found");
  // Back in the lobby for what follows.
  assert.equal((await join_(ana, lobby.id)).ok, true);
  assert(await quietViewers(ana));

  // Channel passwords: on voice channels other than the default, never shown.
  for (const [request, message] of [
    [{ op: "channel.create", name: "Memo", kind: "text", password: "x" }, "Text channels can't have a password."],
    [{ op: "channel.create", name: "Vault", password: "x".repeat(129) }, "A channel password can be up to 128 characters."],
    [{ op: "channel.create", name: "Vault", password: 5 }, "A channel password is text."],
    [{ op: "channel.update", channelId: lobby.id, password: "x" }, "The default channel can't have a password; everyone lands there when they connect."],
    [{ op: "channel.update", channelId: notes.id, password: "x" }, "Text channels can't have a password."]]) {
    const refusal = await ana.ask(request);
    assert.deepEqual([refusal.error, refusal.message], ["invalid", message], JSON.stringify(request));
  }
  assert.equal((await ana.ask({ op: "channel.update", channelId: lobby.id, password: null })).ok, true);
  assert.equal((await ana.ask({ op: "channel.update", channelId: notes.id, password: "" })).ok, true);
  assert.equal((await ben2.ask({ op: "channel.create", name: "Vault", password: "x" })).error, "forbidden");
  const vault = (await ana.ask({ op: "channel.create", name: "Vault", password: "x".repeat(127) + "y" })).channel;
  assert.equal(vault.hasPassword, true);
  assert(!JSON.stringify(vault).includes("scrypt") && !("password" in vault));
  const told = (await ben2.next(r => r.event === "channels" && r.channels.some(c => c.id === vault.id))).channels;
  assert.equal(told.find(c => c.id === vault.id).hasPassword, true);
  assert(!JSON.stringify(told).includes("scrypt"));
  const stored = () => {
    const read = new DatabaseSync(db, { readOnly: true });
    try { return read.prepare("SELECT value FROM settings WHERE key=?").get(`channelPassword.${vault.id}`)?.value; } finally { read.close(); }
  };
  assert.match(stored(), /^scrypt\$N=16384,r=8,p=1\$/);
  // A password can be changed; leaving it out changes nothing.
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: "open sesame" })).channel.hasPassword, true);
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, name: "The Vault" })).channel.hasPassword, true);
  // A passworded channel can't become the default.
  const made = await ana.ask({ op: "channel.update", channelId: vault.id, isDefault: true });
  assert.deepEqual([made.error, made.message], ["invalid", "A channel with a password can't be the default. Remove its password first."]);

  // Joining needs it, unless one manages channels.
  const missing = await join_(cal, vault.id);
  assert.deepEqual([missing.error, missing.message], ["password_required", "This channel needs a password."]);
  assert.equal((await join_(cal, vault.id, { password: "" })).error, "password_required");
  const wrong = await join_(cal, vault.id, { password: "open sesam" });
  assert.deepEqual([wrong.error, wrong.message], ["wrong_password", "That password isn't right."]);
  assert.deepEqual(await join_(cal, vault.id, { password: "open sesame" }), { re: cal.lastId, ok: true, channelId: vault.id });
  assert.equal((await join_(ana, vault.id)).ok, true);
  // Someone already inside asks again without it.
  assert.equal((await join_(cal, vault.id)).ok, true);
  // Changing the password puts nobody out.
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: "new words" })).ok, true);
  assert(await cal.quiet(r => r.event === "moved"));
  assert.equal((await join_(ben2, vault.id, { password: "open sesame" })).error, "wrong_password");
  // A dropped connection returns to its kept seat without it.
  ana.seen.splice(0, ana.seen.length, ...ana.seen.filter(r => r.event !== "presence"));
  await cal.kill();
  await ana.next(r => r.event === "presence" && !r.members.some(m => m.id === 3));
  const cal2 = await connect(3, "cal", cal.device);
  assert.equal((await join_(cal2, vault.id)).ok, true);
  // Someone allowed to move people brings them in without it.
  assert.equal((await ana.ask({ op: "member.move", userId: 4, channelId: vault.id })).ok, true);
  assert.equal((await dan.next(r => r.event === "moved")).channelId, vault.id);
  // Five wrong passwords in a minute, and even the right one waits.
  for (let tries = 1; tries < 5; tries += 1) assert.equal((await join_(ben2, vault.id, { password: `guess ${tries}` })).error, "wrong_password");
  const slowed = await join_(ben2, vault.id, { password: "new words" });
  assert.deepEqual([slowed.error, slowed.message], ["busy", "Too many attempts. Try again in a minute."]);
  assert(slowed.retryAfter > 0 && slowed.retryAfter <= 60, JSON.stringify(slowed));
  // Another session of the same person is counted on its own.
  const ben3 = await connect(2, "ben");
  assert.equal((await join_(ben3, vault.id, { password: "new words" })).ok, true);
  // Clearing it opens the channel; deleting the channel removes the record.
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: null })).channel.hasPassword, false);
  assert.equal(stored(), undefined);
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: "again" })).channel.hasPassword, true);
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: "" })).channel.hasPassword, false);
  assert.equal((await ana.ask({ op: "channel.update", channelId: vault.id, password: "last" })).ok, true);
  assert.equal((await ana.ask({ op: "channel.delete", channelId: vault.id })).ok, true);
  assert.equal(stored(), undefined);
  console.log("Screen share viewers and channel passwords passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
