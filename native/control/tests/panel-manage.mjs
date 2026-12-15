// The web panel managing a server people are connected to: what it changes
// reaches their applications, and what it lists is what the 1.0.0 server
// reads from the same database.
//   node panel-manage.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { CHANNEL_KEYS, SERVER_KEYS } from "../../../src/permissions.ts";
import { CATEGORY_ICONS } from "../../../src/hub.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-manage-"));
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
try {
  const [clientPort, panelPort] = [await freePort(), await freePort()];
  cli("set", "clientPort", String(clientPort));
  cli("set", "panelPort", String(panelPort));
  const code = cli("setup-code");
  const log = [];
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
  createInterface({ input: child.stdout }).on("line", line => log.push(line));
  for (const end = Date.now() + 15000; !log.some(line => line.includes("Web panel: ")); await sleep(50)) assert(Date.now() < end, log.join("\n"));
  const cert = readFileSync(join(data, "tls/self-signed.crt"), "utf8");

  let cookie = "";
  async function api(method, path, body) {
    const response = await fetch(`http://127.0.0.1:${panelPort}/api${path}`, { method,
      headers: { ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(cookie ? { Cookie: cookie } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const set = response.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    return { status: response.status, ...(await response.json()) };
  }
  const good = async (method, path, body) => {
    const reply = await api(method, path, body);
    assert.equal(reply.ok ?? reply.status === 200, true, `${method} ${path}: ${JSON.stringify(reply)}`);
    return reply;
  };
  const refused = (reply, status, error, message) => assert.deepEqual([reply.status, reply.error, reply.message], [status, error, message], JSON.stringify(reply));
  await good("POST", "/setup", { code, password: "correct horse battery" });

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
    if (grant.status !== 200) return grant;
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    peers.push(process);
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { process,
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
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const lobby = ana.channels[0].id;
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby })).ok, true);

  // Channels and categories, as the panel's pages make them.
  const made = (await good("POST", "/categories", { name: "Games", icon: "sports_esports" })).category;
  assert.deepEqual([made.name, made.icon, made.image], ["Games", "sports_esports", null]);
  const room = (await good("POST", "/channels", { name: "Strategy", kind: "voice", categoryId: made.id, userLimit: 4 })).channel;
  assert.deepEqual([room.name, room.kind, room.categoryId, room.userLimit], ["Strategy", "voice", made.id, 4]);
  await ana.next(r => r.event === "channels" && r.channels.some(c => c.id === room.id));
  const notes = (await good("POST", "/channels", { name: "notes", kind: "text" })).channel;
  assert.equal((await good("PATCH", `/channels/${room.id}`, { name: "Tactics", description: "Plans." })).channel.name, "Tactics");
  assert.equal((await good("PATCH", `/categories/${made.id}`, { name: "Play" })).category.name, "Play");
  refused(await api("POST", "/channels", { name: "", kind: "voice" }), 400, "invalid", "A channel name is needed.");
  refused(await api("PATCH", "/channels/ch_nothing", { name: "x" }), 404, "not_found", "That channel no longer exists.");
  // The panel is not rationed as a person is: a page of edits goes through.
  for (let n = 0; n < 12; n += 1) await good("PATCH", `/channels/${notes.id}`, { topic: `topic ${n}` });
  const listed = (await good("GET", "/channels")).channels;
  await good("POST", "/channels/order", { ids: listed.map(c => c.id).reverse() });
  assert.deepEqual((await good("GET", "/channels")).channels.map(c => c.id), listed.map(c => c.id).reverse());

  // Roles: made, ordered, given to people; a permission reaches the person at once.
  const mods = (await good("POST", "/roles", { name: "Mods", permissions: ["member.kick"], colour: "#ff8800", hoist: true })).role;
  const helpers = (await good("POST", "/roles", { name: "Helpers", permissions: [] })).role;
  await good("POST", "/roles/order", { roleIds: [helpers.id, mods.id] });
  assert.equal((await good("PATCH", `/roles/${mods.id}`, { permissions: ["member.kick", "member.mute"] })).role.permissions.length, 2);
  await good("POST", "/members/2/roles", { roleIds: [mods.id] });
  assert.deepEqual((await ben.next(r => r.event === "me" && r.me.permissions.includes("member.mute"))).me.roles, [mods.id]);
  await good("POST", "/members/2/admin", { admin: 1 });
  await ben.next(r => r.event === "me" && r.me.admin);
  await good("POST", "/members/2/admin", { admin: false });
  await ben.next(r => r.event === "me" && !r.me.admin);
  await good("DELETE", `/roles/${helpers.id}`);
  refused(await api("DELETE", "/roles/admin"), 400, "invalid", (await api("DELETE", "/roles/admin")).message);

  // A channel's overrides, read back as they were set.
  const set = await good("PUT", `/channels/${room.id}/overrides`, { target: "everyone", allow: [], deny: ["voice.connect"] });
  assert.deepEqual(set.overrides, [{ channelId: room.id, target: "everyone", allow: [], deny: ["voice.connect"] }]);
  assert.deepEqual((await good("GET", `/channels/${room.id}/overrides`)).overrides, set.overrides);
  assert.equal((await ana.ask({ op: "channel.join", channelId: room.id })).error, "forbidden");

  // People: muted, moved, timed out, kicked and banned from the panel, whatever their roles.
  await good("POST", "/members/2/mute", { muted: true });
  assert.equal((await ben.next(r => r.event === "me" && r.me.serverMuted)).me.serverMuted, true);
  await good("POST", "/members/2/mute", { muted: false });
  await good("POST", "/members/2/move", { channelId: null });
  assert.equal((await ben.next(r => r.event === "moved")).channelId, null);
  await good("POST", "/members/2/timeout", { minutes: 5 });
  assert((await ben.next(r => r.event === "me" && r.me.timeoutUntil)).me.timeoutUntil > Date.now());
  await good("POST", "/members/2/timeout", { minutes: 0 });
  refused(await api("POST", "/members/2/timeout", { minutes: -1 }), 400, "invalid", "A time-out must be between 0 and 10080.");
  refused(await api("POST", "/members/77/kick", {}), 404, "not_found", "That person has not connected to this server.");

  // What the panel lists is what the 1.0.0 server reads.
  let store = new Store(join(data, "voice.db"));
  const members = (await good("GET", "/members")).members;
  assert.deepEqual(members.map(m => [m.id, m.online, m.channelId, m.devices, m.roles]), [[2, true, null, 1, [mods.id]], [1, true, null, 1, []]].sort((a, b) => members.findIndex(m => m.id === a[0]) - members.findIndex(m => m.id === b[0])));
  assert.deepEqual(members.map(({ online, channelId, roles, devices, ...member }) => member), store.members());
  assert.deepEqual((await good("GET", "/channels")).channels, store.channels());
  assert.deepEqual((await good("GET", "/channels")).limits, { description: 2000, userLimit: 99 });
  const categories = await good("GET", "/categories");
  assert.deepEqual([categories.categories, categories.icons], [store.categories(), [...CATEGORY_ICONS]]);
  const roles = await good("GET", "/roles");
  assert.deepEqual([roles.roles, roles.keys], [store.roles(), { server: [...SERVER_KEYS], channel: [...CHANNEL_KEYS] }]);
  assert.deepEqual((await good("GET", `/channels/${room.id}/overrides`)).overrides, store.overrides(room.id));
  store.close();

  await good("POST", "/members/2/kick", { reason: "break" });
  assert.equal((await ben.next(r => r.event === "kicked")).reason, "break");
  await good("POST", "/members/2/ban", { reason: "spam" });
  store = new Store(join(data, "voice.db"));
  const bans = (await good("GET", "/bans")).bans;
  assert.deepEqual(bans, store.bans());
  assert.deepEqual(bans.map(b => [b.memberId, b.username, b.reason, b.bannedBy]), [[2, "ben", "spam", "panel"]]);
  store.close();
  assert.equal((await connect(2, "ben")).code ?? (await connect(2, "ben")).error, "banned");
  await good("DELETE", "/bans/2");
  refused(await api("DELETE", "/bans/2"), 404, "not_found", "That person is not banned.");
  assert.deepEqual((await good("GET", "/bans")).bans, []);

  // Inactive members: counted, then removed, with connected people left alone.
  refused(await api("GET", "/members/inactive/3"), 400, "invalid", "Days must be a whole number from 7 to 3650.");
  assert.equal((await good("GET", "/members/inactive/30")).count, 0);
  store = new Store(join(data, "voice.db"));
  store.touchMember(7, "old", null);
  store.close();
  const db = new (await import("node:sqlite")).DatabaseSync(join(data, "voice.db"));
  db.prepare("UPDATE members SET last_seen = ?, left_at = NULL WHERE id IN (1, 7)").run(Date.now() - 40 * 24 * 3600_000);
  db.close();
  assert.equal((await good("GET", "/members/inactive/30")).count, 1);
  assert.equal((await good("POST", "/members/prune", { days: 30 })).removed, 1);
  await ana.next(r => r.event === "member.forgotten" && r.userId === 7);
  assert.deepEqual((await good("GET", "/members")).members.map(m => m.id).sort(), [1, 2]);

  // A channel deleted from the panel goes for everyone.
  await good("DELETE", `/channels/${notes.id}`);
  await ana.next(r => r.event === "channels" && !r.channels.some(c => c.id === notes.id));
  await good("DELETE", `/categories/${made.id}`);
  refused(await api("GET", "/channels/a.b/overrides"), 404, "not_found", "Not found.");

  const audit = (await good("GET", "/audit")).entries.map(e => `${e.actor}|${e.action}`);
  for (const action of ["channel.create", "category.create", "role.create", "member.roles", "member.kick", "member.ban", "member.unban", "members.prune", "channel.delete"]) {
    assert(audit.includes(`panel|${action}`), `no audit entry for ${action}: ${audit.join(" ")}`);
  }
  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  console.log("The web panel managed channels, roles and people on a live server");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
