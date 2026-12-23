// Recording with a notice (`voice.record`) and the priority speaker
// (`voice.priority`): who may, who is told, and what ends each.
//   node record.mjs <invid-control> <peer>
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
const dir = mkdtempSync(join(tmpdir(), "invid-record-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const studio = store.createChannel({ name: "Studio", kind: "voice" });
  const away = store.createChannel({ name: "Away", kind: "voice" });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"], [4, "dee"], [5, "fay"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const crew = store.createRole({ name: "Crew", colour: null, permissions: ["voice.record", "voice.priority"], mentionable: false, hoist: false });
  for (const id of [2, 5]) store.grantRole(id, crew.id, "fixture");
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

  /** Signs in, opens the QUIC session, registers a device and says what it can do. */
  async function connect(id, name, caps = ["record.notice"], device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { id, name, process, seen, device,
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
    if (caps) assert.equal((await client.ask({ op: "client.caps", caps })).ok, true);
    return client;
  }
  const good = async (client, record) => {
    const reply = await client.ask(record);
    assert.equal(reply.ok, true, JSON.stringify(reply));
    return reply;
  };
  const refused = async (client, record, error) => {
    const reply = await client.ask(record);
    assert.deepEqual([reply.ok, reply.error], [false, error], JSON.stringify(reply));
    return reply;
  };
  /** The next presence where member `id` passes `test`; older ones are dropped, so each call moves on. */
  const shows = async (client, id, test, wait) => {
    let seen;
    do seen = await client.next(r => r.event === "presence", wait); while (!seen.members.some(m => m.id === id && test(m)));
    return seen.members.find(m => m.id === id);
  };
  const enter = (client, channel) => good(client, { op: "channel.join", channelId: channel });
  const record = (client, on, more = {}) => ({ op: "voice.state", recording: on, ...more });
  const stopped = async client => (await client.next(r => r.event === "recording.stopped")).reason;

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(["voice.record", "voice.priority"].every(name => ana.hello.features.includes(name)));

  // Recording needs a channel, the right there, and everyone there told.
  await refused(ben, record(ben, true), "not_found");
  await enter(cy, lobby.id);
  await refused(cy, record(cy, true), "forbidden");
  await enter(ben, lobby.id);
  assert.equal((await shows(ana, 2, m => m.channelId === lobby.id)).recording, false);
  await good(ben, record(ben, true));
  const shown = await shows(ana, 2, m => m.recording);
  console.log("  presence:", JSON.stringify(shown));
  await shows(cy, 2, m => m.recording === true);
  // Asked again with a mute, it goes on; left out, too.
  await good(ben, record(ben, true, { muted: true }));
  await good(ben, { op: "voice.state", muted: false });
  assert.equal((await shows(ana, 2, m => !m.muted)).recording, true);

  // Someone whose app can't show it arrives: it stops, and can't start.
  const old = await connect(4, "dee", null);
  await enter(old, lobby.id);
  assert.equal(await stopped(ben), "notice");
  await shows(ana, 2, m => !m.recording);
  const unsupported = await refused(ben, record(ben, true, { muted: true }), "unsupported");
  console.log("  refusal:", JSON.stringify(unsupported));
  assert.deepEqual(unsupported.userIds, [4]);
  // The mute beside it was not taken either.
  assert(await ana.quiet(r => r.event === "presence" && r.members.some(m => m.id === 2 && m.muted)));
  // It says it can: fine. It says it no longer can: stopped.
  await good(old, { op: "client.caps", caps: ["record.notice"] });
  await good(ben, record(ben, true));
  await good(old, { op: "client.caps", caps: [] });
  assert.equal(await stopped(ben), "notice");
  await good(old, { op: "channel.leave" });

  // Stopping it oneself says nothing back.
  await good(ben, record(ben, true));
  await good(ben, record(ben, false));
  await shows(ana, 2, m => !m.recording);
  assert(await ben.quiet(r => r.event === "recording.stopped", 200));

  // Moved, left, another channel, and losing the right.
  await good(ben, record(ben, true));
  await good(ana, { op: "member.move", userId: 2, channelId: studio.id });
  assert.equal(await stopped(ben), "left");
  await good(ben, record(ben, true));
  await good(ben, { op: "channel.leave" });
  assert.equal(await stopped(ben), "left");
  await enter(ben, lobby.id);

  // A sixth start in a minute is refused, with all that is beside it, and connecting again is no way round.
  const slow = await refused(ben, record(ben, true, { muted: true }), "slow_down");
  console.log("  too many:", JSON.stringify(slow));
  assert(slow.retryAfter > 0 && slow.retryAfter <= 60_000);
  assert(await ana.quiet(r => r.event === "presence" && r.members.some(m => m.id === 2 && (m.muted || m.recording) && m.channelId === lobby.id)));
  // Stopping never is, nor a mute on its own.
  for (let n = 0; n < 8; n++) await good(ben, record(ben, false, { muted: n % 2 === 0 }));
  const other = await connect(2, "ben");
  await enter(other, lobby.id);
  await refused(other, record(other, true), "slow_down");
  other.process.stdin.end();
  await shows(ana, 2, m => m.devices === 1);
  await enter(ben, lobby.id);

  // Someone else has their own.
  const fay = await connect(5, "fay");
  await enter(fay, lobby.id);
  await good(fay, record(fay, true));
  await good(ana, { op: "channel.permissions", channelId: lobby.id, target: crew.id, allow: [], deny: ["voice.record"] });
  assert.equal(await stopped(fay), "permission");
  await refused(fay, record(fay, true), "forbidden");
  assert.equal((await shows(ana, 5, m => !m.recording)).channelId, lobby.id);
  await good(ana, { op: "channel.permissions", channelId: lobby.id, target: crew.id, allow: [], deny: [] });
  console.log("Recording checks passed");

  // Priority: the right, an open microphone, and a channel.
  await refused(cy, { op: "voice.priority", on: true }, "forbidden");
  await refused(ana, { op: "voice.priority", on: true }, "not_found");
  await refused(ben, { op: "voice.priority", on: "yes" }, "invalid");
  await refused(ben, { op: "voice.priority" }, "invalid");
  const on = async () => { await good(ben, { op: "voice.priority", on: true }); await shows(ana, 2, m => m.priority === true); };
  const off = () => shows(ana, 2, m => !("priority" in m));
  await on();
  await good(ben, { op: "voice.priority", on: false });
  await off();
  // Muting ends it, and unmuting does not bring it back.
  await on();
  await good(ben, { op: "voice.state", muted: true });
  await off();
  await refused(ben, { op: "voice.priority", on: true }, "forbidden");
  await good(ben, { op: "voice.state", muted: false });
  assert(!("priority" in await shows(ana, 2, m => !m.muted)));
  await on();
  await good(ana, { op: "member.mute", userId: 2, muted: true });
  await off();
  await refused(ben, { op: "voice.priority", on: true }, "forbidden");
  await good(ana, { op: "member.mute", userId: 2, muted: false });
  // Moving, leaving and losing either right.
  await on();
  await good(ana, { op: "member.move", userId: 2, channelId: studio.id });
  await off();
  await on();
  await good(ben, { op: "channel.leave" });
  await off();
  await enter(ben, lobby.id);
  for (const deny of ["voice.priority", "voice.speak"]) {
    await on();
    await good(ana, { op: "channel.permissions", channelId: lobby.id, target: crew.id, allow: [], deny: [deny] });
    await off();
    await refused(ben, { op: "voice.priority", on: true }, "forbidden");
    await good(ana, { op: "channel.permissions", channelId: lobby.id, target: crew.id, allow: [], deny: [] });
  }
  console.log("Priority speaker checks passed");

  // The AFK channel allows neither, not even to an Admin.
  await good(ana, { op: "channel.update", channelId: away.id, isAfk: true, afkMinutes: 240 });
  const rights = (await ana.next(r => r.event === "permissions" && !r.permissions[away.id].includes("voice.speak"))).permissions;
  for (const key of ["voice.record", "voice.priority", "voice.whisper"]) assert.deepEqual([rights[away.id].includes(key), rights[lobby.id].includes(key)], [false, true], key);
  await enter(ana, away.id);
  await refused(ana, record(ana, true), "forbidden");
  await refused(ana, { op: "voice.priority", on: true }, "forbidden");

  // A connection that goes takes both with it, and the log says so.
  await good(fay, { op: "voice.priority", on: true });
  await good(fay, record(fay, true));
  await shows(ana, 5, m => m.recording && m.priority);
  fay.process.stdin.end();
  await ana.next(r => r.event === "member.gone" && r.userId === 5);
  const back = await connect(5, "fay", ["record.notice"], fay.device);
  await enter(back, lobby.id);
  const fresh = await shows(ana, 5, m => m.channelId === lobby.id);
  assert.deepEqual([fresh.recording, "priority" in fresh], [false, false]);

  child.kill();
  await once(child, "exit");
  const audit = new DatabaseSync(db, { readOnly: true });
  const entries = audit.prepare("SELECT actor,action,detail FROM audit_log WHERE action LIKE 'recording.%' ORDER BY id").all().map(e => `${e.actor}|${e.action}|${e.detail}`);
  audit.close();
  const start = "ben|recording.start|Lobby", stop = "ben|recording.stop|Lobby";
  const named = lobby.name;
  assert.deepEqual(entries, [start, `${stop}: someone's app can't show it`, start, `${stop}: someone's app can't show it`, start, stop,
    start, `${stop}: left the channel`, "ben|recording.start|Studio", "ben|recording.stop|Studio: left the channel",
    ...["no longer allowed", "disconnected"].flatMap(why => ["fay|recording.start|Lobby", `fay|recording.stop|Lobby: ${why}`])].map(e => e.replace("Lobby", named)));
  console.log("Recording and priority speaker checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
