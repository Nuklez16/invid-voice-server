// Lag handling on the native control plane: keyframe requests and
// reports on screen shares (`share.feedback`), what apps can do
// (`client.caps`, `voice.red`) and are (`client.info`), watch together's periodic `watch.sync`,
// and the debug relay's test conditions (`INVID_TEST_LOSS`).
//   node feedback.mjs <invid-control> <peer>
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
import { Store } from "../../../src/store.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-feedback-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const studio = store.createChannel({ name: "Studio", kind: "voice" });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  let port;
  const logged = [];
  /** Starts the server with `env` added; one at a time. */
  async function start(env) {
    if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
    for (const client of clients.splice(0)) if (client.process.exitCode === null) client.process.kill();
    child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
      { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, ...env } });
    child.stderr.on("data", chunk => { logged.push(String(chunk)); process.stderr.write(chunk); });
    const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
    port = Number(String(line).split(":")[1]);
  }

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
    const client = { id, device, sender: grant.sender, process, seen,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      /** The next record matching, among those not yet taken. */
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          const left = end - Date.now();
          pending ??= lines.next();
          const result = left > 0 && await Promise.race([pending, sleep(left, null, { ref: false })]);
          if (result) pending = undefined;
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.datagram && !r.channels && !r.devices)).slice(-900)}`);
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
      /** Everything matching that arrives within `wait` ms, taken. */
      async gather(matches, wait) {
        const end = Date.now() + wait, got = [];
        for (;;) {
          const left = end - Date.now();
          if (left <= 0) return got;
          try { got.push(await client.next(matches, left)); } catch { return got; }
        }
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
  /** A media datagram as the relay checks it: kind, one part, sender, epoch 1 and `size` bytes. */
  const datagram = (sender, kind = 1, size = 48, part = 0, count = 1) => {
    const data = Buffer.alloc(size, 0xab);
    data.fill(0, 0, 32);
    data[0] = kind;
    data.writeUInt16BE(part, 2);
    data.writeUInt16BE(count, 4);
    data.writeBigUInt64BE(BigInt(sender), 8);
    data.writeUInt32BE(1, 16);
    return data.toString("hex");
  };
  const confirmation = Buffer.alloc(32, 1).toString("base64url");
  /** Carries the group in `channel` from its roster to the grant, leader first in `members`. */
  async function negotiate(channel, members) {
    const rosters = await Promise.all(members.map(m => m.next(r => r.event === "voice.roster" && r.channelId === channel
      && r.roster.length === members.length)));
    const { generation } = rosters[0];
    const [leader, ...rest] = members;
    const step = { channelId: channel, generation };
    assert.equal((await leader.ask({ op: "voice.package", ...step, package: null })).ok, true);
    for (const m of rest) assert.equal((await m.ask({ op: "voice.package", ...step, package: "cGFja2FnZQ" })).ok, true);
    if (rest.length) {
      await leader.next(r => r.event === "voice.packages");
      assert.equal((await leader.ask({ op: "voice.welcome", ...step, welcome: "d2VsY29tZQ" })).ok, true);
      for (const m of rest) await m.next(r => r.event === "voice.welcome");
    }
    for (const m of members) assert.equal((await m.ask({ op: "voice.confirm", ...step, confirmation })).ok, true);
    return Promise.all(members.map(m => m.next(r => r.event === "voice.grant" && r.room === generation && r.epoch === 1)));
  }
  /** Ana and Ben in the lobby with media open; Cy in another channel. */
  async function gather() {
    const ana = await connect(1, "ana");
    const ben = await connect(2, "ben");
    const cy = await connect(3, "cy");
    assert.equal((await ana.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
    assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
    assert.equal((await cy.ask({ op: "channel.join", channelId: studio.id })).ok, true);
    const [grant] = await negotiate(lobby.id, [ana, ben]);
    return { ana, ben, cy, grant };
  }

  await start({ INVID_TEST_WATCH_SYNC_MS: "600" });
  const { ana, ben, cy, grant } = await gather();
  for (const feature of ["share.feedback", "voice.red", "watch.sync", "client.info"]) assert(ana.hello.features.includes(feature), feature);

  // A viewer asks the sharer for a keyframe; the sharer hears who asked.
  assert.equal((await ben.ask({ op: "share.keyframe", userId: 1 })).ok, true);
  const keyframe = await ana.next(r => r.event === "share.keyframe", 2000);
  console.log("  share.keyframe:", JSON.stringify(keyframe));
  assert.deepEqual(keyframe, { event: "share.keyframe", from: 2 });
  await sleep(300);
  // Requests within 200 ms are merged: three asks, two deliveries.
  for (let i = 0; i < 3; i++) assert.equal((await ben.ask({ op: "share.keyframe", userId: 1 })).ok, true);
  const merged = await ana.gather(r => r.event === "share.keyframe", 700);
  assert.equal(merged.length, 2, JSON.stringify(merged));
  // Over the allowance: answered, dropped, and the session kept.
  await sleep(1100);
  const flood = [];
  for (let i = 0; i < 12; i++) flood.push(await ben.ask({ op: "share.keyframe", userId: 1 }));
  assert(flood.every(r => r.ok === true));
  assert((await ana.gather(r => r.event === "share.keyframe", 1200)).length <= 3);
  // Someone in another channel, yourself, or no one: refused, and nothing is sent.
  assert.equal((await cy.ask({ op: "share.keyframe", userId: 1 })).error, "not_found");
  assert.equal((await ben.ask({ op: "share.keyframe", userId: 2 })).error, "invalid");
  assert.equal((await ben.ask({ op: "share.keyframe", userId: "ana" })).error, "invalid");
  assert.equal((await ben.ask({ op: "share.report", userId: 3, received: 1 })).error, "not_found");
  assert(await ana.quiet(r => r.event === "share.keyframe", 500));

  // Reports reach the sharer once a second, with what the relay dropped.
  assert.equal(grant.screenshare, true);
  assert.equal((await ben.ask({ op: "share.report", userId: 1, received: 100, lost: 5, lateMs: 30, fps: 30 })).ok, true);
  const reports = await ana.next(r => r.event === "share.reports", 2500);
  console.log("  share.reports:", JSON.stringify(reports));
  assert.deepEqual(reports, { event: "share.reports", viewers: [{ userId: 2, received: 100, lost: 5, lateMs: 30, fps: 30, dropped: 0 }] });
  // Nothing reported: nothing sent.
  assert(await ana.quiet(r => r.event === "share.reports", 1500));
  // A burst of screen video larger than a receiver's video allowance (256 KiB).
  const parts = 600;
  for (let part = 0; part < parts; part++) ana.send({ datagram: datagram(ana.sender, 3, 1152, part, parts) });
  const arrived = (await ben.gather(r => r.datagram, 1500)).length;
  assert.equal((await ben.ask({ op: "share.report", userId: 1, received: arrived, lost: parts - arrived, lateMs: -5, fps: 9999 })).ok, true);
  const burst = await ana.next(r => r.event === "share.reports", 2500);
  console.log(`  ${parts} video datagrams sent, ${arrived} arrived; reported: ${JSON.stringify(burst)}`);
  assert.equal(burst.viewers.length, 1);
  assert.equal(burst.viewers[0].lateMs, 0);
  assert.equal(burst.viewers[0].fps, 240);
  assert(Number.isInteger(burst.viewers[0].dropped) && burst.viewers[0].dropped <= parts);

  // What an app can do appears in presence, for every one of a person's devices.
  for (const caps of [Array(17).fill("x"), ["x".repeat(33)], "voice.red", [1], [""]]) {
    assert.equal((await ben.ask({ op: "client.caps", caps })).error, "invalid", JSON.stringify(caps));
  }
  // Two voice frames and a redundancy header: refused until Ben says he can send them.
  const frame = Math.ceil(grant.bitrate * (grant.frameMs === 5 ? 5 : 10) / 8000);
  const red = 32 + 17 + 16 + 2 * frame + 4;
  ben.send({ datagram: datagram(ben.sender, 1, red) });
  assert(await ana.quiet(r => r.datagram, 500));
  const long = "x".repeat(32);
  assert.equal((await ben.ask({ op: "client.caps", caps: ["voice.red", long, "voice.red"] })).ok, true);
  const listed = await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.caps);
  console.log("  presence member:", JSON.stringify(listed.members.find(m => m.id === 2)));
  assert.deepEqual(listed.members.find(m => m.id === 2).caps, [long, "voice.red"].sort());
  assert.equal(listed.members.find(m => m.id === 1).caps, undefined);
  ben.send({ datagram: datagram(ben.sender, 1, red) });
  assert.equal((await ana.next(r => r.datagram)).datagram, datagram(ben.sender, 1, red));
  // One byte more is still too much, and Ana, who did not say so, keeps today's limit.
  ben.send({ datagram: datagram(ben.sender, 1, red + 1) });
  assert(await ana.quiet(r => r.datagram, 500));
  ana.send({ datagram: datagram(ana.sender, 1, red) });
  assert(await ben.quiet(r => r.datagram, 500));
  // Which app someone uses and on what: in member.info once their app has said so.
  const about = async (id = 2) => {
    const { ok, info } = await ana.ask({ op: "member.info", userId: id });
    assert.equal(ok, true);
    return info;
  };
  const client = async id => { const { version, os } = await about(id); return [version, os]; };
  const untold = await about();
  assert(!("version" in untold) && !("os" in untold), JSON.stringify(untold));
  const windows = { op: "client.info", version: "1.13.0", os: "Windows 11 24H2" };
  assert.deepEqual(Object.keys(await ben.ask(windows)).sort(), ["ok", "re"]);
  console.log("  member.info:", JSON.stringify(await about()));
  assert.deepEqual(await client(), ["1.13.0", "Windows 11 24H2"]);
  assert.deepEqual(await client(1), [undefined, undefined]);
  // Refused whole, and what was said before stays.
  for (const bad of [{ version: undefined }, { os: undefined }, { version: "" }, { os: "" }, { version: 1 }, { os: ["Linux"] },
    { version: null }, { os: "\n" }, { version: "1".repeat(33) }, { os: "x".repeat(65) }]) {
    const refused = await ben.ask({ ...windows, version: "9.9.9", ...bad });
    assert.deepEqual([refused.ok, refused.error, typeof refused.message], [false, "invalid", "string"], JSON.stringify(bad));
  }
  assert.deepEqual(await client(), ["1.13.0", "Windows 11 24H2"]);
  assert.equal((await ben.ask({ ...windows, version: "1".repeat(32), os: "x".repeat(64) })).ok, true);
  assert.deepEqual(await client(), ["1".repeat(32), "x".repeat(64)]);
  assert.equal((await ben.ask(windows)).ok, true);
  // Two devices: the one in voice speaks for the person, or else the one used last.
  const pc = await connect(3, "cy", makeDevice(3));
  assert.equal((await pc.ask({ op: "client.info", version: "1.14.0", os: "Debian 13" })).ok, true);
  assert.deepEqual(await client(3), [undefined, undefined]);
  assert.equal((await cy.ask({ op: "client.info", version: "1.12.0", os: "Android 16" })).ok, true);
  await pc.ask({ op: "activity" });
  assert.deepEqual(await client(3), ["1.12.0", "Android 16"]);
  assert.equal((await cy.ask({ op: "channel.leave" })).ok, true);
  assert.deepEqual(await client(3), ["1.14.0", "Debian 13"]);
  await cy.ask({ op: "activity" });
  assert.deepEqual(await client(3), ["1.12.0", "Android 16"]);
  // Saying so is not using the device.
  assert.equal((await pc.ask({ op: "client.info", version: "1.14.1", os: "Debian 13" })).ok, true);
  assert.deepEqual(await client(3), ["1.12.0", "Android 16"]);
  await pc.ask({ op: "activity" });
  assert.deepEqual(await client(3), ["1.14.1", "Debian 13"]);
  // It goes with the device's connection.
  const alone = async () => {
    for (let i = 0; (await about(3)).devices !== 1; i++) { assert(i < 50, "the other device is still listed"); await sleep(100); }
  };
  pc.process.stdin.end();
  await alone();
  assert.deepEqual(await client(3), ["1.12.0", "Android 16"]);
  const again = await connect(3, "cy", pc.device);
  await again.ask({ op: "activity" });
  assert.deepEqual(await client(3), [undefined, undefined]);
  again.process.stdin.end();
  await alone();
  assert.equal((await cy.ask({ op: "channel.join", channelId: studio.id })).ok, true);

  // A second device of Ben's that says less narrows what he is listed as able to do.
  const phone = await connect(2, "ben", makeDevice(2));
  assert.equal((await phone.ask({ op: "client.caps", caps: [long] })).ok, true);
  await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.devices === 2
    && JSON.stringify(r.members.find(m => m.id === 2).caps) === JSON.stringify([long]));
  phone.process.stdin.end();
  await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.devices === 1
    && r.members.find(m => m.id === 2).caps?.length === 2);

  // Watch together: while something plays, everyone in the channel hears where it is.
  assert.equal((await ana.ask({ op: "watch.add", url: "https://youtu.be/M7lc1UVf-VE", title: "Clip" })).ok, true);
  const state = (await ben.next(r => r.event === "watch.state" && r.session?.playing)).session;
  const syncs = await ben.gather(r => r.event === "watch.sync", 2000);
  console.log("  watch.sync:", JSON.stringify(syncs[0]));
  assert(syncs.length >= 2 && syncs.length <= 4, `${syncs.length} syncs in 2 s at 600 ms`);
  assert.deepEqual(Object.keys(syncs[0]).sort(), ["atMs", "channelId", "event", "itemId", "nowMs", "playing", "positionMs"]);
  assert.equal(syncs[0].channelId, lobby.id);
  assert.equal(syncs[0].itemId, state.current.id);
  assert.equal(syncs[0].positionMs, state.positionMs);
  assert.equal(syncs[0].atMs, state.atMs);
  assert(syncs[1].nowMs - syncs[0].nowMs >= 400 && syncs[1].nowMs - syncs[0].nowMs <= 1200);
  assert((await ana.gather(r => r.event === "watch.sync", 1300)).length >= 1);
  assert(await cy.quiet(r => r.event === "watch.sync", 1300), "not to another channel");
  // Paused: none.
  assert.equal((await ana.ask({ op: "watch.pause", positionMs: 1500 })).ok, true);
  await ben.next(r => r.event === "watch.state" && r.session?.playing === false);
  ben.seen.splice(0, ben.seen.length, ...ben.seen.filter(r => r.event !== "watch.sync"));
  assert(await ben.quiet(r => r.event === "watch.sync", 1500), "no sync while paused");
  console.log("Feedback, caps and watch sync checks passed");

  // The debug relay's test conditions: about 15% of media copies lost, nothing on streams.
  await start({ INVID_TEST_LOSS: "15", INVID_TEST_SEED: "5" });
  for (let i = 0; i < 40 && !logged.join("").includes("Relay test conditions"); i++) await sleep(50);
  assert(logged.join("").includes("Relay test conditions: loss 15% (voice,share_audio,video), delay 0 ms, jitter 0 ms"), logged.join(""));
  const lossy = await gather();
  const sent = 400;
  // Paced within the speaking budget: 25 small datagrams each 100 ms.
  for (let i = 0; i < sent; i += 25) {
    for (let j = 0; j < 25; j++) lossy.ana.send({ datagram: datagram(lossy.ana.sender) });
    await sleep(100);
  }
  await sleep(500);
  const received = (await lossy.ben.gather(r => r.datagram, 300)).length;
  const asks = 30;
  const answers = [];
  for (let i = 0; i < asks; i++) answers.push(await lossy.ben.ask({ op: "share.report", userId: 1, received: i }));
  console.log(`  INVID_TEST_LOSS=15: ${received} of ${sent} datagrams arrived (${(100 - received / sent * 100).toFixed(1)}% lost); ${answers.length} of ${asks} requests answered`);
  assert(received >= sent * 0.75 && received <= sent * 0.93, `${received} of ${sent}`);
  assert.equal(answers.length, asks);

  // Loss for video only leaves speech whole; a fixed delay holds every copy back.
  await start({ INVID_TEST_LOSS: "90", INVID_TEST_LOSS_KINDS: "video", INVID_TEST_DELAY_MS: "250" });
  const late = await gather();
  const began = Date.now();
  late.ana.send({ datagram: datagram(late.ana.sender) });
  await late.ben.next(r => r.datagram, 3000);
  const waited = Date.now() - began;
  assert(waited >= 240, `arrived after ${waited} ms`);
  for (let i = 0; i < 20; i++) late.ana.send({ datagram: datagram(late.ana.sender) });
  assert.equal((await late.ben.gather(r => r.datagram, 1200)).length, 20);
  console.log(`  INVID_TEST_DELAY_MS=250: a datagram arrived after ${waited} ms; speech untouched by video-only loss`);
  console.log("Relay test condition checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
