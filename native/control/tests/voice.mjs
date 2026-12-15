// Two devices join a voice channel on the native control plane, agree a
// group through it and exchange media through the relay it opens for them.
//   node voice.mjs <invid-control> <peer> [desktop voice_probe]
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign, X509Certificate } from "node:crypto";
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

const [, , program, peer, probe] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-voice-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const small = store.createChannel({ name: "Duo", kind: "voice", userLimit: 1 });
  const locked = store.createChannel({ name: "Staff", kind: "voice" });
  store.setOverride(locked.id, "everyone", [], ["voice.connect"]);
  const studio = store.createChannel({ name: "Studio", kind: "voice" });
  const hidden = store.createChannel({ name: "Hidden", kind: "voice" });
  store.setOverride(hidden.id, "everyone", [], ["channel.view"]);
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
          // One read is kept across a timeout, so the line it later yields is not lost.
          pending ??= lines.next();
          const result = left > 0 && await Promise.race([pending, sleep(left, null, { ref: false })]);
          if (result) pending = undefined;
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.channels && !r.devices && !r.categories && !r.permissions)).slice(-900)}`);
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
    const hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.devices = (await client.next(r => r.event === "devices")).devices;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  /** A media datagram as the relay checks it: kind, one part, sender and epoch 1. */
  const datagram = (sender, kind = 1) => {
    const data = Buffer.alloc(48, 0xab);
    data.fill(0, 0, 32);
    data[0] = kind;
    data.writeUInt16BE(1, 4);
    data.writeBigUInt64BE(BigInt(sender), 8);
    data.writeUInt32BE(1, 16);
    return data.toString("hex");
  };
  const confirmation = Buffer.alloc(32, 1).toString("base64url");
  /** Carries the group in `channel` from its roster to the grant, leader first in `members`. */
  async function negotiate(channel, members) {
    const rosters = await Promise.all(members.map(m => m.next(r => r.event === "voice.roster" && r.channelId === channel
      && r.roster.length === members.length)));
    const { generation, roster } = rosters[0];
    assert.deepEqual(roster.map(r => r.device), members.map(m => m.device.deviceId));
    for (const [i, m] of members.entries()) {
      assert.equal(roster[i].signingKey, m.device.bundle.ed25519);
      assert.equal(roster[i].sender, m.sender);
      assert.equal(rosters[i].generation, generation);
    }
    const [leader, ...rest] = members;
    const step = { channelId: channel, generation };
    assert.equal((await leader.ask({ op: "voice.package", ...step, package: null })).ok, true);
    for (const m of rest) assert.equal((await m.ask({ op: "voice.package", ...step, package: "cGFja2FnZQ" })).ok, true);
    if (rest.length) {
      assert.deepEqual((await leader.next(r => r.event === "voice.packages")).packages, rest.map(() => "cGFja2FnZQ"));
      assert.equal((await leader.ask({ op: "voice.welcome", ...step, welcome: "d2VsY29tZQ" })).ok, true);
      for (const m of rest) assert.equal((await m.next(r => r.event === "voice.welcome")).welcome, "d2VsY29tZQ");
    }
    for (const m of members) assert.equal((await m.ask({ op: "voice.confirm", ...step, confirmation })).ok, true);
    const grants = await Promise.all(members.map(m => m.next(r => r.event === "voice.grant" && r.room === generation)));
    for (const grant of grants) assert.equal(grant.epoch, 1);
    return { generation, grants };
  }

  const ana = await connect(1, "ana");
  // A device may not negotiate or publish before it is in a channel.
  ana.send({ datagram: datagram(ana.sender) });
  assert.equal((await ana.ask({ op: "voice.package", channelId: lobby.id, generation: "none", package: null })).error, "stale");
  assert.equal((await ana.ask({ op: "channel.join", channelId: hidden.id })).error, "not_found");
  assert.equal((await ana.ask({ op: "channel.join", channelId: "nope" })).error, "not_found");
  assert.equal((await ana.ask({ op: "channel.join", channelId: locked.id })).error, "forbidden");
  assert.deepEqual(await ana.ask({ op: "channel.join", channelId: lobby.id }), { re: 6, ok: true, channelId: lobby.id });
  const alone = await negotiate(lobby.id, [ana]);
  assert.equal(alone.grants[0].microphone, true);

  const ben = await connect(2, "ben");
  // Each learns the other's device keys before it can meet them in a roster.
  assert(ben.devices.some(d => d.deviceId === ana.device.deviceId));
  assert((await ana.next(r => r.event === "devices")).devices.some(d => d.deviceId === ben.device.deviceId));
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.channelId === lobby.id);
  // While the new group is agreed, the joiner hears and sends nothing.
  ben.send({ datagram: datagram(ben.sender) });
  assert(await ana.quiet(r => r.datagram));
  const both = await negotiate(lobby.id, [ana, ben]);
  assert.notEqual(both.generation, alone.generation);

  // Media crosses in both directions, and never returns to its sender.
  ana.send({ datagram: datagram(ana.sender) });
  assert.equal((await ben.next(r => r.datagram)).datagram, datagram(ana.sender));
  ben.send({ datagram: datagram(ben.sender) });
  assert.equal((await ana.next(r => r.datagram)).datagram, datagram(ben.sender));
  assert(await ben.quiet(r => r.datagram));
  // Another member's sender id, or screen share without the right to it, is dropped.
  ben.send({ datagram: datagram(ana.sender) });
  assert(await ana.quiet(r => r.datagram));

  // Mute closes the microphone at the relay without a new group.
  assert.equal((await ben.ask({ op: "voice.state", muted: true, deafened: false })).ok, true);
  const muted = await ben.next(r => r.event === "voice.grant");
  assert.deepEqual([muted.room, muted.epoch, muted.microphone], [both.generation, 1, false]);
  ben.send({ datagram: datagram(ben.sender) });
  assert(await ana.quiet(r => r.datagram));
  assert.equal((await ben.ask({ op: "voice.state", muted: false, deafened: false })).ok, true);
  assert.equal((await ben.next(r => r.event === "voice.grant")).microphone, true);

  // A full channel admits nobody new; whoever is in it may ask again.
  const cal = await connect(3, "cal");
  assert.equal((await cal.ask({ op: "channel.join", channelId: small.id })).ok, true);
  await negotiate(small.id, [cal]);
  assert.equal((await ben.ask({ op: "channel.join", channelId: small.id })).error, "full");
  assert.equal((await cal.ask({ op: "channel.join", channelId: small.id })).ok, true);

  // A leaver is revoked at once and told which generation ended; the one who stays forms a new group.
  assert.equal((await ben.ask({ op: "channel.leave" })).ok, true);
  const ended = await ben.next(r => r.event === "voice.grant" && r.epoch === 0);
  assert.equal(ended.expired, both.generation);
  ben.send({ datagram: datagram(ben.sender) });
  assert(await ana.quiet(r => r.datagram));
  await ana.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.channelId === null);
  await negotiate(lobby.id, [ana]);

  // A second device of the same person takes voice from the first.
  const phone = await connect(1, "ana");
  assert.equal((await phone.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  assert.equal((await ana.next(r => r.event === "voice.elsewhere")).channelId, lobby.id);
  await negotiate(lobby.id, [phone]);

  // A dropped connection keeps its place in a full channel until it returns.
  cal.process.kill();
  await once(cal.process, "exit");
  await ben.next(r => r.event === "presence" && !r.members.some(m => m.id === 3));
  assert.equal((await ben.ask({ op: "channel.join", channelId: small.id })).error, "full");
  const back = await connect(3, "cal", cal.device);
  assert.equal((await back.ask({ op: "channel.join", channelId: small.id })).ok, true);

  // A member who never answers is put out of voice and has to wait before trying again.
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  const moved = await ben.next(r => r.event === "moved", 25000);
  assert.equal(moved.channelId, null);
  const wait = await ben.ask({ op: "channel.join", channelId: lobby.id });
  assert.equal(wait.error, "busy");
  assert(wait.retryAfter > 0 && wait.retryAfter <= 30);
  // Two native desktop cores with protected identities and real MLS, when
  // the sibling voice_probe is given. Needs a disposable Secret Service.
  if (probe) {
    const result = spawnSync(probe, { input: JSON.stringify({ port, server, channel: studio.id,
      pin: new X509Certificate(pair.cert).fingerprint256,
      clients: [11, 12].map(id => ({ account: id, pass: issuer.pass(server, { id, name: `probe${id}` }) })) }),
      timeout: 120000, encoding: "utf8", stdio: ["pipe", "pipe", "inherit"] });
    assert.equal(result.stdout.trim(), "Secured");
    console.log("Two native clients secured voice through the native server");
  }
  console.log("Native voice room checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
