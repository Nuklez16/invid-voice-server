// Whispers (`voice.whisper`): who can be whispered to, a key wrapped for real
// to each target's device, the audio that reaches them and nobody else, and
// what ends it. The media here is sealed as docs/e2ee.md says but is not SFrame.
//   node whisper.mjs <invid-control> <peer>
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { hkdf384, unwrapSecret, wrapSecret } from "../../../src/history.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-whisper-"));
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
  const people = [[1, "ana"], [2, "ben"], [3, "cy"], [4, "dee"], [5, "eve"], [6, "fred"]];
  for (const [id, name] of people) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const role = (name, permissions) => store.createRole({ name, colour: null, permissions, mentionable: false, hoist: false });
  const leads = role("Leads", ["voice.whisper"]), squad = role("Squad", []);
  for (const id of [2, 6]) store.grantRole(id, leads.id, "fixture");
  for (const id of [3, 5]) store.grantRole(id, squad.id, "fixture");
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
  async function connect(id, name, caps = ["whisper"], device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { id, name, process, seen, device, sender: grant.sender,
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
  const enter = (client, channel) => {
    // Rosters of groups it was in before are of no use.
    for (let i = client.seen.length; i--;) if (client.seen[i].event === "voice.roster") client.seen.splice(i, 1);
    return good(client, { op: "channel.join", channelId: channel });
  };
  const confirmation = Buffer.alloc(32, 1).toString("base64url");
  /** Carries the group in `channel` to its grant, `members` ending with whoever just joined. */
  async function negotiate(channel, members) {
    const { generation, roster } = await members.at(-1).next(r => r.event === "voice.roster" && r.channelId === channel && r.roster.length === members.length);
    await Promise.all(members.slice(0, -1).map(m => m.next(r => r.event === "voice.roster" && r.generation === generation)));
    const step = { channelId: channel, generation };
    const leader = members.find(m => m.device.deviceId === roster[0].device), rest = members.filter(m => m !== leader);
    await good(leader, { op: "voice.package", ...step, package: null });
    for (const m of rest) await good(m, { op: "voice.package", ...step, package: "cGFja2FnZQ" });
    if (rest.length) await good(leader, { op: "voice.welcome", ...step, welcome: "d2VsY29tZQ" });
    for (const m of members) await good(m, { op: "voice.confirm", ...step, confirmation });
    for (const m of members) await m.next(r => r.event === "voice.grant" && r.room === step.generation);
  }

  const targets = (client, ask) => good(client, { op: "whisper.targets", ...ask });
  const context = (client, id, epoch) => ({ scope: "whisper", channelId: `whisper:${id}`, epoch, sender: client.device.deviceId });
  /** A commit of a fresh secret for `to` (clients), as docs/e2ee.md has it. */
  function makeKey(client, id, epoch, to, signer = client) {
    const secret = randomBytes(32), head = context(client, id, epoch), createdAt = Date.now();
    const wraps = to.map(t => wrapSecret(secret, t.device.bundle, head));
    const bytes = value => Buffer.from(value, "base64url");
    const pairs = wraps.map(w => [w.device, createHash("sha256").update(Buffer.concat([w.eph, w.kem, w.iv, w.ct].map(bytes))).digest("base64url")]).sort(([a], [b]) => (a < b ? -1 : 1));
    const signed = Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify(["whisper", head.channelId, epoch, head.sender, createdAt, pairs])}`);
    return { secret, commit: { ...head, createdAt, pairs, wraps, sig: sign(null, signed, signer.device.privateKey).toString("base64url") } };
  }
  /** Opens a whisper, or makes its next key, and returns what the app keeps. */
  async function open(client, id, epoch, to) {
    const { secret, commit } = makeKey(client, id, epoch, to);
    const reply = await good(client, { op: "whisper.open", ...(epoch > 1 ? { whisperId: id } : {}), commit });
    assert.deepEqual([reply.id, reply.to], [id, to.map(t => t.id).sort((a, b) => a - b)]);
    return { id, secret, media: reply.mediaEpoch };
  }
  const mediaKey = (secret, sender, media) => {
    const info = Buffer.concat([Buffer.from("invid/2/whisper/media\0"), Buffer.alloc(12)]);
    info.writeBigUInt64BE(BigInt(sender), info.length - 12);
    info.writeUInt32BE(media, info.length - 4);
    return hkdf384(secret, info).toString("hex");
  };
  /** What a target does with `whisper.key`: checks who signed it and opens its own wrap. */
  async function receive(client, from, whisper, epoch) {
    const key = await client.next(r => r.event === "whisper.key" && r.id === whisper.id && r.mediaEpoch === whisper.media);
    assert.deepEqual([key.from, key.sender], [from.id, from.sender]);
    const { commit } = key;
    const signed = Buffer.from(`invid-e2ee-commit-v1\n${JSON.stringify([commit.scope, commit.channelId, commit.epoch, commit.sender, commit.createdAt, commit.pairs])}`);
    const pinned = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: from.device.bundle.ed25519 }, format: "jwk" });
    assert(verify(null, signed, pinned, Buffer.from(commit.sig, "base64url")), "the commit's signature");
    assert.deepEqual(commit.wraps.map(w => w.device), [client.device.deviceId]);
    const secret = unwrapSecret(client.device.keys, commit.wraps[0], context(from, whisper.id, epoch));
    assert.equal(mediaKey(secret, key.sender, key.mediaEpoch), mediaKey(whisper.secret, from.sender, whisper.media));
    return key;
  }
  let tag = 0;
  /** A datagram of `kind` as the relay checks it; its last bytes tell it apart. */
  const datagram = (sender, kind, epoch) => {
    const data = Buffer.alloc(60);
    data[0] = kind;
    data.writeUInt16BE(1, 4);
    data.writeBigUInt64BE(BigInt(sender), 8);
    data.writeUInt32BE(epoch, 16);
    data.writeUInt32BE(++tag, 56);
    return data.toString("hex");
  };
  /** Sends a whispered datagram and checks who does and does not get it. */
  async function say(client, whisper, hear, silent, kind = 4) {
    const data = datagram(client.sender, kind, whisper.media);
    client.send({ datagram: data });
    for (const each of hear) await each.next(r => r.datagram === data);
    for (const each of silent) assert(await each.quiet(r => r.datagram === data, 200), `${each.name} heard a whisper`);
  }

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  const dee = await connect(4, "dee");
  const eve = await connect(5, "eve");
  assert(ana.hello.features.includes("voice.whisper"));

  // Whispering needs voice and the right there.
  await refused(ben, { op: "whisper.targets", users: [3] }, "not_found");
  await enter(cy, studio.id);
  await refused(cy, { op: "whisper.targets", users: [2] }, "forbidden");
  await refused(cy, { op: "whisper.open", commit: null }, "forbidden");
  await negotiate(studio.id, [cy]);
  await enter(ben, lobby.id);
  await negotiate(lobby.id, [ben]);
  await enter(dee, lobby.id);
  await negotiate(lobby.id, [ben, dee]);

  // Ben and Dee are in the lobby, Cy in the studio, Eve not in voice.
  const asked = await targets(ben, { users: [3, 5, 2] });
  console.log("  targets:", JSON.stringify(asked));
  assert.deepEqual(asked.devices, [{ userId: 3, deviceId: cy.device.deviceId }]);
  assert.deepEqual(asked.skipped, [{ userId: 5, why: "offline" }]);
  await refused(ben, { op: "whisper.targets", users: [3], roleId: squad.id }, "invalid");
  await refused(ben, { op: "whisper.targets", channelId: "nope" }, "not_found");
  assert.deepEqual((await targets(ben, { channelId: lobby.id })).devices.map(d => d.userId), [4]);

  // Commits that are not Ben's, or not for who was asked for.
  const bad = (id, epoch, to, signer) => ({ op: "whisper.open", commit: makeKey(ben, id, epoch, to, signer).commit });
  await refused(ben, bad(asked.id, 1, [cy], dee), "invalid");
  await refused(ben, bad(asked.id, 1, [cy, dee]), "stale");
  await refused(ben, bad(asked.id, 2, [cy]), "stale");
  await refused(ben, bad(asked.id + 1000, 1, [cy]), "stale");
  // Nor does a whisper's commit pass as a channel's.
  assert.equal((await ben.ask({ op: "e2ee.commit", commit: makeKey(ben, asked.id, 1, [cy]).commit })).error, "invalid");

  // Cy hears it from another channel; Dee, in the same one, does not, and
  // is told nothing of it.
  let whisper = await open(ben, asked.id, 1, [cy]);
  assert(whisper.media >= 0x80000000);
  const key = await receive(cy, ben, whisper, 1);
  assert.throws(() => unwrapSecret({ ...dee.device.keys, bundle: { deviceId: cy.device.deviceId } }, key.commit.wraps[0], context(ben, whisper.id, 1)), "someone else opened the wrap");
  await say(ben, whisper, [cy], [dee, ana]);
  assert(await dee.quiet(r => String(r.event).startsWith("whisper."), 200));
  // Only Ben may use it, and only as whispered audio.
  await say(dee, whisper, [], [cy, ben]);
  await say(ben, { media: whisper.media + 1 }, [], [cy, dee]);
  await say(ben, whisper, [], [cy, dee], 1);
  // Muted, and server-muted, he whispers to nobody.
  await good(ben, { op: "voice.state", muted: true });
  await say(ben, whisper, [], [cy]);
  await good(ben, { op: "voice.state", muted: false });
  await say(ben, whisper, [cy], []);

  // Someone joins Ben's channel: while its next group is agreed, and Ana
  // hears nothing yet, his whisper goes on.
  await enter(ana, lobby.id);
  await ben.next(r => r.event === "voice.roster" && r.roster.length === 3);
  await say(ben, whisper, [cy], [ana, dee]);
  await good(ana, { op: "channel.leave" });
  console.log("Whispered audio checks passed");

  // Eve, asked for too, joins voice: Ben is told, and makes the next key.
  await enter(eve, studio.id);
  assert.equal((await ben.next(r => r.event === "whisper.changed")).id, whisper.id);
  assert.deepEqual((await targets(ben, { users: [3, 5] })).devices.map(d => d.userId), [3, 5]);
  await refused(ben, { ...bad(whisper.id, 1, [cy, eve]), whisperId: whisper.id }, "stale");
  const before = whisper;
  whisper = await open(ben, whisper.id, 2, [cy, eve]);
  assert(whisper.media > before.media);
  await receive(cy, ben, whisper, 2);
  await receive(eve, ben, whisper, 2);
  await say(ben, whisper, [cy, eve], [dee]);
  await say(ben, before, [], [cy, eve]);

  // Cy leaves voice: cut off before any new key.
  const cut = async (client, who, act) => {
    await act();
    assert.deepEqual(await client.next(r => r.event === "whisper.closed"), { event: "whisper.closed", id: whisper.id, from: 2 });
    assert.equal((await ben.next(r => r.event === "whisper.changed")).id, whisper.id);
    await say(ben, whisper, who, [client]);
  };
  await cut(cy, [eve], () => good(cy, { op: "channel.leave" }));
  // Back in voice he is a change again, and hears more only with the next key.
  await enter(cy, studio.id);
  await ben.next(r => r.event === "whisper.changed");
  await say(ben, whisper, [eve], [cy]);
  whisper = await open(ben, whisper.id, 3, [cy, eve]);
  await receive(cy, ben, whisper, 3);
  await receive(eve, ben, whisper, 3);
  // The capability taken back, and the AFK channel.
  await cut(cy, [eve], () => good(cy, { op: "client.caps", caps: [] }));
  assert.deepEqual((await targets(ben, { users: [3] })).skipped, [{ userId: 3, why: "unsupported" }]);
  await good(ana, { op: "channel.update", channelId: away.id, isAfk: true, afkMinutes: 240 });
  await cut(eve, [], () => good(ana, { op: "member.move", userId: 5, channelId: away.id }));
  assert.deepEqual((await targets(ben, { users: [5] })).skipped, [{ userId: 5, why: "afk" }]);
  await good(cy, { op: "client.caps", caps: ["whisper"] });
  await ben.next(r => r.event === "whisper.changed");
  // A target whose connection goes.
  await good(ben, { op: "whisper.close", whisperId: whisper.id });
  await refused(ben, { op: "whisper.close", whisperId: whisper.id }, "not_found");
  whisper = await open(ben, (await targets(ben, { roleId: squad.id })).id, 1, [cy]);
  cy.process.stdin.end();
  assert.equal((await ben.next(r => r.event === "whisper.changed")).id, whisper.id);
  const cy2 = await connect(3, "cy", ["whisper"], cy.device);
  await enter(cy2, studio.id);
  assert.equal((await ben.next(r => r.event === "whisper.changed")).id, whisper.id);
  await say(ben, whisper, [], [cy2]);
  whisper = await open(ben, whisper.id, 2, [cy2]);
  await receive(cy2, ben, whisper, 2);
  await say(ben, whisper, [cy2], [dee]);
  console.log("Whisper target checks passed");

  // What closes it from Ben's side: closing, the right, a time-out, leaving
  // voice, and his connection.
  const over = async () => {
    assert.deepEqual(await cy2.next(r => r.event === "whisper.closed"), { event: "whisper.closed", id: whisper.id, from: 2 });
    await say(ben, whisper, [], [cy2]);
  };
  const again = async () => {
    whisper = await open(ben, (await targets(ben, { users: [3] })).id, 1, [cy2]);
    await receive(cy2, ben, whisper, 1);
    await say(ben, whisper, [cy2], []);
  };
  await good(ben, { op: "whisper.close", whisperId: whisper.id });
  await over();
  await again();
  await good(ana, { op: "channel.permissions", channelId: lobby.id, target: leads.id, allow: [], deny: ["voice.whisper"] });
  await over();
  await refused(ben, { op: "whisper.targets", users: [3] }, "forbidden");
  await good(ana, { op: "channel.permissions", channelId: lobby.id, target: leads.id, allow: [], deny: [] });
  await again();
  await good(ana, { op: "member.timeout", userId: 2, minutes: 5 });
  await over();
  const late = await refused(ben, { op: "whisper.targets", users: [3] }, "timed_out");
  assert(late.timeoutUntil > Date.now() && late.retryAfter > 0);
  await good(ana, { op: "member.timeout", userId: 2, minutes: 0 });
  await again();
  await good(ben, { op: "channel.leave" });
  await over();
  await enter(ben, lobby.id);
  await negotiate(lobby.id, [dee, ben]);
  await again();

  // Eight at once, then twenty keys a minute, by someone who has made none.
  const fred = await connect(6, "fred");
  await enter(fred, lobby.id);
  const opened = [];
  const next = async () => (await targets(fred, { users: [3] })).id;
  while (opened.length < 8) opened.push((await open(fred, await next(), 1, [cy2])).id);
  await refused(fred, { op: "whisper.open", commit: makeKey(fred, await next(), 1, [cy2]).commit }, "limit");
  for (let epoch = 2; epoch < 14; epoch++) await open(fred, opened[0], epoch, [cy2]);
  const slow = await refused(fred, { op: "whisper.open", whisperId: opened[0], commit: makeKey(fred, opened[0], 14, [cy2]).commit }, "slow_down");
  assert(slow.retryAfter > 0 && slow.retryAfter <= 60_000);
  // Gone altogether, all of his close.
  fred.process.stdin.end();
  const ended = new Set();
  while (ended.size < 8) ended.add((await cy2.next(r => r.event === "whisper.closed" && r.from === 6)).id);
  assert.deepEqual([...ended].sort(), opened.sort());
  console.log("Whisper checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
