// Watch together on the native control plane: the state each voice channel
// shares, who may steer it, and what happens as people come and go.
//   node watch.mjs <invid-control> <peer>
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
const dir = mkdtempSync(join(tmpdir(), "invid-watch-"));
const issuer = makeIssuer();
const clients = [];
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const studio = store.createChannel({ name: "Studio", kind: "voice" });
  // Nobody may start watch together in the studio.
  store.setOverride(studio.id, "everyone", [], ["watch.start"]);
  // Cy may mute others, and so take control; the rest hold what everyone holds.
  const mods = store.createRole({ name: "Mods", colour: null, permissions: ["member.mute"], mentionable: false, hoist: false });
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"], [4, "dee"]]) store.touchMember(id, name, null);
  store.grantRole(3, mods.id, "fixture");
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
    const client = { id, device, sender: grant.sender, token: grant.token, process, seen, last: () => n,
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
      /** The reply to a request. A channel change over the person's ration waits and goes again, unless `once`. */
      async ask(record, once = false) {
        for (;;) {
          const id = ++n;
          client.send({ id, ...record });
          const reply = await client.next(r => r.re === id);
          if (once || reply.message !== "You're changing channels too quickly.") return reply;
          await sleep(reply.retryAfter);
        }
      },
      /** Whether nothing matching arrives within `wait` ms. */
      async quiet(matches, wait = 400) {
        try { await client.next(matches, wait); return false; } catch { return true; }
      },
    };
    clients.push(client);
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket });
    const hello = client.hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    // What registration tells a device about itself, taken so later checks see only changes.
    for (const event of ["channels", "categories", "permissions", "me", "roles", "history", "reads"]) client[event] = await client.next(r => r.event === event);
    client.devices = (await client.next(r => r.event === "devices")).devices;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    client.overrides = seen.filter(r => r.event === "overrides").flatMap(r => r.overrides);
    for (let i = seen.length - 1; i >= 0; i--) if (seen[i].event === "overrides") seen.splice(i, 1);
    return client;
  }
  const state = (client, check = () => true) => client.next(r => r.event === "watch.state" && check(r));
  const youtube = id => `https://www.youtube.com/watch?v=${id}`;
  const enter = async (client, channelId) => {
    assert.equal((await client.ask({ op: "channel.join", channelId })).ok, true);
    // Arriving in a channel, one is told its watch together state.
    return state(client, r => r.channelId === channelId);
  };

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  const dee = await connect(4, "dee");
  assert(ana.permissions.permissions[lobby.id].includes("watch.start"));
  assert(!ana.permissions.permissions[studio.id].includes("watch.start"));
  // Outside voice there is no channel to watch in.
  assert.equal((await ana.ask({ op: "watch.add", url: youtube("M7lc1UVf-VE") })).error, "not_found");

  const empty = await enter(ana, lobby.id);
  assert.deepEqual([empty.session, typeof empty.nowMs], [null, "number"]);
  assert.equal((await enter(ben, lobby.id)).session, null);
  assert.equal((await ana.ask({ op: "watch.join" })).error, "not_found");
  assert.equal((await ana.ask({ op: "watch.add", url: "https://on.soundcloud.com/AbCdE" })).error, "invalid");
  assert.equal((await ana.ask({ op: "watch.add", url: "javascript:alert(1)" })).error, "invalid");

  // Ana starts a session: everyone in the channel is told its state, and
  // everyone who can see the channel (Cy and Dee too) the notice.
  const before = Date.now();
  assert.deepEqual(await ana.ask({ op: "watch.add", url: "https://youtu.be/M7lc1UVf-VE?t=5", title: " Some\u0007 video " }), { re: ana.last(), ok: true });
  const item = { id: "w1", provider: "youtube", mediaId: "M7lc1UVf-VE", url: youtube("M7lc1UVf-VE"), title: "Some video", addedBy: 1 };
  for (const client of [ana, ben]) {
    const started = await state(client);
    assert.equal(started.channelId, lobby.id);
    assert.deepEqual({ ...started.session, atMs: 0 }, { controllerId: 1, viewers: [1], current: item, playing: true, positionMs: 0, atMs: 0, queue: [] });
    assert(started.session.atMs >= before && started.nowMs >= started.session.atMs);
  }
  for (const client of [ana, ben, cy, dee]) {
    assert.deepEqual(await client.next(r => r.event === "watch.notice"),
      { event: "watch.notice", channelId: lobby.id, kind: "started", userId: 1, title: "Some video", itemId: "w1" });
  }
  assert(await cy.quiet(r => r.event === "watch.state"));

  // Only the controller steers, and the others are told who that is.
  const refused = await ben.ask({ op: "watch.skip" });
  assert.deepEqual({ ...refused, message: "" }, { re: ben.last(), ok: false, error: "forbidden", message: "", controllerId: 1 });
  assert.equal((await ben.ask({ op: "watch.add", url: youtube("aaaaaaaaaaa") })).controllerId, 1);
  assert.equal((await ana.ask({ op: "watch.handover", userId: 2 })).error, "invalid");
  assert.equal((await ben.ask({ op: "watch.join" })).ok, true);
  assert.deepEqual((await state(ana)).session.viewers, [1, 2]);
  await state(ben);
  assert.equal((await ana.ask({ op: "watch.pause", positionMs: 86_400_001 })).error, "invalid");
  assert.equal((await ana.ask({ op: "watch.pause", positionMs: 63000 })).ok, true);
  for (const client of [ana, ben]) {
    const paused = (await state(client)).session;
    assert.deepEqual([paused.playing, paused.positionMs], [false, 63000]);
  }
  assert.equal((await ana.ask({ op: "watch.add", url: "https://soundcloud.com/artist/sets/list", title: "" })).ok, true);
  assert.deepEqual((await state(ben)).session.queue.map(i => [i.id, i.provider, i.mediaId, i.url, i.title]),
    [["w2", "soundcloud", "artist/sets/list", "https://soundcloud.com/artist/sets/list", "https://soundcloud.com/artist/sets/list"]]);
  assert.equal((await dee.next(r => r.event === "watch.notice")).kind, "added");

  // Someone arriving is told the state, though not watching.
  const arrived = await enter(cy, lobby.id);
  assert.deepEqual([arrived.session.controllerId, arrived.session.viewers, arrived.session.current.id], [1, [1, 2], "w1"]);
  // Taking control needs the moderator permission as well.
  assert.equal((await ben.ask({ op: "watch.take" })).error, "forbidden");
  assert.equal((await cy.ask({ op: "watch.take" })).ok, true);
  for (const client of [ana, ben, cy]) {
    const taken = (await state(client, r => r.session?.controllerId === 3)).session;
    assert.deepEqual(taken.viewers, [1, 2, 3]);
  }
  // The controller leaving voice hands control to the earliest viewer.
  assert.equal((await cy.ask({ op: "channel.leave" })).ok, true);
  for (const client of [ana, ben]) {
    const after = (await state(client, r => r.session?.controllerId === 1)).session;
    assert.deepEqual(after.viewers, [1, 2]);
  }
  assert(await cy.quiet(r => r.event === "watch.state"));

  // Ana moves to another device: still in the channel, so still watching.
  const phone = await connect(1, "ana");
  const kept = await enter(phone, lobby.id);
  await ana.next(r => r.event === "voice.elsewhere");
  assert.deepEqual([kept.session.controllerId, kept.session.viewers], [1, [1, 2]]);
  assert(await ben.quiet(r => r.event === "watch.state"));
  assert.equal((await phone.ask({ op: "watch.skip" })).ok, true);
  assert.equal((await state(ben)).session.current.id, "w2");
  // Its connection closing is leaving: control passes to Ben.
  phone.process.stdin.end();
  await once(phone.process, "exit", { signal: AbortSignal.timeout(8000) });
  const left = (await state(ben, r => r.session?.controllerId === 2)).session;
  assert.deepEqual(left.viewers, [2]);
  // The last viewer going ends the session for the channel.
  assert.equal((await ben.ask({ op: "watch.leave" })).ok, true);
  assert.equal((await state(ben)).session, null);

  // The controller stops it for everyone at once; nobody else may.
  assert.equal((await ben.ask({ op: "watch.stop" })).error, "not_found");
  assert.equal((await ben.ask({ op: "watch.add", url: youtube("M7lc1UVf-VE") })).ok, true);
  assert.equal((await ben.ask({ op: "watch.add", url: youtube("aqz-KE-bpKQ") })).ok, true);
  await state(ben, r => r.session?.queue.length === 1);
  const again = await enter(cy, lobby.id);
  assert.equal(again.session.controllerId, 2);
  assert.equal((await cy.ask({ op: "watch.join" })).ok, true);
  await state(ben, r => r.session?.viewers.length === 2);
  const notYours = await cy.ask({ op: "watch.stop" });
  assert.deepEqual([notYours.error, notYours.controllerId], ["forbidden", 2]);
  assert.equal((await ben.ask({ op: "watch.stop" })).ok, true);
  for (const client of [ben, cy]) assert.equal((await state(client, r => r.session === null)).session, null);
  assert.equal((await cy.ask({ op: "channel.leave" })).ok, true);

  // In the studio, where watch.start is denied, nobody may start one.
  const studioState = await enter(ben, studio.id);
  assert.equal(studioState.session, null);
  assert.equal((await ben.ask({ op: "watch.add", url: youtube("M7lc1UVf-VE") })).error, "forbidden");

  // Twitch is only for apps that declared they play it. Ben's and Cy's have;
  // Ana's is older, and so is the one on Ben's laptop.
  assert(ben.hello.features.includes("watch.twitch"));
  const caps = (client, ...caps) => client.ask({ op: "client.caps", caps });
  const twitch = "https://m.twitch.tv/Some_Channel?referrer=raid";
  for (const client of [ben, cy, ana]) await enter(client, lobby.id);
  const oldAdding = await ben.ask({ op: "watch.add", url: twitch });
  assert.deepEqual(oldAdding, { re: ben.last(), ok: false, error: "unsupported", userIds: [2],
    message: "Your version of Invid can't play that link. Update Invid to add it." });
  for (const client of [ben, cy]) assert.equal((await caps(client, "voice.red", "watch.twitch")).ok, true);
  // Ana watches a video, so a stream can't be queued behind it...
  assert.equal((await ben.ask({ op: "watch.add", url: youtube("M7lc1UVf-VE") })).ok, true);
  assert.equal((await ana.ask({ op: "watch.join" })).ok, true);
  assert.deepEqual(await ben.ask({ op: "watch.add", url: twitch }), { re: ben.last(), ok: false, error: "unsupported", userIds: [1],
    message: "Someone watching has a version of Invid that can't play that link. They need to update Invid." });
  // ...until she stops, and then she can't come back to it.
  assert.equal((await ana.ask({ op: "watch.leave" })).ok, true);
  assert.equal((await ben.ask({ op: "watch.add", url: twitch })).ok, true);
  assert.deepEqual(await ana.ask({ op: "watch.join" }), { re: ana.last(), ok: false, error: "unsupported", userIds: [1],
    message: "Your version of Invid can't play everything in this session. Update Invid to watch." });
  assert.equal((await ben.ask({ op: "watch.skip" })).ok, true);
  const live = (await state(ana, r => r.session?.current?.provider === "twitch")).session;
  assert.deepEqual({ ...live.current, id: "" }, { id: "", provider: "twitch", mediaId: "channel/some_channel",
    url: "https://www.twitch.tv/some_channel", title: "https://www.twitch.tv/some_channel", addedBy: 2 });
  assert.equal((await ben.ask({ op: "watch.pause", positionMs: 5000 })).ok, true);
  assert.equal((await state(ana, r => r.session?.playing === false)).session.positionMs, 0);
  // Cy's app takes the ability back: Cy stops watching.
  assert.equal((await cy.ask({ op: "watch.join" })).ok, true);
  await state(ana, r => r.session?.viewers.length === 2);
  assert.equal((await caps(cy, "voice.red")).ok, true);
  assert.deepEqual((await state(ana, r => r.session?.viewers.length === 1)).session.viewers, [2]);
  assert.equal((await cy.ask({ op: "watch.take" })).error, "unsupported");
  assert.equal((await caps(cy, "watch.twitch")).ok, true);
  assert.equal((await cy.ask({ op: "watch.join" })).ok, true);
  // Ben moves to the older app: he stops watching, and Cy is in control.
  const laptop = await connect(2, "ben");
  const moved = await enter(laptop, lobby.id);
  assert.deepEqual([moved.session.controllerId, moved.session.viewers], [3, [3]]);
  console.log("Watch together checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
