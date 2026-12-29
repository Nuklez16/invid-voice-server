// Two devices join a voice channel on the native control plane, agree a
// group through it and exchange media through the relay it opens for them.
//   node voice.mjs <invid-control> <peer> [desktop voice_probe]
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign, X509Certificate } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice, makeCommit } from "../../../test/helpers.ts";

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
  // Ana moderates; the others hold only what everyone holds.
  store.touchMember(1, "ana", null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const mods = store.createRole({ name: "Mods", colour: null, permissions: ["member.kick"], mentionable: false, hoist: false });
  // A text channel with a stored file, which goes when the channel does.
  const scrap = store.createChannel({ name: "Scrap", kind: "text" });
  store.addFile({ id: "file_scrap1", channelId: scrap.id, name: "notes", meta: null, size: 5, uploader: { id: 1, username: "ana" }, createdAt: Date.now() });
  const spare = store.createPrivilegeKey("spare");
  mkdirSync(join(dir, "files"));
  writeFileSync(join(dir, "files/file_scrap1"), "notes");
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  /** Starts the server, on `fixed` when restarting it where it was. */
  async function start(fixed) {
    child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile],
      { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, ...(fixed ? { INVID_STAGED_PORT: String(fixed) } : {}) } });
    const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
    return Number(String(line).split(":")[1]);
  }
  const port = await start();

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
  async function connect(id, name, device = makeDevice(id), init = {}) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId });
    assert.equal(grant.status, 200, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { id, device, sender: grant.sender, token: grant.token, process, seen,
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
    client.send({ cert: pair.cert, port: grant.port, ticket: grant.ticket, ...init });
    const hello = await client.next(r => r.event === "hello");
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
  assert.equal((await ana.ask({ op: "channel.join", channelId: "nope" })).error, "not_found");
  assert.deepEqual(await ana.ask({ op: "channel.join", channelId: lobby.id }), { re: 4, ok: true, channelId: lobby.id });
  const alone = await negotiate(lobby.id, [ana]);
  assert.equal(alone.grants[0].microphone, true);
  assert.equal(alone.grants[0].audioMode, "voice");

  const ben = await connect(2, "ben");
  assert.deepEqual(ben.overrides, [{ channelId: locked.id, target: "everyone", allow: [], deny: ["voice.connect"] }]);
  assert(ana.overrides.some(o => o.channelId === hidden.id));
  // Each learns the other's device keys before it can meet them in a roster.
  assert(ben.devices.some(d => d.deviceId === ana.device.deviceId));
  assert((await ana.next(r => r.event === "devices")).devices.some(d => d.deviceId === ben.device.deviceId));
  // A hidden channel does not exist for someone who cannot see it.
  assert.equal((await ben.ask({ op: "channel.join", channelId: hidden.id })).error, "not_found");
  assert.equal((await ben.ask({ op: "channel.join", channelId: locked.id })).error, "forbidden");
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
  // Their mute is the phone's, though the first device was used since and isn't muted.
  assert.equal((await phone.ask({ op: "voice.state", muted: true, deafened: false })).ok, true);
  assert.equal((await ana.ask({ op: "activity" })).ok, true);
  assert.equal((await ana.ask({ op: "voice.state", muted: false, deafened: false, status: { text: "at the desk" } })).ok, true);
  const atDesk = (await ben.next(r => r.event === "presence" && r.members.find(m => m.id === 1)?.status?.text === "at the desk")).members;
  assert.equal(atDesk.find(m => m.id === 1).muted, true);
  assert.equal((await ana.ask({ op: "voice.state", muted: false, deafened: false, status: null })).ok, true);
  assert.equal((await phone.ask({ op: "voice.state", muted: false, deafened: false })).ok, true);

  // A dropped connection keeps its place in a full channel until it returns.
  cal.process.kill();
  await once(cal.process, "exit");
  await ben.next(r => r.event === "presence" && !r.members.some(m => m.id === 3));
  assert.equal((await ben.ask({ op: "channel.join", channelId: small.id })).error, "full");
  const back = await connect(3, "cal", cal.device);
  assert.equal((await back.ask({ op: "channel.join", channelId: small.id })).ok, true);

  // Changing who may do what needs the permission for it.
  for (const request of [{ op: "member.roles", userId: 3, roleIds: [] }, { op: "member.admin", userId: 2, admin: true },
    { op: "channel.permissions", channelId: lobby.id, target: "everyone", deny: ["voice.speak"] }, { op: "bans.list" }, { op: "member.unban", userId: 8 }]) {
    assert.equal((await ben.ask(request)).error, "forbidden", request.op);
  }
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: ["everyone"] })).error, "invalid");
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: ["nope"] })).error, "not_found");
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: "mods" })).error, "invalid");
  assert.equal((await phone.ask({ op: "member.roles", userId: 99, roleIds: [] })).error, "not_found");
  assert.deepEqual((await phone.ask({ op: "bans.list" })).bans, []);

  // A role given to someone reaches their open session at once, and everyone's member list.
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: [mods.id] })).ok, true);
  const promoted = (await ben.next(r => r.event === "me")).me;
  assert.deepEqual([promoted.roles, promoted.permissions.includes("member.kick"), promoted.admin], [[mods.id], true, false]);
  assert.deepEqual((await back.next(r => r.event === "member.known")).member.roleIds, [mods.id]);
  await phone.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.roles.includes(mods.id));
  // The new permission works, within rank: not on an Admin, and not for giving roles.
  assert.match((await ben.ask({ op: "member.kick", userId: 1 })).message, /as high as yours/);
  assert.equal((await ben.ask({ op: "member.roles", userId: 3, roleIds: [mods.id] })).error, "forbidden");
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: [] })).ok, true);
  assert.equal((await ben.next(r => r.event === "me")).me.permissions.includes("member.kick"), false);
  assert.equal((await ben.ask({ op: "member.kick", userId: 3 })).error, "forbidden");
  assert.equal((await phone.ask({ op: "member.admin", userId: 3, admin: true })).ok, true);
  assert.deepEqual((await back.next(r => r.event === "me")).me.permissions, ["*"]);
  assert.equal((await phone.ask({ op: "member.admin", userId: 3, admin: false })).ok, true);
  assert.equal((await back.next(r => r.event === "me")).me.admin, false);

  // A channel override applies to people already in the channel.
  const override = (deny, channelId = lobby.id) => phone.ask({ op: "channel.permissions", channelId, target: "everyone", deny });
  assert.equal((await phone.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: ["member.kick"] })).error, "invalid");
  assert.equal((await phone.ask({ op: "channel.permissions", channelId: lobby.id, target: "everyone", allow: ["voice.speak"], deny: ["voice.speak"] })).error, "invalid");
  assert.equal((await phone.ask({ op: "channel.permissions", channelId: lobby.id, target: "nope", deny: [] })).error, "not_found");
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  const shared = await negotiate(lobby.id, [ben, phone]);
  // Losing the right to speak closes the microphone at the relay, in the same group.
  assert.equal((await override(["voice.speak"])).ok, true);
  assert.equal((await ben.next(r => r.event === "permissions")).permissions[lobby.id].includes("voice.speak"), false);
  assert.deepEqual((await phone.next(r => r.event === "overrides")).overrides, [{ channelId: lobby.id, target: "everyone", allow: [], deny: ["voice.speak"] }]);
  const closed = await ben.next(r => r.event === "voice.grant" && r.room === shared.generation);
  assert.deepEqual([closed.epoch, closed.microphone], [1, false]);
  ben.send({ datagram: datagram(ben.sender) });
  assert(await phone.quiet(r => r.datagram));
  // Losing the right to connect puts them out of voice; an Admin is unaffected.
  assert.equal((await override(["voice.connect"])).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "overrides")).overrides[0].deny, ["voice.connect"]);
  assert.deepEqual((await ben.next(r => r.event === "moved")).reason, "You can no longer be in Lobby.");
  assert.equal((await ben.next(r => r.event === "voice.grant" && r.epoch === 0)).expired, shared.generation);
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).error, "forbidden");
  await negotiate(lobby.id, [phone]);
  assert.equal((await override([])).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "overrides")).overrides, []);
  assert((await ben.next(r => r.event === "permissions" && r.permissions[lobby.id].includes("voice.connect"))).permissions[lobby.id].includes("voice.speak"));
  // A channel hidden from someone leaves their list, and returns when shown again.
  assert.equal((await override(["channel.view"], studio.id)).ok, true);
  assert.equal((await ben.next(r => r.event === "channels")).channels.some(c => c.id === studio.id), false);
  assert.equal((await ben.ask({ op: "channel.join", channelId: studio.id })).error, "not_found");
  assert.equal((await override([], studio.id)).ok, true);
  assert((await ben.next(r => r.event === "channels")).channels.some(c => c.id === studio.id));

  // Roles: made just above everyone, with a clean name, and told to everybody.
  for (const request of [{ op: "role.create", name: "X" }, { op: "role.update", roleId: mods.id, hoist: true }, { op: "role.delete", roleId: mods.id },
    { op: "role.reorder", roleIds: [mods.id] }, { op: "channel.create", name: "X" }, { op: "channel.update", channelId: lobby.id, name: "X" },
    { op: "channel.delete", channelId: studio.id }, { op: "channel.reorder", ids: [] }, { op: "category.create", name: "X", icon: "star" }]) {
    assert.equal((await ben.ask(request)).error, "forbidden", request.op);
  }
  assert.deepEqual(ben.roles.roles.map(role => [role.id, role.position]), [["everyone", 0], [mods.id, 1], ["admin", 2]]);
  const helpers = (await phone.ask({ op: "role.create", name: " Help\u200bers\n", colour: "#00ff00", permissions: ["member.mute", "role.manage"], hoist: 1 })).role;
  assert.deepEqual([helpers.name, helpers.position, helpers.colour, helpers.permissions, helpers.hoist, helpers.mentionable],
    ["Helpers", 1, "#00ff00", ["member.mute", "role.manage"], true, false]);
  const order = async (client, ids) => (await client.next(r => r.event === "roles" && r.roles.map(role => role.id).join() === ["everyone", ...ids, "admin"].join())).roles;
  await order(ben, [helpers.id, mods.id]);
  for (const [request, error] of [[{ op: "role.create", name: "" }, "invalid"], [{ op: "role.create", name: "X", colour: "green" }, "invalid"],
    [{ op: "role.create", name: "X", permissions: ["nope"] }, "invalid"], [{ op: "role.create", name: "X", permissions: ["*"] }, "invalid"],
    [{ op: "role.update", roleId: "everyone", name: "all" }, "invalid"], [{ op: "role.update", roleId: "admin", permissions: [] }, "invalid"],
    [{ op: "role.delete", roleId: "everyone" }, "invalid"], [{ op: "role.delete", roleId: "admin" }, "invalid"], [{ op: "role.delete", roleId: "nope" }, "not_found"],
    [{ op: "role.reorder", roleIds: [mods.id] }, "invalid"]]) {
    assert.equal((await phone.ask(request)).error, error, JSON.stringify(request));
  }
  // Someone who manages roles gives only what they hold, to roles below their own.
  assert.equal((await phone.ask({ op: "member.roles", userId: 2, roleIds: [helpers.id] })).ok, true);
  await ben.next(r => r.event === "me" && r.me.permissions.includes("role.manage"));
  assert.match((await ben.ask({ op: "role.create", name: "X", permissions: ["member.ban"] })).message, /you hold yourself \(member.ban\)/);
  const juniors = (await ben.ask({ op: "role.create", name: "Juniors", permissions: ["member.mute"] })).role;
  await order(phone, [juniors.id, helpers.id, mods.id]);
  assert.equal((await ben.ask({ op: "role.update", roleId: mods.id, hoist: true })).error, "forbidden");
  assert.match((await ben.ask({ op: "role.update", roleId: helpers.id, hoist: false })).message, /Helpers is as high as your highest role/);
  assert.equal((await ben.ask({ op: "role.update", roleId: juniors.id, permissions: ["member.mute", "member.kick"] })).error, "forbidden");
  assert.deepEqual((await ben.ask({ op: "role.update", roleId: juniors.id, colour: "#112233", mentionable: true, name: "Rookies" })).role,
    { id: juniors.id, name: "Rookies", colour: "#112233", position: 1, permissions: ["member.mute"], mentionable: true, hoist: false });
  assert.equal((await ben.ask({ op: "role.reorder", roleIds: [helpers.id, juniors.id, mods.id] })).error, "forbidden");
  assert.equal((await ben.ask({ op: "role.reorder", roleIds: [juniors.id, helpers.id, mods.id] })).ok, true);
  assert.equal((await phone.ask({ op: "role.reorder", roleIds: [mods.id, helpers.id, juniors.id] })).ok, true);
  assert.deepEqual((await order(ben, [mods.id, helpers.id, juniors.id])).map(role => role.position), [0, 1, 2, 3, 4]);
  // A deleted role leaves those who held it and the channels it had overrides in.
  assert.equal((await phone.ask({ op: "channel.permissions", channelId: studio.id, target: helpers.id, deny: ["voice.speak"] })).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "overrides" && r.overrides[0]?.target === helpers.id)).overrides[0].deny, ["voice.speak"]);
  // Earlier records of that channel's overrides are of no interest from here.
  phone.seen.splice(0, phone.seen.length, ...phone.seen.filter(r => r.event !== "overrides"));
  assert.equal((await phone.ask({ op: "role.delete", roleId: helpers.id })).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "overrides" && r.channelId === studio.id)).overrides, []);
  assert.deepEqual((await phone.next(r => r.event === "member.known" && r.member.userId === 2 && !r.member.roleIds.length)).member.name, "ben");
  assert.deepEqual((await ben.next(r => r.event === "me" && !r.me.roles.length)).me.permissions.includes("role.manage"), false);
  assert.equal((await ben.ask({ op: "role.delete", roleId: juniors.id })).error, "forbidden");
  assert.equal((await phone.ask({ op: "role.delete", roleId: juniors.id })).ok, true);
  await order(ben, [mods.id]);

  // Channels and categories: made, changed, ordered and deleted for everyone at once.
  for (const [request, error] of [[{ op: "channel.create", name: "Ops", kind: "text", userLimit: 2 }, "invalid"], [{ op: "channel.create", name: "Ops", kind: "video" }, "invalid"],
    [{ op: "channel.create", name: " " }, "invalid"], [{ op: "channel.create", name: "Ops", bitrate: 5 }, "invalid"], [{ op: "channel.create", name: "Ops", categoryId: "nope" }, "not_found"],
    [{ op: "channel.create", name: "Ops", kind: "text", audioMode: "music" }, "invalid"],
    [{ op: "channel.create", name: "Ops", audioMode: "unknown" }, "invalid"],
    [{ op: "channel.create", name: "Ops", slowmode: -1 }, "invalid"], [{ op: "category.create", name: "Games", icon: "nope" }, "invalid"],
    [{ op: "channel.update", channelId: lobby.id, userLimit: 3 }, "invalid"], [{ op: "channel.update", channelId: studio.id, kind: "text" }, "invalid"],
    [{ op: "channel.update", channelId: scrap.id, isDefault: true }, "invalid"], [{ op: "channel.update", channelId: small.id, isDefault: true }, "invalid"],
    [{ op: "channel.delete", channelId: lobby.id }, "invalid"], [{ op: "channel.delete", channelId: "nope" }, "not_found"], [{ op: "category.delete", categoryId: "nope" }, "not_found"]]) {
    assert.equal((await phone.ask(request)).error, error, JSON.stringify(request));
  }
  const games = (await phone.ask({ op: "category.create", name: "Games", icon: "star" })).category;
  assert.deepEqual(games, { id: games.id, name: "Games", icon: "star", position: 0, image: null });
  // Someone who manages channels sees an empty category; others see it once a channel of theirs is in it.
  assert.deepEqual((await phone.next(r => r.event === "categories" && r.categories.length)).categories, [games]);
  assert(await ben.quiet(r => r.event === "categories"));
  const raid = (await phone.ask({ op: "channel.create", name: "Raid", userLimit: 2, bitrate: 96000, categoryId: games.id, slowmode: 5, topic: "Tonight", audioMode: "music" })).channel;
  assert.deepEqual([raid.kind, raid.userLimit, raid.bitrate, raid.categoryId, raid.slowmode, raid.topic, raid.isDefault, raid.screenshare, raid.description],
    ["voice", 2, 96000, games.id, 5, "Tonight", false, true, ""]);
  assert.deepEqual((await ben.next(r => r.event === "channels" && r.channels.some(c => c.id === raid.id))).channels.at(-1), raid);
  assert.deepEqual((await ben.next(r => r.event === "categories")).categories, [games]);
  assert((await ben.next(r => r.event === "permissions" && r.permissions[raid.id])).permissions[raid.id].includes("voice.connect"));
  assert.equal(raid.audioMode, "music");
  // A change reaches the people inside: the bitrate their grant allows follows the channel's.
  assert.equal((await ben.ask({ op: "channel.join", channelId: raid.id })).ok, true);
  const raiding = await negotiate(raid.id, [ben]);
  assert.equal(raiding.grants[0].audioMode, "music");
  const renamed = (await phone.ask({ op: "channel.update", channelId: raid.id, name: "Raid night", bitrate: 32000, screenshare: false, description: "Bring snacks", audioMode: "voice" })).channel;
  assert.deepEqual([renamed.name, renamed.bitrate, renamed.screenshare, renamed.description, renamed.userLimit], ["Raid night", 32000, false, "Bring snacks", 2]);
  const updatedGrant = await ben.next(r => r.event === "voice.grant" && r.room === raiding.generation && r.bitrate === 32000);
  assert.equal(updatedGrant.screenshare, false);
  assert.equal(updatedGrant.audioMode, "voice");
  assert.equal(renamed.audioMode, "voice");
  assert.equal((await ben.next(r => r.event === "channels" && r.channels.some(c => c.name === "Raid night"))).channels.length, phone.channels.channels.length);
  // The default can be moved to a channel without a limit, and the order changed.
  assert.equal((await phone.ask({ op: "channel.update", channelId: studio.id, isDefault: true })).channel.isDefault, true);
  assert.deepEqual((await ben.next(r => r.event === "channels" && r.channels.find(c => c.id === studio.id).isDefault)).channels.filter(c => c.isDefault).length, 1);
  assert.equal((await phone.ask({ op: "channel.update", channelId: lobby.id, isDefault: true })).ok, true);
  assert.equal((await phone.ask({ op: "channel.reorder", ids: [raid.id, "nope", lobby.id] })).ok, true);
  assert.deepEqual((await ben.next(r => r.event === "channels" && r.channels[0].id === raid.id)).channels.slice(0, 2).map(c => [c.id, c.position]), [[raid.id, 0], [lobby.id, 1]]);
  // Deleting a channel puts out whoever was in it and removes what it stored.
  assert.equal((await phone.ask({ op: "channel.delete", channelId: raid.id })).ok, true);
  assert.equal((await ben.next(r => r.event === "moved")).reason, "The channel was deleted.");
  assert.equal((await ben.next(r => r.event === "voice.grant" && r.epoch === 0)).expired, raiding.generation);
  assert.equal((await ben.next(r => r.event === "channels" && !r.channels.some(c => c.id === raid.id))).channels.some(c => c.id === scrap.id), true);
  assert.deepEqual((await ben.next(r => r.event === "categories")).categories, []);
  assert.equal(existsSync(join(dir, "files/file_scrap1")), true);
  assert.equal((await phone.ask({ op: "channel.delete", channelId: scrap.id })).ok, true);
  await ben.next(r => r.event === "channels" && !r.channels.some(c => c.id === scrap.id));
  for (let tries = 0; existsSync(join(dir, "files/file_scrap1")); tries += 1) { assert(tries < 40, "The stored file stayed."); await sleep(50); }
  assert.equal((await phone.ask({ op: "category.update", categoryId: games.id, name: "Events", icon: "bolt" })).category.name, "Events");
  assert.equal((await phone.next(r => r.event === "categories" && r.categories[0]?.name === "Events")).categories[0].icon, "bolt");
  assert.equal((await phone.ask({ op: "category.delete", categoryId: games.id })).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "categories" && !r.categories.length)).categories, []);

  // The member list: everyone the server knows, in pages by user id.
  const everybody = await ben.ask({ op: "member.list" });
  assert.deepEqual(everybody.members.slice(0, 3).map(m => [m.userId, m.name, m.roleIds]), [[1, "ana", ["admin"]], [2, "ben", []], [3, "cal", []]]);
  assert.equal(everybody.more, false);
  assert.equal((await ben.ask({ op: "member.list", after: 1 })).members[0].userId, 2);
  assert.equal((await ben.ask({ op: "member.list", after: -1 })).error, "invalid");
  // What anyone may ask about someone connected, with the figures their device reports.
  assert.equal((await ben.ask({ op: "member.info", userId: 99 })).error, "not_found");
  assert.equal((await phone.ask({ op: "stats.report", bytesSent: 1200.4, rateSent: -5, lossSent: 250, voiceBitrate: 64000 })).ok, true);
  const info = (await ben.ask({ op: "member.info", userId: 1 })).info;
  assert.deepEqual([info.id, info.username, info.admin, info.channelId, Number.isInteger(info.ping)], [1, "ana", true, lobby.id, true]);
  assert.deepEqual([info.stats.bytesSent, info.stats.rateSent, info.stats.lossSent, info.stats.voiceBitrate], [1200, 0, 100, 64000]);
  assert(info.devices >= 1 && info.connectedMs >= info.idleMs && info.idleMs >= 0);
  assert.equal((await phone.ask({ op: "member.info", userId: 2 })).info.stats, null);

  // A poke reaches the person's devices; a sealed note is checked as far as the server can.
  assert.equal((await ben.ask({ op: "member.poke", userId: 2 })).error, "invalid");
  assert.equal((await ben.ask({ op: "member.poke", userId: 99 })).error, "not_found");
  assert.equal((await ben.ask({ op: "member.poke", userId: 1 })).ok, true);
  const poked = await phone.next(r => r.event === "poke");
  assert.deepEqual([poked.from, poked.sealed, Math.abs(Date.now() - poked.at) < 60000], [2, null, true]);
  const note = { v: 1, from: 2, to: 1, device: ben.device.deviceId, sentAt: Date.now(), iv: "aa", ct: "bb", wraps: [{ device: phone.device.deviceId, key: "cc" }] };
  for (const wrong of [{ to: 3 }, { device: phone.device.deviceId }, { sentAt: Date.now() - 3600000 }, { ct: 5 }, { wraps: [] }, { wraps: [{ device: ben.device.deviceId }] }]) {
    assert.equal((await ben.ask({ op: "member.poke", userId: 1, sealed: { ...note, ...wrong } })).error, "invalid", JSON.stringify(wrong));
  }
  assert.equal((await ben.ask({ op: "member.poke", userId: 1, sealed: { ...note, ct: "x".repeat(33000) } })).error, "too_large");
  assert.equal((await ben.ask({ op: "member.poke", userId: 1, sealed: note })).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "poke")).sealed, note);
  // Only sent pokes count towards the allowance: five in half a minute.
  for (let sent = 2; sent < 5; sent += 1) assert.equal((await ben.ask({ op: "member.poke", userId: 1 })).ok, true);
  const slow = await ben.ask({ op: "member.poke", userId: 1 });
  assert(slow.error === "slow_down" && slow.retryAfter > 20000 && slow.retryAfter <= 30000, JSON.stringify(slow));

  // A privilege key makes its bearer an Admin, once.
  assert.equal((await back.ask({ op: "key.redeem", key: "AAAAA-BBBBB-CCCCC-DDDDD" })).error, "invalid_key");
  assert.equal((await back.ask({ op: "key.redeem" })).error, "invalid");
  assert.equal((await back.ask({ op: "key.redeem", key: ` ${spare.key} ` })).ok, true);
  assert.deepEqual((await back.next(r => r.event === "me" && r.me.admin)).me.permissions, ["*"]);
  assert.deepEqual((await phone.next(r => r.event === "member.known" && r.member.userId === 3 && r.member.roleIds.length)).member.roleIds, ["admin"]);
  assert.equal((await ben.ask({ op: "key.redeem", key: spare.key })).error, "invalid_key");
  assert.equal((await phone.ask({ op: "member.admin", userId: 3, admin: false })).ok, true);
  await back.next(r => r.event === "me" && !r.me.admin);

  // Someone new is announced; leaving takes their roles and devices and ends their sessions.
  const gil = await connect(9, "gil");
  assert.deepEqual((await phone.next(r => r.event === "member.known" && r.member.userId === 9)).member, { userId: 9, name: "gil", roleIds: [], lastSeen: null });
  assert.equal((await phone.ask({ op: "member.roles", userId: 9, roleIds: [mods.id] })).ok, true);
  await gil.next(r => r.event === "me" && r.me.roles.length);
  const forget = (client, event) => client.seen.splice(0, client.seen.length, ...client.seen.filter(r => r.event !== event));
  forget(phone, "presence");
  assert.equal((await gil.ask({ op: "member.leave" })).ok, true);
  assert.equal((await gil.next(r => r.event === "left")).reason, "");
  // Everyone else is told why someone's last session went, before presence drops them.
  const goneOrPresence = r => (r.event === "member.gone" && r.userId === 9) || (r.event === "presence" && !r.members.some(m => m.id === 9));
  assert.deepEqual(await phone.next(goneOrPresence), { event: "member.gone", userId: 9, username: "gil", cause: "left" });
  assert.equal((await phone.next(r => r.event === "member.forgotten")).userId, 9);
  await phone.next(r => r.event === "devices" && !r.devices.some(d => d.userId === 9));
  await phone.next(r => r.event === "presence" && !r.members.some(m => m.id === 9));
  assert.equal((await phone.ask({ op: "member.list" })).members.some(m => m.userId === 9), false);
  // Signing in again starts them as a new member, with nothing they held before.
  const fresh = await connect(9, "gil", gil.device);
  const rejoined = (await phone.next(r => r.event === "member.known" && r.member.userId === 9 && r.member.lastSeen)).member;
  assert(rejoined.roleIds.length === 0 && rejoined.lastSeen > 0, JSON.stringify(rejoined));
  assert.deepEqual(fresh.me.me.roles, []);
  // The same device connecting again says nothing to others: they never left.
  const fresher = await connect(9, "gil", gil.device);
  assert.equal((await fresh.next(r => r.event === "replaced")).event, "replaced");
  await once(fresh.process, "exit", { signal: AbortSignal.timeout(8000) });
  assert(await phone.quiet(r => r.event === "member.gone" && r.userId === 9, 600), "member.gone for a replaced connection");
  // Hanging up is "closed".
  forget(phone, "presence");
  fresher.process.stdin.end();
  await once(fresher.process, "exit", { signal: AbortSignal.timeout(8000) });
  assert.deepEqual(await phone.next(goneOrPresence), { event: "member.gone", userId: 9, username: "gil", cause: "closed" });
  await phone.next(r => r.event === "presence" && !r.members.some(m => m.id === 9));
  // A connection that stops answering, without closing, is "lost".
  const kim = await connect(12, "kim", undefined, { idleMs: 1500 });
  await phone.next(r => r.event === "presence" && r.members.some(m => m.id === 12));
  forget(phone, "presence");
  kim.process.kill("SIGKILL");
  const killed = r => (r.event === "member.gone" && r.userId === 12) || (r.event === "presence" && !r.members.some(m => m.id === 12));
  assert.deepEqual(await phone.next(killed, 8000), { event: "member.gone", userId: 12, username: "kim", cause: "lost" });
  await phone.next(r => r.event === "presence" && !r.members.some(m => m.id === 12));

  // Text archive keys: the server checks a commit's shape, signer and recipients, stores the wraps and passes them on.
  assert.equal(ben.history.history, null);
  const none = await ben.ask({ op: "e2ee.keys", channelId: studio.id });
  assert.deepEqual([none.ok, none.latest, none.epochs], [true, 0, []]);
  assert.equal((await ben.ask({ op: "e2ee.keys", channelId: hidden.id })).error, "not_found");
  const ids = clients => clients.map(client => client.device.deviceId);
  const first = makeCommit(ben.device, "text", studio.id, 1, ids([ben, phone]));
  for (const [commit, error] of [[makeCommit(ben.device, "voice", studio.id, 1, ids([ben])), "invalid"], [{ ...first, createdAt: first.createdAt + 1 }, "invalid"],
    [makeCommit(phone.device, "text", studio.id, 1, ids([ben])), "invalid"], [makeCommit(ben.device, "text", studio.id, 1, [makeDevice(50).deviceId]), "invalid"],
    [makeCommit(ben.device, "text", studio.id, 3, ids([ben])), "stale"], [makeCommit(ben.device, "text", hidden.id, 1, ids([ben])), "not_found"],
    [{ ...first, pairs: [...first.pairs].reverse() }, "invalid"], [{ ...first, wraps: [] }, "invalid"]]) {
    assert.equal((await ben.ask({ op: "e2ee.commit", commit })).error, error, JSON.stringify(commit).slice(0, 200));
  }
  const made = await ben.ask({ op: "e2ee.commit", commit: first });
  assert.deepEqual([made.created, made.stored.sort()], [true, ids([ben, phone]).sort()]);
  const got = (await phone.next(r => r.event === "e2ee.commit")).commit;
  assert.deepEqual([got.epoch, got.sender, got.sig, got.pairs, got.wraps.length, got.wraps[0].device], [1, ben.device.deviceId, first.sig, first.pairs, 1, phone.device.deviceId]);
  assert.equal((await ben.next(r => r.event === "e2ee.commit")).commit.wraps[0].device, ben.device.deviceId);
  // A second key for an epoch that exists is dropped; a share adds wraps to it.
  assert.deepEqual((await phone.ask({ op: "e2ee.commit", commit: makeCommit(phone.device, "text", studio.id, 1, ids([back])) })).stored, []);
  const share = await ben.ask({ op: "e2ee.commit", commit: { ...makeCommit(ben.device, "text", studio.id, 1, ids([back, phone])), share: true } });
  assert.deepEqual([share.created, share.stored], [false, ids([back])]);
  assert.equal((await back.next(r => r.event === "e2ee.commit")).commit.wraps[0].device, back.device.deviceId);
  const held = await back.ask({ op: "e2ee.keys", channelId: studio.id });
  assert.deepEqual([held.latest, held.epochs.length, held.epochs[0].epoch, held.epochs[0].wraps[0].device, held.epochs[0].scope], [1, 1, 1, back.device.deviceId, "text"]);
  // A device without an epoch gets nothing, and the connected holders are asked to share it, once in a while.
  const hal = await connect(10, "hal");
  assert.deepEqual((await hal.ask({ op: "e2ee.keys", channelId: studio.id })).epochs, []);
  for (const holder of [ben, phone, back]) {
    assert.deepEqual(await holder.next(r => r.event === "e2ee.need"), { event: "e2ee.need", channelId: studio.id, device: hal.device.deviceId, epochs: [1] });
  }
  assert(await ana.quiet(r => r.event === "e2ee.need"));
  assert.equal((await hal.ask({ op: "e2ee.keys", channelId: studio.id })).latest, 1);
  assert(await ben.quiet(r => r.event === "e2ee.need"));
  // When who can read a channel changes, the longest-connected device that still can is asked for a new epoch.
  assert.equal((await override(["channel.view"], studio.id)).ok, true);
  const asked = await ana.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([asked.scope, asked.channelId, asked.epoch, asked.devices], ["text", studio.id, 2, ids([ana, phone]).sort()]);
  assert(await phone.quiet(r => r.event === "e2ee.rekey"));
  assert.equal((await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", studio.id, 2, ids([ana, phone, ben])) })).error, "invalid");
  assert.equal((await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", studio.id, 2, asked.devices) })).created, true);
  assert.equal((await override([], studio.id)).ok, true);
  assert.equal((await ana.next(r => r.event === "e2ee.rekey")).epoch, 3);
  assert.equal((await phone.ask({ op: "e2ee.commit", commit: makeCommit(phone.device, "text", studio.id, 3, ids([ana, phone, ben, back, hal])) })).created, true);
  // Removing a device: one's own that is not in use, or anyone's for someone who may ban. Its wraps go and text keys are remade.
  for (const [client, deviceId, error] of [[ben, "nope", "not_found"], [ben, hal.device.deviceId, "forbidden"], [ben, ben.device.deviceId, "invalid"], [phone, ben.device.deviceId, "invalid"]]) {
    assert.equal((await client.ask({ op: "device.remove", deviceId })).error, error);
  }
  hal.process.stdin.end();
  await once(hal.process, "exit", { signal: AbortSignal.timeout(8000) });
  // Refused while the device is still connected; it goes once the server has seen it leave.
  for (let tries = 0; ; tries += 1) {
    const removed = await phone.ask({ op: "device.remove", deviceId: hal.device.deviceId });
    if (removed.ok) break;
    assert(removed.error === "invalid" && tries < 40, JSON.stringify(removed));
    await sleep(100);
  }
  await ben.next(r => r.event === "devices" && !r.devices.some(d => d.deviceId === hal.device.deviceId));
  const remade = await ana.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([remade.epoch, remade.devices.includes(hal.device.deviceId), remade.devices.includes(ben.device.deviceId)], [4, false, true]);
  assert.equal((await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", studio.id, 4, remade.devices) })).created, true);
  for (const client of [ana, ben, phone, back]) client.seen.splice(0, client.seen.length, ...client.seen.filter(r => r.event !== "e2ee.commit"));

  // Text: every device reading a channel agrees a group for it, and a message must name that group and the channel's key.
  const live = deviceId => clients.findLast(c => c.device.deviceId === deviceId && c.process.exitCode === null && c.process.signalCode === null);
  /** Brings `asker` into the confirmed text group of `channel`; the generation and its members, leader first. */
  async function gather(channel, asker) {
    const prepared = await asker.ask({ op: "text.prepare", channelId: channel });
    assert.equal(prepared.ok, true, JSON.stringify(prepared));
    assert.equal(prepared.ready, false);
    const { generation, roster } = await asker.next(r => r.event === "text.roster" && r.generation === prepared.generation);
    const members = roster.map(r => live(r.device));
    assert(members.every(Boolean) && members.includes(asker), JSON.stringify(roster));
    const [leader, ...rest] = members;
    const step = { channelId: channel, generation };
    assert.equal((await leader.ask({ op: "text.package", ...step, package: null })).ok, true);
    for (const m of rest) assert.equal((await m.ask({ op: "text.package", ...step, package: "cGFja2FnZQ" })).ok, true);
    if (rest.length) {
      assert.equal((await leader.next(r => r.event === "text.packages" && r.generation === generation)).packages.length, rest.length);
      assert.equal((await leader.ask({ op: "text.welcome", ...step, welcome: "d2VsY29tZQ" })).ok, true);
      for (const m of rest) await m.next(r => r.event === "text.welcome" && r.generation === generation);
    }
    for (const m of members) assert.equal((await m.ask({ op: "text.confirm", ...step, confirmation })).ok, true);
    for (const m of members) await m.next(r => r.event === "text.ready" && r.generation === generation);
    return { generation, members };
  }
  const bytes = n => Buffer.alloc(n, 7).toString("base64url");
  const seal = (client, generation, epoch = 4) => ({ epoch, device: client.device.deviceId, iv: bytes(12), ct: bytes(40), v: 2, generation, mls: bytes(64) });
  assert.deepEqual(ben.reads.reads, []);
  assert.equal((await ben.ask({ op: "text.prepare", channelId: hidden.id })).error, "forbidden");
  assert.equal((await ben.ask({ op: "text.package", channelId: studio.id, generation: "none", package: null })).error, "stale");
  // No group yet: nothing can be sent.
  assert.equal((await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, "none") })).error, "invalid");
  const chat = await gather(studio.id, ben);
  for (const reader of [ana, phone, ben, back]) assert(chat.members.includes(reader));
  const again2 = await ben.ask({ op: "text.prepare", channelId: studio.id });
  assert.deepEqual([again2.ok, again2.generation, again2.ready], [true, chat.generation, true]);
  for (const [change, error] of [[{ sealed: undefined, body: "plain" }, "invalid"], [{ sealed: seal(ben, chat.generation, 3) }, "invalid"], [{ sealed: seal(ben, chat.generation, 5) }, "invalid"],
    [{ sealed: seal(back, chat.generation) }, "invalid"], [{ sealed: seal(ben, "other") }, "invalid"], [{ sealed: { ...seal(ben, chat.generation), v: 1 } }, "invalid"],
    [{ sealed: { ...seal(ben, chat.generation), mls: bytes(8) } }, "invalid"], [{ channelId: hidden.id }, "not_found"], [{ replyTo: 999 }, "not_found"],
    [{ mentions: { roles: ["nope"] } }, "invalid"], [{ mentions: { users: [0] } }, "invalid"], [{ attachmentIds: ["nope"] }, "invalid"]]) {
    const refusal = await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, chat.generation), ...change });
    assert.deepEqual([refusal.ok, refusal.error], [false, error], JSON.stringify([change, refusal]));
  }
  const sent = (await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, chat.generation), mentions: { users: [3, 2, 99] } })).message;
  assert.deepEqual([sent.channelId, sent.author.id, sent.body, sent.sealed, sent.deleted, sent.mentions, sent.reactions, sent.thread],
    [studio.id, 2, "", seal(ben, chat.generation), false, { users: [3, 2, 99], roles: [], everyone: false, here: false }, [], null]);
  for (const reader of [ana, phone, back, ben]) assert.deepEqual((await reader.next(r => r.event === "message")).message, sent);
  // Only someone it mentions who can read the channel has it counted, and never the author.
  assert.deepEqual(await back.next(r => r.event === "read"), { event: "read", channelId: studio.id, lastReadId: 0, mentions: 1 });
  assert(await ben.quiet(r => r.event === "read"));
  assert.equal((await back.ask({ op: "read.mark", channelId: studio.id, messageId: 999 })).error, "not_found");
  assert.equal((await back.ask({ op: "read.mark", channelId: studio.id, messageId: sent.id })).ok, true);
  assert.deepEqual(await back.next(r => r.event === "read"), { event: "read", channelId: studio.id, lastReadId: sent.id, mentions: 0 });
  const reply = (await back.ask({ op: "text.send", channelId: studio.id, sealed: seal(back, chat.generation), replyTo: sent.id })).message;
  assert.deepEqual(reply.replyTo, { id: sent.id, author: { id: 2, username: "ben" }, body: "", sealed: sent.sealed, deleted: false, attachments: 0 });
  for (const reader of [ana, phone, back, ben]) await reader.next(r => r.event === "message" && r.message.id === reply.id);
  // History pages by one cursor at a time.
  const page = await ana.ask({ op: "text.history", channelId: studio.id });
  assert.deepEqual([page.messages.map(m => m.id), page.hasBefore, page.hasAfter, page.hasMore], [[sent.id, reply.id], false, false, false]);
  const older = await ana.ask({ op: "text.history", channelId: studio.id, before: reply.id, limit: 1 });
  assert.deepEqual([older.messages.map(m => m.id), older.hasBefore, older.hasAfter], [[sent.id], false, true]);
  const newer = await ana.ask({ op: "text.history", channelId: studio.id, after: sent.id });
  assert.deepEqual([newer.messages.map(m => m.id), newer.hasBefore, newer.hasAfter], [[reply.id], true, false]);
  assert.equal((await ana.ask({ op: "text.history", channelId: studio.id, before: 1, after: 1 })).error, "invalid");
  assert.equal((await ana.ask({ op: "text.history", channelId: studio.id, limit: 101 })).error, "invalid");
  assert.equal((await ben.ask({ op: "text.history", channelId: hidden.id })).error, "not_found");
  // Only its author edits a message; the edit is sealed like a new one.
  assert.equal((await back.ask({ op: "text.edit", messageId: sent.id, sealed: seal(back, chat.generation) })).error, "forbidden");
  assert.equal((await ben.ask({ op: "text.edit", messageId: sent.id, sealed: seal(ben, "other") })).error, "invalid");
  const edited = (await ben.ask({ op: "text.edit", messageId: sent.id, sealed: { ...seal(ben, chat.generation), ct: bytes(24) } })).message;
  assert(edited.editedAt >= sent.createdAt && edited.mentions === null && edited.sealed.ct === bytes(24), JSON.stringify(edited));
  assert.deepEqual(await back.next(r => r.event === "message.updated"), { event: "message.updated", message: edited, edited: true });
  // Reactions: one emoji, counted for each person once.
  for (const emoji of ["ok", ":nope:", "\u{1f44d}x", ""]) assert.equal((await back.ask({ op: "reaction.add", messageId: sent.id, emoji })).error, "invalid");
  assert.equal((await back.ask({ op: "reaction.add", messageId: 999, emoji: "\u{1f44d}" })).error, "not_found");
  for (const client of [back, back, ana]) assert.equal((await client.ask({ op: "reaction.add", messageId: sent.id, emoji: "\u{1f44d}" })).ok, true);
  await ben.next(r => r.event === "message.updated" && r.message.reactions[0]?.userIds.length === 2);
  assert.equal((await back.ask({ op: "reaction.remove", messageId: sent.id, emoji: "\u{1f44d}" })).ok, true);
  assert.deepEqual((await ben.next(r => r.event === "message.updated" && r.message.reactions[0]?.userIds.join() === "1")).message.reactions, [{ emoji: "\u{1f44d}", userIds: [1] }]);
  // Pins need text.manage.
  assert.equal((await back.ask({ op: "message.pin", messageId: sent.id })).error, "forbidden");
  assert.equal((await phone.ask({ op: "message.pin", messageId: sent.id })).ok, true);
  assert.deepEqual(await back.next(r => r.event === "pins"), { event: "pins", channelId: studio.id });
  const pinned = (await back.ask({ op: "pins.list", channelId: studio.id })).messages;
  assert.deepEqual([pinned.length, pinned[0].id, pinned[0].pinnedBy], [1, sent.id, 1]);
  assert.equal((await phone.ask({ op: "message.unpin", messageId: sent.id })).ok, true);
  await back.next(r => r.event === "pins");
  assert.deepEqual((await back.ask({ op: "pins.list", channelId: studio.id })).messages, []);
  // Typing reaches the channel's other readers, not the typist's own devices, and not more than once in a while.
  assert.equal((await ana.ask({ op: "typing", channelId: studio.id })).ok, true);
  assert.deepEqual(await ben.next(r => r.event === "typing"), { event: "typing", channelId: studio.id, userId: 1 });
  assert(await phone.quiet(r => r.event === "typing"));
  assert.equal((await ana.ask({ op: "typing", channelId: studio.id })).ok, true);
  await back.next(r => r.event === "typing");
  assert(await back.quiet(r => r.event === "typing"));
  // A thread hangs off a message; its starter renames it and a moderator locks it.
  assert.equal((await ben.ask({ op: "thread.create", channelId: studio.id, name: "  ", messageId: sent.id })).error, "invalid");
  assert.equal((await ben.ask({ op: "thread.create", channelId: studio.id, name: "Plans", messageId: 999 })).error, "not_found");
  const thread = (await ben.ask({ op: "thread.create", channelId: studio.id, name: "Plans", messageId: sent.id })).thread;
  assert.deepEqual([thread.kind, thread.parentId, thread.originId, thread.creatorId, thread.archived, thread.locked, thread.count], ["thread", studio.id, sent.id, 2, false, false, 0]);
  assert.deepEqual(await ana.next(r => r.event === "thread"), { event: "thread", thread });
  assert.deepEqual((await ana.next(r => r.event === "message.updated" && r.message.thread)).message.thread, { id: thread.id, name: "Plans", count: 0, lastAt: null });
  assert.equal((await ben.ask({ op: "thread.create", channelId: studio.id, name: "Again", messageId: sent.id })).error, "invalid");
  assert.equal((await ben.ask({ op: "thread.create", channelId: thread.id, name: "Nested" })).error, "invalid");
  assert.deepEqual((await back.ask({ op: "threads.list", channelId: studio.id })).threads.map(t => t.id), [thread.id]);
  assert.equal((await back.ask({ op: "thread.update", threadId: thread.id, name: "Mine" })).error, "forbidden");
  assert.equal((await ben.ask({ op: "thread.update", threadId: thread.id, locked: true })).error, "forbidden");
  assert.equal((await ben.ask({ op: "thread.update", threadId: thread.id, name: "Plans for June" })).thread.name, "Plans for June");
  await ana.next(r => r.event === "message.updated" && r.message.thread?.name === "Plans for June");
  // The thread is a conversation of its own: its readers agree a group for it, and it needs its own key.
  const side = await gather(thread.id, back);
  assert.equal((await back.ask({ op: "text.send", channelId: thread.id, sealed: seal(back, side.generation) })).error, "invalid");
  assert.equal((await phone.ask({ op: "thread.update", threadId: thread.id, locked: true, archived: true })).thread.locked, true);
  assert.equal((await ben.ask({ op: "thread.update", threadId: thread.id, archived: false })).error, "forbidden");
  assert.deepEqual((await back.ask({ op: "threads.list", channelId: studio.id, archived: true })).threads.map(t => t.archived), [true]);
  assert.deepEqual((await back.ask({ op: "threads.list", channelId: studio.id })).threads, []);
  // Deleting: the author, or someone with text.manage. The row stays, emptied.
  assert.equal((await back.ask({ op: "text.delete", messageId: sent.id })).error, "forbidden");
  assert.equal((await phone.ask({ op: "text.delete", messageId: sent.id })).ok, true);
  const gone = (await ben.next(r => r.event === "message.updated" && r.message.deleted)).message;
  assert.deepEqual([gone.id, gone.sealed, gone.mentions, gone.reactions, gone.replyTo], [sent.id, null, null, [], null]);
  assert.equal((await ben.ask({ op: "text.edit", messageId: sent.id, sealed: seal(ben, chat.generation) })).error, "not_found");
  assert.equal((await ana.ask({ op: "text.history", channelId: studio.id })).messages[1].replyTo.deleted, true);
  // A thread goes with a message's summary of it; whoever only reads it cannot remove it.
  const loose = (await back.ask({ op: "thread.create", channelId: studio.id, name: "Loose", messageId: reply.id })).thread;
  await ana.next(r => r.event === "message.updated" && r.message.thread?.id === loose.id);
  assert.equal((await back.ask({ op: "channel.delete", channelId: loose.id })).error, "forbidden");
  assert.equal((await phone.ask({ op: "channel.delete", channelId: loose.id })).ok, true);
  assert.deepEqual(await back.next(r => r.event === "thread.deleted"), { event: "thread.deleted", threadId: loose.id, parentId: studio.id });
  await back.next(r => r.event === "message.updated" && r.message.id === reply.id && r.message.thread === null);
  assert.equal((await back.ask({ op: "text.prepare", channelId: loose.id })).error, "forbidden");
  // Files and attachments travel over HTTPS with the session's token; the records follow the channel's rules.
  const http = (method, path, { token, headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method, ca: pair.cert, agent: false, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { "Content-Length": body.length } : {}), ...headers },
      signal: AbortSignal.timeout(8000) }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => {
        const data = Buffer.concat(chunks);
        const json = /json/.test(res.headers["content-type"] ?? "") && data.length ? JSON.parse(data) : null;
        resolve({ status: res.statusCode, headers: res.headers, data, json });
      });
    }).on("error", reject);
    req.end(body);
  });
  const stored = id => existsSync(join(dir, "files", id));
  const octets = { "Content-Type": "application/octet-stream" };
  const shelf = await ben.ask({ op: "files.list", channelId: studio.id });
  assert.deepEqual([shelf.files, shelf.limit], [[], { maxBytes: 100 * 1024 * 1024, enabled: true }]);
  assert.equal((await ben.ask({ op: "files.list", channelId: hidden.id })).error, "not_found");
  const notes = Buffer.from("hello, studio");
  const place = `/api/files?channel=${studio.id}&name=${encodeURIComponent("../notes?.txt")}`;
  const anonymous = await http("POST", place, { body: notes });
  assert.deepEqual([anonymous.status, anonymous.json.error], [401, "signed_out"]);
  assert.deepEqual([(await http("POST", place, { token: "nope", body: notes })).status, (await http("GET", "/api/files/nope")).status], [401, 401]);
  for (const [path, options, status, error] of [[`/api/files?channel=${hidden.id}&name=a`, { body: notes }, 404, "not_found"], [`/api/files?channel=${studio.id}&name=...`, { body: notes }, 400, "invalid"],
    [place, {}, 400, "invalid"], [place, { body: notes, headers: { "X-Invid-Meta": "!" } }, 400, "invalid"],
    [place, { body: notes, headers: { "X-Invid-Meta": Buffer.from(JSON.stringify({ epoch: 9, device: ben.device.deviceId, iv: bytes(12), ct: bytes(20) })).toString("base64url") } }, 400, "invalid"],
    [`/api/attachments?channel=${studio.id}&kind=image`, { body: notes }, 415, "invalid"], [`/api/attachments?channel=${studio.id}&kind=pdf`, { body: notes, headers: octets }, 400, "invalid"]]) {
    const refusal = await http("POST", path, { token: ben.token, ...options });
    assert.deepEqual([refusal.status, refusal.json.ok, refusal.json.error], [status, false, error], path + JSON.stringify(refusal.json));
  }
  const kept = (await http("POST", place, { token: ben.token, body: notes })).json;
  assert.deepEqual([kept.ok, kept.file.name, kept.file.size, kept.file.meta, kept.file.uploader, kept.file.channelId], [true, "notes.txt", notes.length, null, { id: 2, username: "ben" }, studio.id]);
  assert.deepEqual(await ana.next(r => r.event === "files"), { event: "files", channelId: studio.id });
  assert(stored(kept.file.id));
  const meta = { epoch: 4, device: ben.device.deviceId, iv: bytes(12), ct: bytes(20) };
  const sealedFile = (await http("POST", place, { token: ben.token, body: notes, headers: { "X-Invid-Meta": Buffer.from(JSON.stringify(meta)).toString("base64url") } })).json.file;
  assert.deepEqual([sealedFile.name, sealedFile.meta], ["file", meta]);
  assert.deepEqual((await back.ask({ op: "files.list", channelId: studio.id })).files.map(f => f.id).sort(), [kept.file.id, sealedFile.id].sort());
  // Anyone who can see the channel fetches it, by header or by a plain link; it is only ever saved, never shown.
  const fetched = await http("GET", `/api/files/${kept.file.id}?token=${back.token}`);
  assert.deepEqual([fetched.status, fetched.data.toString(), fetched.headers["content-type"], fetched.headers["content-disposition"], fetched.headers["x-content-type-options"]],
    [200, "hello, studio", "application/octet-stream", "attachment; filename*=UTF-8''notes.txt", "nosniff"]);
  assert.equal((await http("GET", "/api/files/nope", { token: back.token })).json.error, "not_found");
  assert.equal((await back.ask({ op: "file.delete", fileId: kept.file.id })).error, "forbidden");
  assert.equal((await ben.ask({ op: "file.delete", fileId: kept.file.id })).ok, true);
  assert.equal((await phone.ask({ op: "file.delete", fileId: sealedFile.id })).ok, true);
  assert.equal((await ben.ask({ op: "file.delete", fileId: kept.file.id })).error, "not_found");
  assert.equal((await http("GET", `/api/files/${kept.file.id}`, { token: back.token })).status, 404);
  for (let i = 0; i < 40 && stored(kept.file.id); i += 1) await sleep(50);
  assert(!stored(kept.file.id) && !stored(sealedFile.id));
  // An attachment is uploaded first, then carried by one message of its uploader's.
  const picture = Buffer.from("0123456789");
  const attached = (await http("POST", `/api/attachments?channel=${studio.id}&kind=image`, { token: ben.token, body: picture, headers: octets })).json;
  assert.deepEqual(attached, { ok: true, attachment: { id: attached.attachment.id, kind: "image", type: "application/octet-stream", name: "attachment", size: 10 } });
  assert.equal((await back.ask({ op: "text.send", channelId: studio.id, sealed: seal(back, chat.generation), attachmentIds: [attached.attachment.id] })).error, "invalid");
  const withPicture = (await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, chat.generation), attachmentIds: [attached.attachment.id] })).message;
  assert.deepEqual(withPicture.attachments, [attached.attachment]);
  assert.equal((await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, chat.generation), attachmentIds: [attached.attachment.id] })).error, "invalid");
  const media = `/api/attachments/${attached.attachment.id}`;
  const whole = await http("GET", media, { token: back.token });
  assert.deepEqual([whole.status, whole.data.toString(), whole.headers["accept-ranges"], whole.headers["cache-control"], whole.headers["content-security-policy"]],
    [200, "0123456789", "bytes", "no-store", "default-src 'none'; sandbox"]);
  for (const [range, status, text, span] of [["bytes=2-5", 206, "2345", "bytes 2-5/10"], ["bytes=7-", 206, "789", "bytes 7-9/10"], ["bytes=-3", 206, "789", "bytes 7-9/10"],
    ["bytes=4-99", 206, "456789", "bytes 4-9/10"], ["bytes=10-", 416, "", "bytes */10"], ["bytes=5-2", 416, "", "bytes */10"], ["lines=1-2", 200, "0123456789", undefined]]) {
    const part = await http("GET", media, { token: back.token, headers: { Range: range } });
    assert.deepEqual([part.status, part.data.toString(), part.headers["content-range"]], [status, text, span], range);
  }
  const head = await http("HEAD", media, { token: back.token });
  assert.deepEqual([head.status, head.headers["content-length"], head.data.length], [200, "10", 0]);
  assert.equal((await http("GET", "/api/emojis/nope", { token: back.token })).json.error, "not_found");
  assert.equal((await http("GET", "/api/category-icons/nope", { token: back.token })).json.error, "not_found");
  assert.equal((await http("GET", "/api/attachments/..%2Fvoice.db", { token: back.token })).status, 404);
  // The attachment goes with its message.
  assert.equal((await ben.ask({ op: "text.delete", messageId: withPicture.id })).ok, true);
  assert.equal((await http("GET", media, { token: back.token })).status, 404);
  for (let i = 0; i < 40 && stored(attached.attachment.id); i += 1) await sleep(50);
  assert(!stored(attached.attachment.id));
  // Everyone learns how good each connection is: the relay's round trip, and loss reported from inside a channel.
  const measured = await ben.next(r => r.event === "quality" && r.members.every(m => Number.isInteger(m.ping)), 12000);
  assert.deepEqual(measured.members.map(m => [m.id, m.loss]), measured.members.map(m => [m.id, null]));
  assert(measured.members.some(m => m.id === 2) && measured.members.every(m => m.ping < 1000), JSON.stringify(measured));
  assert.equal(typeof (await ben.ask({ op: "member.info", userId: 1 })).info.ping, "number");

  // Channel changes are rationed for each person, allowed or not.
  const hurried = [];
  for (let i = 0; i < 12; i += 1) hurried.push((await back.ask({ op: "channel.create", name: "Flood" }, true)).error);
  // One was already spent on the thread above.
  assert(hurried.slice(0, 9).every(error => error === "forbidden") && hurried[11] === "slow_down", JSON.stringify(hurried));
  // A newcomer changes who reads the channel: the old group ends and a message sealed for it is refused.
  const ivy = await connect(11, "ivy");
  await ben.next(r => r.event === "text.expired" && r.generation === chat.generation && r.channelId === studio.id);
  assert.equal((await ben.ask({ op: "text.send", channelId: studio.id, sealed: seal(ben, chat.generation) })).error, "invalid");
  const wider = await gather(studio.id, ivy);
  assert.equal(wider.members.length, chat.members.length + 1);
  // Anti-spam: eight messages in ten seconds, then refusals; three of those time the sender out of text.
  for (let i = 0; i < 8; i += 1) assert.equal((await ivy.ask({ op: "text.send", channelId: studio.id, sealed: seal(ivy, wider.generation) })).ok, true);
  for (let i = 0; i < 3; i += 1) {
    const slow = await ivy.ask({ op: "text.send", channelId: studio.id, sealed: seal(ivy, wider.generation) });
    assert(slow.error === "slow_down" && slow.retryAfter > 0 && slow.retryAfter <= 10000, JSON.stringify(slow));
  }
  assert((await ivy.next(r => r.event === "me" && r.me.timeoutUntil)).me.timeoutUntil > Date.now());
  const hushed = await ivy.ask({ op: "text.send", channelId: studio.id, sealed: seal(ivy, wider.generation) });
  assert(hushed.error === "timed_out" && hushed.timeoutUntil > Date.now() && hushed.retryAfter > 0, JSON.stringify(hushed));
  assert.equal((await ivy.ask({ op: "reaction.add", messageId: reply.id, emoji: "\u{1f44d}" })).error, "timed_out");
  ivy.process.stdin.end();
  await once(ivy.process, "exit", { signal: AbortSignal.timeout(8000) });
  await ben.next(r => r.event === "text.expired" && r.generation === wider.generation);
  for (const client of [ana, ben, phone, back]) {
    client.seen.splice(0, client.seen.length, ...client.seen.filter(r => !/^(message|text\.|typing|thread|pins|read|e2ee\.)/.test(r.event ?? "") && r.event !== "member.known"));
  }

  // Moderation needs the permission and a higher role than the target.
  const refused = await ben.ask({ op: "member.kick", userId: 3 });
  assert.deepEqual([refused.ok, refused.error], [false, "forbidden"]);
  assert.equal((await phone.ask({ op: "member.kick", userId: 99 })).error, "not_found");
  assert.equal((await phone.ask({ op: "member.ban", userId: 1 })).error, "invalid");
  assert.equal((await phone.ask({ op: "member.kick", userId: 2, reason: "x".repeat(201) })).error, "invalid");
  assert.equal((await phone.ask({ op: "member.timeout", userId: 2, minutes: 10081 })).error, "invalid");
  assert.equal((await phone.ask({ op: "member.move", userId: 2, channelId: "nope" })).error, "not_found");
  assert.equal((await phone.ask({ op: "member.move", userId: 2, channelId: locked.id })).error, "forbidden");

  // A server mute closes the microphone at the relay, whatever the client says.
  assert.equal((await phone.ask({ op: "member.mute", userId: 2, muted: true })).ok, true);
  await phone.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.serverMuted === true);
  await ben.next(r => r.event === "me" && r.me.serverMuted === true);
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  const quiet = await negotiate(lobby.id, [ben, phone]);
  assert.deepEqual(quiet.grants.map(g => g.microphone), [false, true]);
  ben.send({ datagram: datagram(ben.sender) });
  assert(await phone.quiet(r => r.datagram));
  assert.equal((await phone.ask({ op: "member.mute", userId: 2, muted: false })).ok, true);
  assert.equal((await ben.next(r => r.event === "voice.grant" && r.room === quiet.generation)).microphone, true);
  ben.send({ datagram: datagram(ben.sender) });
  assert.equal((await phone.next(r => r.datagram)).datagram, datagram(ben.sender));

  // A move puts someone in another channel, or out of voice, and both groups re-form.
  assert.equal((await phone.ask({ op: "member.move", userId: 2, channelId: studio.id })).ok, true);
  const moved = await ben.next(r => r.event === "moved");
  assert.deepEqual([moved.channelId, moved.reason], [studio.id, "ana moved you to Studio."]);
  assert.deepEqual(await phone.next(r => r.event === "member.moved"), { event: "member.moved", userId: 2, channelId: studio.id, by: "ana" });
  await negotiate(studio.id, [ben]);
  await negotiate(lobby.id, [phone]);
  assert.equal((await phone.ask({ op: "member.move", userId: 2, channelId: null })).ok, true);
  assert.deepEqual((await ben.next(r => r.event === "moved")).channelId, null);
  assert.deepEqual(await phone.next(r => r.event === "member.moved"), { event: "member.moved", userId: 2, channelId: null, by: "ana" });
  assert(await ben.quiet(r => r.event === "member.moved"), "the person moved is told with moved, not member.moved");
  assert.equal((await ben.next(r => r.event === "voice.grant" && r.epoch === 0)).epoch, 0);
  await phone.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.channelId === null);

  // A time-out is recorded and shown; it does not touch voice.
  assert.equal((await phone.ask({ op: "member.timeout", userId: 2, minutes: 5 })).ok, true);
  await phone.next(r => r.event === "presence" && r.members.find(m => m.id === 2)?.timeoutUntil > Date.now());

  // A kick gives its reason, ends every session of that person and frees their place.
  assert.equal((await phone.ask({ op: "member.kick", userId: 3, reason: " round is over " })).ok, true);
  assert.deepEqual(await back.next(r => r.event === "kicked"), { event: "kicked", reason: "round is over", by: "ana" });
  assert.deepEqual(await phone.next(r => r.event === "member.gone" && r.userId === 3), { event: "member.gone", userId: 3, username: "cal", cause: "kicked", by: "ana", reason: "round is over" });
  await once(back.process, "exit", { signal: AbortSignal.timeout(8000) });
  await phone.next(r => r.event === "presence" && !r.members.some(m => m.id === 3));
  assert.equal((await ben.ask({ op: "channel.join", channelId: small.id })).ok, true);
  await negotiate(small.id, [ben]);

  // A ban does the same, removes their devices from everyone's list and refuses them from then on.
  assert.equal((await phone.ask({ op: "member.ban", userId: 2, reason: "spam" })).ok, true);
  assert.deepEqual(await ben.next(r => r.event === "banned"), { event: "banned", reason: "spam", by: "ana" });
  assert.deepEqual(await phone.next(r => r.event === "member.gone" && r.userId === 2), { event: "member.gone", userId: 2, username: "ben", cause: "banned", by: "ana", reason: "spam" });
  await once(ben.process, "exit", { signal: AbortSignal.timeout(8000) });
  assert.equal((await phone.next(r => r.event === "member.forgotten")).userId, 2);
  const listed = (await phone.next(r => r.event === "devices" && !r.devices.some(d => d.userId === 2))).devices;
  assert(listed.some(d => d.deviceId === phone.device.deviceId));
  const again = await login({ pass: issuer.pass(server, { id: 2, name: "ben" }), protocol: 2, deviceId: ben.device.deviceId });
  assert.deepEqual([again.status, again.error], [403, "banned"]);
  {
    const saved = new DatabaseSync(db, { readOnly: true });
    const all = saved.prepare("SELECT actor, action, detail FROM audit_log ORDER BY id").all().map(row => Object.values(row).join("|"));
    assert.deepEqual(all.filter(entry => /\|(member\.roles|channel\.permissions)\|/.test(entry)).slice(0, 3),
      ["ana|member.roles|ben: Mods", "ana|member.roles|ben: none", "ana|member.roles|cal: Admin"]);
    assert.equal(all.filter(entry => entry.includes("|channel.permissions|Lobby: ")).length, 3);
    const log = all.filter(entry => /\|member\.(mute|unmute|move|timeout|kick|ban)\|/.test(entry));
    assert.deepEqual(all.filter(entry => entry.includes("|thread.delete|")), ["ana|thread.delete|Loose"]);
    assert.deepEqual(all.filter(entry => entry.includes("|message.delete|")), [`ana|message.delete|ben in ${studio.id}`]);
    assert.deepEqual(all.filter(entry => /\|message\.(pin|unpin)\|/.test(entry)), [`ana|message.pin|ben in ${studio.id}`, `ana|message.unpin|ben in ${studio.id}`]);
    // A starter renaming their own thread is not logged; a moderator locking it is.
    assert.deepEqual(all.filter(entry => entry.includes("|thread.update|")), ["ana|thread.update|Plans for June: archived, locked"]);
    assert.deepEqual(all.filter(entry => entry.includes("|channel.reorder|")), [`ana|channel.reorder|Raid night, ${lobby.name}`]);
    assert.deepEqual(log, ["anti-spam|member.timeout|ivy: 5 minutes", "ana|member.mute|ben", "ana|member.unmute|ben", "ana|member.move|ben to Studio", "ana|member.move|ben out of voice",
      "ana|member.timeout|ben: 5 minutes", "ana|member.kick|cal: round is over", "ana|member.ban|ben: spam"]);
    assert.equal(saved.prepare("SELECT count(*) AS n FROM bans WHERE member_id=2").get().n, 1);
    saved.close();
  }

  // The same device connecting again replaces its older connection, which is told so.
  const second = await connect(1, "ana", ana.device);
  assert.equal((await ana.next(r => r.event === "replaced")).event, "replaced");
  await once(ana.process, "exit", { signal: AbortSignal.timeout(8000) });
  assert.equal((await second.ask({ op: "activity" })).ok, true);

  // Lifting a ban lets the person sign in again and tells those who may ban.
  assert.deepEqual((await phone.ask({ op: "bans.list" })).bans.map(ban => [ban.memberId, ban.reason, ban.bannedBy]), [[2, "spam", "ana"]]);
  assert.equal((await phone.ask({ op: "member.unban", userId: 2 })).ok, true);
  assert.deepEqual((await phone.next(r => r.event === "bans")).bans, []);
  assert((await phone.next(r => r.event === "devices" && r.devices.some(d => d.userId === 2))).devices.length > 1);
  assert.equal((await phone.next(r => r.event === "member.known" && r.member.userId === 2)).member.name, "ben");
  assert.equal((await phone.ask({ op: "member.unban", userId: 2 })).error, "not_found");
  const returned = await connect(2, "ben", ben.device);
  assert.equal((await returned.ask({ op: "activity" })).ok, true);

  // A member who never answers is put out of voice and has to wait before trying again.
  const dee = await connect(4, "dee");
  assert.equal((await dee.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  const stalled = await dee.next(r => r.event === "moved", 25000);
  assert.equal(stalled.channelId, null);
  const wait = await dee.ask({ op: "channel.join", channelId: lobby.id });
  assert.equal(wait.error, "busy");
  assert(wait.retryAfter > 0 && wait.retryAfter <= 30);
  // Two native desktop cores with protected identities and real MLS, when
  // the sibling voice_probe is given. Needs a disposable Secret Service.
  if (probe) {
    const fixture = { port, server, channel: studio.id, pin: new X509Certificate(pair.cert).fingerprint256 };
    const passes = (id, count) => Array.from({ length: count }, () => issuer.pass(server, { id, name: `probe${id}` }));
    const result = spawnSync(probe, { input: JSON.stringify({ ...fixture,
      clients: [11, 12].map(id => ({ account: id, passes: passes(id, 1) })) }),
      timeout: 120000, encoding: "utf8", stdio: ["pipe", "pipe", "inherit"] });
    assert.equal(result.stdout.trim(), "Secured");
    console.log("Two native clients secured voice through the native server");

    // The server is stopped and started again where it was. The client signs
    // in afresh by itself and returns to its channel with a new group.
    for (const client of clients.splice(0)) client.process.kill();
    const resumed = spawn(probe, [], { stdio: ["pipe", "pipe", "inherit"] });
    clients.push({ process: resumed });
    const said = createInterface({ input: resumed.stdout })[Symbol.asyncIterator]();
    const word = async () => {
      const result = await Promise.race([said.next(), sleep(60000, null, { ref: false })]);
      assert(result && !result.done, "the probe said nothing");
      return result.value.trim();
    };
    resumed.stdin.end(JSON.stringify({ ...fixture, resume: true, clients: [{ account: 13, passes: passes(13, 4) }] }));
    assert.equal(await word(), "Joined");
    const gone = once(child, "exit");
    child.kill();
    await gone;
    assert.equal(await start(port), port);
    assert.equal(await word(), "Secured");
    console.log("A native client returned to voice after the server restarted");
  }
  console.log("Native voice room checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
