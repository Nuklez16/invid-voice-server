// Invite links (`invite`): made, listed and revoked, and signing in with one in
// place of the server password.
//   node invite.mjs <invid-control> <peer>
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
import { hashPassword } from "../../../src/auth.ts";
import { makeSelfSigned } from "../../../src/tls.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-invite-"));
const issuer = makeIssuer();
const clients = [];
const PASSWORD = "open sesame";
let child;
try {
  const db = join(dir, "voice.db");
  const store = new Store(db);
  const server = store.serverId;
  const lobby = store.channels().find(c => c.kind === "voice");
  const secret = store.createChannel({ name: "Secret", kind: "voice" });
  store.setSetting("serverPassword", hashPassword(PASSWORD));
  store.setSetting("maxUsers", "16");
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"], [9, "mallory"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const hosts = store.createRole({ name: "Hosts", colour: null, permissions: ["invite.create"], mentionable: false, hoist: false });
  store.grantRole(2, hosts.id, "fixture");
  store.setOverride(secret.id, "everyone", [], ["channel.view"]);
  store.ban(9, "mallory", "Test", "fixture");
  store.close();
  const pair = await makeSelfSigned(["127.0.0.1"]);
  mkdirSync(join(dir, "tls"));
  writeFileSync(join(dir, "tls/cert"), pair.cert);
  writeFileSync(join(dir, "tls/key"), pair.key, { mode: 0o600 });
  child = spawn(program, ["serve-staged-admission", db, join(dir, "tls/cert"), join(dir, "tls/key"), issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
  const [line] = await once(child.stdout, "data", { signal: AbortSignal.timeout(10000) });
  const port = Number(String(line).split(":")[1]);

  let from = 1;
  /** Each sign-in comes from its own loopback address, so refusals don't add up to `slow_down`. */
  const login = (body, localAddress = `127.0.0.${++from}`) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, localAddress, path: "/api/session", method: "POST", ca: pair.cert, agent: false,
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, ...JSON.parse(text) }));
    }).on("error", reject);
    req.end(JSON.stringify(body));
  });

  /** Signs in, opens the QUIC session and registers a device. */
  async function connect(id, name, extra = { password: PASSWORD }, device = makeDevice(id)) {
    const grant = await login({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId, ...extra });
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
  /** Signs in over HTTPS only. */
  const enter = (id, extra, from) => login({ pass: issuer.pass(server, { id, name: `guest${id}` }), protocol: 2, deviceId: makeDevice(id).deviceId, ...extra }, from);
  const denied = (reply, status, error) => assert.deepEqual([reply.status, reply.ok, reply.error], [status, false, error], JSON.stringify(reply));
  const dead = reply => {
    denied(reply, 403, "invite_invalid");
    assert.equal(reply.message, "This invite is no longer valid.");
  };

  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const cy = await connect(3, "cy");
  assert(ana.hello.features.includes("invite") && ana.hello.features.includes("invite.member"));
  const make = async (fields = {}, client = ben) => {
    const reply = await client.ask({ op: "invite.create", ...fields });
    assert.equal(reply.ok, true, JSON.stringify(reply));
    return reply.invite;
  };
  const uses = async invite => (await ana.ask({ op: "invite.list" })).invites.find(i => i.token === invite.token).uses;

  // Made by those who may, for a channel they can see.
  assert.equal((await cy.ask({ op: "invite.create" })).error, "forbidden");
  assert.equal((await cy.ask({ op: "invite.list" })).error, "forbidden");
  assert.equal((await ben.ask({ op: "invite.create", channelId: secret.id })).error, "not_found");
  assert.equal((await ben.ask({ op: "invite.create", hours: 5 })).error, "invalid");
  assert.equal((await ben.ask({ op: "invite.create", maxUses: 1001 })).error, "invalid");
  // The server's own steps are not requests.
  for (const op of ["invite.check", "invite.use"]) assert.equal((await ben.ask({ op })).error, "unknown_op");
  const invite = await make({ channelId: lobby.id, hours: 24, maxUses: 2 });
  console.log("  invite:", JSON.stringify(invite));
  assert.match(invite.token, /^[\w-]{22}$/);
  assert.deepEqual(invite, { token: invite.token, creator: { id: 2, username: "ben" }, channelId: lobby.id, createdAt: invite.createdAt,
    expiresAt: invite.createdAt + 24 * 3_600_000, maxUses: 2, uses: 0, revoked: false });
  const open = await make({}, ana);
  assert.deepEqual((await ben.ask({ op: "invite.list" })).invites, [invite]);
  assert.deepEqual((await ana.ask({ op: "invite.list" })).invites, [open, invite]);
  console.log("Making and listing invites passed");

  // In place of the password: right, wrong or missing, it does not matter.
  denied(await enter(20, {}), 403, "password_required");
  const plain = await enter(20, { password: PASSWORD });
  assert.deepEqual([plain.status, plain.inviteChannel], [200, null]);
  const guest = await connect(21, "guest21", { invite: invite.token });
  const came = await enter(22, { invite: open.token, password: "wrong" });
  assert.deepEqual([came.status, came.inviteChannel], [200, null]);
  assert.deepEqual([await uses(invite), await uses(open)], [1, 1]);
  // Coming back, or from another device, spends nothing.
  assert.equal((await enter(21, { invite: invite.token })).inviteChannel, lobby.id);
  assert.equal(await uses(invite), 1);
  // Two arrive at once for the last use: one gets it.
  const pair2 = await Promise.all([enter(23, { invite: invite.token }), enter(24, { invite: invite.token })]);
  assert.deepEqual(pair2.map(r => r.status).sort(), [200, 403], JSON.stringify(pair2));
  dead(pair2.find(r => r.status === 403));
  assert.equal(await uses(invite), 2);
  // Used up, it lets in only those who used it; the password does not help the rest.
  dead(await enter(25, { invite: invite.token, password: PASSWORD }));
  assert.equal((await enter(21, { invite: invite.token })).status, 200);
  assert.equal(await uses(invite), 2);

  // A member spends nothing, so one that is used up still takes them to its channel.
  const only = await make({ channelId: lobby.id, maxUses: 1 });
  assert.equal((await enter(3, { invite: only.token })).inviteChannel, lobby.id);
  assert.equal(await uses(only), 0);
  assert.equal((await enter(26, { invite: only.token })).status, 200);
  assert.equal(await uses(only), 1);
  dead(await enter(25, { invite: only.token }));
  assert.equal((await enter(2, { invite: only.token })).inviteChannel, lobby.id);
  assert.equal(await uses(only), 1);
  assert.equal((await ana.ask({ op: "invite.revoke", token: only.token })).ok, true);
  dead(await enter(3, { invite: only.token }));

  // Never for someone banned; an unknown one is a dead one.
  denied(await enter(9, { invite: open.token }), 403, "banned");
  for (const token of ["", "nothing", "A".repeat(22), "x".repeat(5000)]) dead(await enter(20, { invite: token, password: PASSWORD }));
  denied(await enter(20, { invite: 5 }), 400, "invalid");
  // Refusals count towards the limit on failed sign-ins from one address.
  for (let n = 0; n < 8; n++) dead(await enter(20, { invite: "nothing" }, "127.0.0.250"));
  denied(await enter(20, { invite: open.token }, "127.0.0.250"), 429, "slow_down");
  console.log("Signing in with an invite passed");

  // Revoked by its maker or a manager, and dead from then on.
  assert.equal((await ben.ask({ op: "invite.revoke", token: open.token })).error, "forbidden");
  assert.equal((await ben.ask({ op: "invite.revoke", token: "nothing" })).error, "not_found");
  assert.equal((await ana.ask({ op: "invite.revoke", token: invite.token })).ok, true);
  assert.equal((await ben.ask({ op: "invite.list" })).invites[0].revoked, true);
  dead(await enter(21, { invite: invite.token }));
  // Those it let in stay.
  assert.equal((await guest.ask({ op: "member.info", userId: 21 })).ok, true);
  console.log("Revoking passed");

  // Opened by someone connected already: where it leads, or the same refusal as at sign-in.
  assert(cy.hello.features.includes("invite.open"));
  const opened = (token, client = cy) => client.ask({ op: "invite.open", token });
  const leads = async (token, channelId) => {
    const { re, ...reply } = await opened(token);
    assert.deepEqual(reply, { ok: true, channelId });
  };
  const fresh = await make({ channelId: lobby.id, maxUses: 1 }, ana);
  const hidden = await make({ channelId: secret.id }, ana);
  await leads(fresh.token, lobby.id);
  await leads(open.token, null);
  // As at sign-in, it names a channel they can't view, and lets them no further.
  assert.equal((await enter(3, { invite: hidden.token })).inviteChannel, secret.id);
  await leads(hidden.token, secret.id);
  assert.equal((await cy.ask({ op: "channel.join", channelId: secret.id })).ok, false);
  // No use is spent: someone new still gets the one there is, and then a member may still open it.
  assert.equal(await uses(fresh), 0);
  assert.equal((await enter(26, { invite: fresh.token })).status, 200);
  await leads(fresh.token, lobby.id);
  assert.equal(await uses(fresh), 1);
  for (const token of [invite.token, "A".repeat(22), "nothing", undefined, 5]) {
    const { re, ...reply } = await opened(token);
    assert.deepEqual(reply, { ok: false, error: "invite_invalid", message: "This invite is no longer valid." });
  }
  // Ten a minute, by person, refused ones included.
  await leads(open.token, null);
  const hurried = await opened(open.token);
  assert.deepEqual([hurried.error, hurried.message], ["slow_down", "You're opening invites too quickly."]);
  assert(hurried.retryAfter > 0 && hurried.retryAfter <= 60_000, JSON.stringify(hurried));
  assert.equal((await opened(open.token, ana)).ok, true);
  for (const made of [fresh, hidden]) assert.equal((await ana.ask({ op: "invite.revoke", token: made.token })).ok, true);
  console.log("Opening an invite while connected passed");

  // Only as good as its maker's standing: for someone new, and for someone who used it up.
  const spent = await make({ maxUses: 1 });
  const theirs = await make();
  assert.equal((await enter(26, { invite: spent.token })).status, 200);
  const good = async record => {
    const reply = await ana.ask(record);
    assert.equal(reply.ok, true, JSON.stringify(reply));
  };
  const stands = async why => {
    const { invites } = await ana.ask({ op: "invite.list" });
    for (const made of [spent, theirs, open]) {
      const shown = invites.find(i => i.token === made.token);
      assert.deepEqual([shown.paused, shown.revoked], [made === open ? undefined : why, false]);
    }
    // What works comes first.
    assert.equal(invites[0].token, (why ? open : theirs).token);
    for (const [id, made] of [[26, spent], [27, theirs]]) {
      const reply = await enter(id, { invite: made.token, password: PASSWORD });
      if (why) dead(reply);
      else assert.equal(reply.status, 200, JSON.stringify(reply));
    }
  };
  await stands();
  await good({ op: "member.roles", userId: 2, roleIds: [] });
  await stands("permission");
  await good({ op: "member.roles", userId: 2, roleIds: [hosts.id] });
  await stands();
  await good({ op: "member.ban", userId: 2, reason: "Test" });
  await stands("banned");
  await good({ op: "member.unban", userId: 2 });
  await stands();
  // Leaving after being demoted does not bring them back.
  const again = await connect(2, "ben");
  await good({ op: "member.roles", userId: 2, roleIds: [] });
  assert.equal((await again.ask({ op: "member.leave" })).ok, true);
  await stands("permission");
  await connect(2, "ben");
  await good({ op: "member.roles", userId: 2, roleIds: [hosts.id] });
  await stands();
  // Leaving while allowed to make them keeps them working: for those who
  // came with one, for someone new, and once their maker is back without the role.
  const allowed = await connect(2, "ben");
  assert.equal((await allowed.ask({ op: "member.leave" })).ok, true);
  await stands();
  assert.equal((await enter(28, { invite: theirs.token })).status, 200);
  await connect(2, "ben");
  await stands();
  // Trusted with it again, a demotion counts again; a ban always does.
  await good({ op: "member.roles", userId: 2, roleIds: [hosts.id] });
  await good({ op: "member.roles", userId: 2, roleIds: [] });
  await stands("permission");
  await good({ op: "member.roles", userId: 2, roleIds: [hosts.id] });
  await stands();

  // Changed by its maker or a manager; one that ended works again.
  const short = await make({ hours: 1, maxUses: 1 }, ana);
  denied(await enter(29, { invite: "nothing" }), 403, "invite_invalid");
  const bens = clients.at(-1);
  assert.equal((await bens.ask({ op: "invite.update", token: short.token, hours: null })).error, "forbidden");
  const longer = await ana.ask({ op: "invite.update", token: short.token, hours: null });
  assert.deepEqual(longer.invite, { ...short, expiresAt: null });
  assert.equal((await enter(28, { invite: short.token })).status, 200);
  dead(await enter(29, { invite: short.token }));
  assert.equal((await ana.ask({ op: "invite.update", token: short.token, maxUses: 2 })).invite.maxUses, 2);
  assert.equal((await enter(29, { invite: short.token })).status, 200);
  assert.equal((await ana.ask({ op: "invite.revoke", token: short.token })).ok, true);
  assert.equal((await ana.ask({ op: "invite.update", token: short.token, hours: 1 })).error, "invalid");
  // Ten changes a minute, by person: one refused counts, as it was asked.
  for (let n = 0; n < 9; n++) assert.equal((await bens.ask({ op: "invite.update", token: short.token, hours: 1 })).error, "forbidden");
  const slow = await bens.ask({ op: "invite.update", token: theirs.token, hours: null });
  assert.deepEqual([slow.error, slow.message], ["slow_down", "You're changing invites too quickly."]);
  assert(slow.retryAfter > 0 && slow.retryAfter <= 60_000, JSON.stringify(slow));
  // Another connection is the same person; others are not held to it.
  assert.equal((await (await connect(2, "ben")).ask({ op: "invite.update", token: theirs.token, hours: null })).error, "slow_down");
  assert.equal((await ana.ask({ op: "invite.update", token: short.token, hours: 1 })).error, "invalid");
  console.log("Invites of someone banned, demoted or gone, and changing them, passed");

  // A full server stays full, and refusing someone spends no use.
  let last, id = 30;
  do last = await enter(id++, { invite: open.token }); while (last.status === 200 && id < 60);
  denied(last, 503, "full");
  const before = await uses(open);
  denied(await enter(id++, { invite: open.token }), 503, "full");
  assert.equal(await uses(open), before);
  console.log("Capacity checks passed");

  child.kill();
  await once(child, "exit");
  const audit = new DatabaseSync(db, { readOnly: true });
  const entries = audit.prepare("SELECT actor,action,detail FROM audit_log ORDER BY id").all().map(e => `${e.actor}|${e.action}|${e.detail}`);
  audit.close();
  assert.deepEqual(entries.filter(e => e.includes("invite")), ["ben|invite.create|Lobby, 24 h, up to 2 uses",
    "ana|invite.create|the server, no end, any number of uses", "ben|invite.create|Lobby, no end, up to 1 uses",
    "ana|invite.revoke|ben's invite, uses: 1", "ana|invite.revoke|ben's invite, uses: 2",
    "ana|invite.create|Lobby, no end, up to 1 uses", "ana|invite.create|Secret, no end, any number of uses",
    "ana|invite.revoke|ana's invite, uses: 1", "ana|invite.revoke|ana's invite, uses: 0",
    "ben|invite.create|the server, no end, up to 1 uses", "ben|invite.create|the server, no end, any number of uses",
    "ana|invite.create|the server, 1 h, up to 1 uses", "ana|invite.update|ana's invite: no end", "ana|invite.update|ana's invite: up to 2 uses",
    "ana|invite.revoke|ana's invite, uses: 2"]);
  console.log("Invite checks passed");
} finally {
  for (const client of clients) if (client.process.exitCode === null) client.process.kill();
  if (child && child.exitCode === null && child.signalCode === null) { child.kill(); await once(child, "exit"); }
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
