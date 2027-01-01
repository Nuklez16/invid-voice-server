// The web panel managing a server people are connected to: what it changes
// reaches their applications, and what it lists is what the 1.0.0 server
// reads from the same database.
//   node panel-manage.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign, X509Certificate } from "node:crypto";
import { createServer as createHttp } from "node:http";
import { request } from "node:https";
import { once } from "node:events";
import { createServer, isIP } from "node:net";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { networkInterfaces, tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { CHANNEL_KEYS, SERVER_KEYS } from "../../../src/permissions.ts";
import { CATEGORY_ICONS } from "../../../src/hub.ts";
import { makeIssuer, makeDevice, makeCommit } from "../../../test/helpers.ts";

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
  // Housekeeping every second here, not every ten minutes (a build for testing reads this).
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"], env: { ...process.env, INVID_VOICE_SWEEP_MS: "1000" } });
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
  async function connect(id, name, refused = false) {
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
      /** Drops what was already read and matches, so a later wait sees only what comes after. */
      forget(matches) {
        for (let at = seen.length; at--;) if (matches(seen[at])) seen.splice(at, 1);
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
    client.send({ cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    if (refused) return { told: await client.next(r => r.event === "too_many_devices"), reply: await client.next(r => r.re === 1) };
    client.channels = (await client.next(r => r.event === "channels")).channels;
    client.limits = (await client.next(r => r.event === "limits")).limits;
    client.emojis = (await client.next(r => r.event === "emojis")).emojis;
    client.deviceId = device.deviceId;
    client.device = device;
    client.hello = hello;
    client.token = grant.token;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");
  const lobby = ana.channels[0].id;
  // What the server accepts, as the 1.0.0 hello carried it.
  assert.deepEqual(ana.limits, { message: 2000, bitrate: { min: 16000, default: 64000, max: 128000 }, file: { maxBytes: 100 * 1048576, enabled: true },
    attachments: { image: 10 * 1048576, video: 50 * 1048576, audio: 20 * 1048576 }, mentions: { users: 20, roles: 5, total: 10 }, pins: 50, devices: 5 });
  assert.equal((await ben.ask({ op: "channel.join", channelId: lobby })).ok, true);

  // Channels and categories, as the panel's pages make them.
  const made = (await good("POST", "/categories", { name: "Games", icon: "sports_esports" })).category;
  assert.deepEqual([made.name, made.icon, made.image], ["Games", "sports_esports", null]);
  const room = (await good("POST", "/channels", { name: "Strategy", kind: "voice", categoryId: made.id, userLimit: 4, audioMode: "music", password: "tactics" })).channel;
  assert.deepEqual([room.name, room.kind, room.categoryId, room.userLimit, room.audioMode, room.hasPassword], ["Strategy", "voice", made.id, 4, "music", true]);
  assert(!JSON.stringify(room).includes("scrypt") && !("password" in room));
  // A password is set and removed from the panel without being shown.
  refused(await api("POST", "/channels", { name: "memo", kind: "text", password: "x" }), 400, "invalid", "Text channels can't have a password.");
  refused(await api("PATCH", `/channels/${lobby}`, { password: "x" }), 400, "invalid", "The default channel can't have a password; everyone lands there when they connect.");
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

  // Whoever loses sight of a channel is left out of its next text key, for a change made here too.
  const keyed = await ana.ask({ op: "e2ee.commit", commit: makeCommit(ana.device, "text", notes.id, 1, [ana.deviceId, ben.deviceId]) });
  assert.equal(keyed.created, true, JSON.stringify(keyed));
  await good("PUT", `/channels/${notes.id}/overrides`, { target: mods.id, allow: [], deny: ["channel.view"] });
  const rekey = await ana.next(r => r.event === "e2ee.rekey");
  assert.deepEqual([rekey.channelId, rekey.epoch, rekey.devices], [notes.id, 2, [ana.deviceId]]);
  await good("PUT", `/channels/${notes.id}/overrides`, { target: mods.id, allow: [], deny: [] });

  // People: muted, moved, timed out, kicked and banned from the panel, whatever their roles.
  await good("POST", "/members/2/mute", { muted: true });
  assert.equal((await ben.next(r => r.event === "me" && r.me.serverMuted)).me.serverMuted, true);
  await good("POST", "/members/2/mute", { muted: false });
  await good("POST", "/members/2/move", { channelId: lobby });
  assert.equal((await ben.next(r => r.event === "moved")).channelId, lobby);
  assert.deepEqual(await ana.next(r => r.event === "member.moved"), { event: "member.moved", userId: 2, channelId: lobby, by: "panel" });
  await good("POST", "/members/2/move", { channelId: null });
  assert.equal((await ben.next(r => r.event === "moved" && r.channelId === null)).channelId, null);
  assert.deepEqual(await ana.next(r => r.event === "member.moved"), { event: "member.moved", userId: 2, channelId: null, by: "panel" });
  await good("POST", "/members/2/timeout", { minutes: 5 });
  assert((await ben.next(r => r.event === "me" && r.me.timeoutUntil)).me.timeoutUntil > Date.now());
  await good("POST", "/members/2/timeout", { minutes: 0 });
  refused(await api("POST", "/members/2/timeout", { minutes: -1 }), 400, "invalid", "A time-out must be between 0 and 10080.");
  refused(await api("POST", "/members/77/kick", {}), 404, "not_found", "That person has not connected to this server.");

  // Nicknames show in the panel's lists, and are left out for people without one.
  assert.equal((await ben.ask({ op: "nickname.set", name: "Benny" })).ok, true);
  await ana.next(r => r.event === "presence" && r.members.some(m => m.nickname === "Benny"));
  assert.deepEqual((await good("GET", "/members")).members.map(m => [m.id, m.nickname]).sort(), [[1, undefined], [2, "Benny"]]);
  assert.equal((await good("GET", "/overview")).online.find(m => m.id === 2).nickname, "Benny");
  assert.equal((await ben.ask({ op: "nickname.set", name: null })).ok, true);

  // Invites: everyone's are listed, and the panel makes, changes and revokes them.
  await good("PATCH", `/roles/${mods.id}`, { permissions: ["member.kick", "member.mute", "invite.create"] });
  const { invite } = await ben.ask({ op: "invite.create", channelId: lobby, hours: 24, maxUses: 5 });
  assert.deepEqual((await good("GET", "/invites")).invites, [invite]);
  const { invite: own } = await good("POST", "/invites", { channelId: lobby, hours: 1, maxUses: 3 });
  assert.deepEqual(own, { token: own.token, creator: { id: 0, username: "panel" }, channelId: lobby, createdAt: own.createdAt,
    expiresAt: own.createdAt + 3_600_000, maxUses: 3, uses: 0, revoked: false });
  assert.deepEqual((await good("GET", "/invites")).invites, [own, invite]);
  refused(await api("POST", "/invites", { hours: 2 }), 400, "invalid", "An invite lasts 1, 6, 12, 24, 168 or 720 hours, or has no end.");
  refused(await api("POST", "/invites", { maxUses: 1001 }), 400, "invalid", "The number of uses must be a whole number from 1 to 1000.");
  refused(await api("POST", "/invites", { channelId: "nowhere" }), 404, "not_found", "That channel no longer exists.");
  // Only what is sent changes; one that has ended works again.
  assert.deepEqual((await good("PATCH", `/invites/${own.token}`, { hours: null })).invite, { ...own, expiresAt: null });
  assert.deepEqual((await good("PATCH", `/invites/${own.token}`, { maxUses: null })).invite, { ...own, expiresAt: null, maxUses: null });
  {
    const db = new DatabaseSync(join(data, "voice.db"));
    db.prepare("UPDATE invites SET expires_at = 1 WHERE token = ?").run(invite.token);
    db.close();
  }
  const reopened = (await good("PATCH", `/invites/${invite.token}`, { hours: 168, maxUses: 7 })).invite;
  assert(reopened.expiresAt > Date.now() + 167 * 3_600_000);
  assert.deepEqual(reopened, { ...invite, expiresAt: reopened.expiresAt, maxUses: 7 });
  refused(await api("PATCH", `/invites/${invite.token}`, {}), 400, "invalid", "Say when the invite ends or how often it can be used.");
  await good("DELETE", `/invites/${invite.token}`);
  refused(await api("PATCH", `/invites/${invite.token}`, { hours: null }), 400, "invalid", "That invite was revoked. Make a new one instead.");
  assert.equal((await good("GET", "/invites")).invites.find(i => i.token === invite.token).revoked, true);
  refused(await api("DELETE", "/invites/nothing"), 404, "not_found", "That invite no longer exists.");
  refused(await api("PATCH", "/invites/nothing", { hours: null }), 404, "not_found", "That invite no longer exists.");
  // Made without an account, and used in place of nothing here but a pass.
  // Short links, from a stand-in for the website.
  {
    const asked = [], made = new Map();
    let down = false, lost = false, stuck = "", at;
    const site = createHttp((req, res) => {
      let text = "";
      req.on("data", chunk => { text += chunk; }).on("end", () => {
        const say = (status, body) => { res.writeHead(status, { "Content-Type": "application/json" }); res.end(JSON.stringify(body)); };
        if (down || (stuck && req.url.endsWith(stuck))) return say(503, { success: false });
        asked.push([req.method, req.url, req.headers.authorization, text && JSON.parse(text)]);
        if (req.method === "DELETE") return say(200, { success: true });
        const { address, token, secret } = JSON.parse(text), key = `${address} ${token}`;
        const own = !made.has(key) || made.get(key).secret === secret;
        if (!made.has(key)) made.set(key, { code: `code${made.size}abc`, secret: secret ?? `s${made.size + 1}` });
        // Made, but whoever asked never hears of it.
        if (lost) return req.socket.destroy();
        const link = made.get(key);
        say(own ? 201 : 200, { success: true, code: link.code, url: `${at}/invite/${link.code}`, ...(own && { secret: link.secret }) });
      });
    }).listen(0, "127.0.0.1");
    await once(site, "listening");
    const origin = at = `http://127.0.0.1:${site.address().port}`;
    const until = async done => { for (const end = Date.now() + 20_000; !await done(); await sleep(50)) assert(Date.now() < end, JSON.stringify(asked)); };
    const links = async token => (await good("GET", "/invites")).invites.find(i => i.token === token)?.links;
    assert.equal((await good("GET", "/settings")).defaults.inviteSite, "https://voice.invid.au");
    refused(await api("PUT", "/settings", { inviteSite: "http://voice.invid.au" }), 400, "invalid", "The website for invite links must look like https://voice.invid.au, or be empty to make no short links.");
    assert.equal((await good("PUT", "/settings", { inviteSite: "" })).restartNeeded, false);
    assert.equal((await good("GET", "/invites")).short, false);
    refused(await api("POST", `/invites/${own.token}/link`, { address: "den.example" }), 503, "unavailable", "Short links are switched off under Settings.");
    refused(await api("PUT", "/settings", { inviteSite: "http://127.0.0.1.nip.io" }), 400, "invalid", "The website for invite links must look like https://voice.invid.au, or be empty to make no short links.");
    // One that gives out links under another name is refused with that name,
    // and what it was tried with is taken down.
    const elsewhere = `${origin.slice(7)} makes its links at https://voice.invid.au. Enter that as the website for short links under Settings.`;
    at = "https://voice.invid.au";
    refused(await api("PUT", "/settings", { inviteSite: origin }), 400, "invalid", elsewhere);
    assert.equal((await good("GET", "/invites")).short, false);
    at = origin;
    assert.equal((await good("PUT", "/settings", { inviteSite: `${origin}/` })).settings.inviteSite, origin);
    assert.deepEqual(asked.map(([method, url, secret, body]) => [method, url, secret, body?.address]), [
      ["POST", "/api/voice/invites", undefined, "check.invalid:9987"], ["DELETE", "/api/voice/invites/code0abc", "Bearer s1", undefined],
      ["POST", "/api/voice/invites", undefined, "check.invalid:9987"], ["DELETE", "/api/voice/invites/code1abc", "Bearer s2", undefined]]);
    asked.length = 0;
    // Saving the settings again does not ask again.
    await good("PUT", "/settings", { inviteSite: origin });
    assert.equal((await good("GET", "/invites")).short, true);
    refused(await api("POST", `/invites/${own.token}/link`, { address: "https://den.example" }), 400, "invalid", "That address can't go in a link. Enter a name or IP address, with a port if it isn't 9987.");
    refused(await api("POST", `/invites/${invite.token}/link`, { address: "den.example" }), 400, "invalid", "That invite no longer works.");
    refused(await api("POST", "/invites/nothing/link", { address: "den.example" }), 400, "invalid", "That invite no longer works.");
    assert.deepEqual(asked, []);

    const { url } = await good("POST", `/invites/${own.token}/link`, { address: "Den.example" });
    const pin = new X509Certificate(cert).fingerprint256.replaceAll(":", "").toLowerCase();
    const { secret } = asked[0][3];
    assert.match(secret, /^[A-Za-z0-9_-]{43}$/);
    assert.deepEqual(asked, [["POST", "/api/voice/invites", undefined, { address: "den.example:9987", fingerprint: pin, token: own.token, secret }]]);
    assert.deepEqual(await links(own.token), { "den.example:9987": url });
    // Once made it is not asked for again.
    assert.equal((await good("POST", `/invites/${own.token}/link`, { address: "den.example:9987" })).url, url);
    assert.equal(asked.length, 1);
    // Moved to another name since: the link it just made is taken down.
    at = "https://voice.invid.au";
    refused(await api("POST", `/invites/${own.token}/link`, { address: "moved.example" }), 503, "unavailable", elsewhere);
    assert.deepEqual(asked.splice(1).map(([method, url]) => [method, url]), [["POST", "/api/voice/invites"], ["DELETE", "/api/voice/invites/code3abc"]]);
    at = origin;
    // A later end goes to the site, also when an app set it, but once an hour
    // and not at each change.
    const { invite: hers } = await ben.ask({ op: "invite.create", hours: 1 });
    await good("POST", `/invites/${hers.token}/link`, { address: "den.example" });
    const { invite: longer } = await ben.ask({ op: "invite.update", token: hers.token, hours: 24 });
    await sleep(2500);
    assert.equal(asked.length, 2);
    {
      const db = new DatabaseSync(join(data, "voice.db"));
      db.prepare("UPDATE invite_links SET asked_at = asked_at - 3600001 WHERE token = ?").run(hers.token);
      db.close();
    }
    await until(() => asked.length === 3);
    assert.deepEqual(asked.slice(1).map(([method, , , body]) => [method, body.token, body.expiresAt]), [["POST", hers.token, hers.expiresAt], ["POST", hers.token, longer.expiresAt]]);
    // An earlier one does not: the server refuses the invite by itself.
    await ben.ask({ op: "invite.update", token: hers.token, hours: 1 });
    const { invite: other } = await ben.ask({ op: "invite.create", hours: 1 });
    // An app can't touch what is kept of them.
    for (const op of ["invite.linked", "invite.unlinked"]) assert.equal((await ben.ask({ op, row: 1, token: hers.token })).error, "unknown_op", op);
    // Revoked in an app while the site is away: the link goes once it is back.
    const secretOf = (token, address = "den.example:9987") => `Bearer ${made.get(`${address} ${token}`).secret}`;
    down = true;
    await ben.ask({ op: "invite.revoke", token: hers.token });
    await sleep(1500);
    assert.equal(asked.length, 3);
    // The site still fails for that one: another is not kept waiting by it.
    stuck = "code4abc";
    down = false;
    await good("POST", `/invites/${other.token}/link`, { address: "den.example" });
    await ben.ask({ op: "invite.revoke", token: other.token });
    await until(async () => !(await links(other.token)));
    assert.deepEqual(asked.slice(3).map(entry => entry.slice(0, 3)), [["POST", "/api/voice/invites", undefined], ["DELETE", "/api/voice/invites/code5abc", secretOf(other.token)]]);
    assert(await links(hers.token));
    stuck = "";
    await until(async () => !(await links(hers.token)));
    assert.deepEqual(asked.slice(5).map(entry => entry.slice(0, 3)), [["DELETE", "/api/voice/invites/code4abc", secretOf(hers.token)]]);
    // The site makes a link and its answer is lost: the panel is told so, and
    // revoking the invite takes the link down though nobody saw it.
    const { invite: unheard } = await ben.ask({ op: "invite.create", hours: 1 });
    lost = true;
    assert.equal((await api("POST", `/invites/${unheard.token}/link`, { address: "den.example" })).status, 503);
    assert.equal(await links(unheard.token), undefined);
    await ben.ask({ op: "invite.revoke", token: unheard.token });
    lost = false;
    await until(() => asked.at(-1)[0] === "DELETE" && asked.length > 7);
    assert.deepEqual(asked.at(-1).slice(1, 3), ["/api/voice/invites/code6abc", secretOf(unheard.token)]);
    assert(asked.slice(6, -1).every(([method, , , body]) => method === "POST" && body.token === unheard.token && `Bearer ${body.secret}` === secretOf(unheard.token)));
    down = true;
    refused(await api("POST", `/invites/${own.token}/link`, { address: "other.example" }), 503, "unavailable", `${origin.slice(7)} did not make a link (HTTP 503).`);
    site.close();
    site.closeAllConnections();
    refused(await api("POST", `/invites/${own.token}/link`, { address: "third.example" }), 503, "unavailable", `${origin.slice(7)} could not be reached: Connection refused (os error 111).`);
  }
  const entered = await https("POST", "/api/session", { pass: issuer.pass(info.serverId, { id: 88, name: "guest" }), protocol: 2, deviceId: makeDevice(88).deviceId, invite: own.token });
  assert.deepEqual([entered.status, entered.inviteChannel], [200, lobby]);
  const said = (await good("GET", "/audit")).entries.filter(e => e.action.startsWith("invite.") && e.actor === "panel").map(e => `${e.action}: ${e.detail}`).reverse();
  assert.deepEqual(said, ["invite.create: Lobby, 1 h, up to 3 uses", "invite.update: panel's invite: no end", "invite.update: panel's invite: any number of uses",
    "invite.update: ben's invite: 168 h, up to 7 uses", "invite.revoke: ben's invite, uses: 0"]);
  assert(!JSON.stringify(await good("GET", "/audit")).includes(own.token));

  // What the panel lists is what the 1.0.0 server reads.
  let store = new Store(join(data, "voice.db"));
  const members = (await good("GET", "/members")).members;
  assert.deepEqual(members.map(m => [m.id, m.online, m.channelId, m.devices, m.roles]), [[2, true, null, 1, [mods.id]], [1, true, null, 1, []]].sort((a, b) => members.findIndex(m => m.id === a[0]) - members.findIndex(m => m.id === b[0])));
  assert.deepEqual(members.map(({ online, channelId, roles, devices, ...member }) => member), store.members());
  const panelChannels = (await good("GET", "/channels")).channels;
  assert.equal(panelChannels.find(c => c.id === room.id).audioMode, "music");
  assert(panelChannels.filter(c => c.id !== room.id).every(c => c.audioMode === "voice"));
  assert.equal(panelChannels.find(c => c.id === room.id).hasPassword, true);
  assert(panelChannels.filter(c => c.id !== room.id).every(c => c.hasPassword === false));
  assert(!JSON.stringify(panelChannels).includes("scrypt"));
  assert.deepEqual(panelChannels.map(({audioMode, hasPassword, ...channel}) => channel), store.channels());
  assert.equal((await good("PATCH", `/channels/${room.id}`, { password: "new tactics" })).channel.hasPassword, true);
  assert.equal((await good("PATCH", `/channels/${room.id}`, { password: null })).channel.hasPassword, false);
  assert.deepEqual((await good("GET", "/channels")).limits, { description: 2000, userLimit: 99 });
  const categories = await good("GET", "/categories");
  assert.deepEqual([categories.categories, categories.icons], [store.categories(), [...CATEGORY_ICONS]]);
  const roles = await good("GET", "/roles");
  assert.deepEqual([roles.roles, roles.keys], [store.roles(), { server: [...SERVER_KEYS], channel: [...CHANNEL_KEYS] }]);
  assert.deepEqual((await good("GET", `/channels/${room.id}/overrides`)).overrides, store.overrides(room.id));
  store.close();

  await good("POST", "/members/2/kick", { reason: "break" });
  assert.deepEqual(await ben.next(r => r.event === "kicked"), { event: "kicked", reason: "break", by: "panel" });
  assert.deepEqual(await ana.next(r => r.event === "member.gone" && r.userId === 2), { event: "member.gone", userId: 2, username: "ben", cause: "kicked", by: "panel", reason: "break" });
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
  // One with an invite, whose link goes on working once they are removed, as
  // they could make it until then; a ban still stops it.
  db.prepare("INSERT INTO member_roles (member_id,role_id,granted_at,granted_by) VALUES (7,?,0,'test')").run(mods.id);
  db.prepare("INSERT INTO invites (token,creator,created_at) VALUES (?,7,1)").run("p".repeat(22));
  db.close();
  const paused = async () => (await good("GET", "/invites")).invites.find(i => i.token === "p".repeat(22)).paused;
  assert.equal(await paused(), undefined);
  assert.equal((await good("GET", "/members/inactive/30")).count, 1);
  assert.equal((await good("POST", "/members/prune", { days: 30 })).removed, 1);
  await ana.next(r => r.event === "member.forgotten" && r.userId === 7);
  assert.equal(await paused(), undefined);
  await good("POST", "/members/7/ban", {});
  assert.equal(await paused(), "banned");
  await good("DELETE", "/bans/7");
  assert.equal(await paused(), undefined);
  assert.deepEqual((await good("GET", "/members")).members.map(m => m.id).sort(), [1, 2]);

  // Custom emoji and a category's own icon: checked by their bytes, told to
  // applications, and served to the panel as the image they proved to be.
  const png = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.alloc(40, 7)]);
  const gif = Buffer.concat([Buffer.from("GIF89a"), Buffer.alloc(30, 3)]);
  refused(await api("POST", "/emojis", { name: "x", data: png.toString("base64") }), 400, "invalid", "An emoji's name is 2 to 32 letters, numbers or underscores, such as gg or pog_champ.");
  refused(await api("POST", "/emojis", { name: "gg" }), 400, "invalid", "Choose an image.");
  refused(await api("POST", "/emojis", { name: "gg", data: Buffer.from("<svg onload=alert(1)>").toString("base64") }), 400, "invalid", "An emoji is a PNG, GIF, WebP or JPEG image.");
  refused(await api("POST", "/emojis", { name: "gg", data: Buffer.concat([png, Buffer.alloc(256 * 1024)]).toString("base64") }), 413, "too_large", "An emoji can be up to 256 KB.");
  // A status naming an emoji the server doesn't have shows without it, and with it while there is one.
  const wears = async emoji => {
    const shows = r => r.event === "presence" && r.members.some(m => m.id === 1 && m.status && m.status.emoji === emoji);
    assert.deepEqual((await ana.next(shows)).members.find(m => m.id === 1).status.text, "Hi");
    ana.forget(r => r.event === "presence");
  };
  assert.equal((await ana.ask({ op: "voice.state", status: { text: "Hi", emoji: ":gg:" } })).ok, true);
  await wears(undefined);
  const emoji = (await good("POST", "/emojis", { name: " :GG: ", data: png.toString("base64") })).emoji;
  assert.deepEqual(emoji, { id: emoji.id, name: "gg", type: "image/png", size: png.length });
  assert.deepEqual((await ana.next(r => r.event === "emojis")).emojis, [{ id: emoji.id, name: "gg" }]);
  await wears(":gg:");
  refused(await api("POST", "/emojis", { name: "gg", data: gif.toString("base64") }), 400, "invalid", "There is already an emoji called :gg:.");
  store = new Store(join(data, "voice.db"));
  assert.deepEqual((await good("GET", "/emojis")).emojis, store.emojis());
  store.close();
  const shown = await fetch(`http://127.0.0.1:${panelPort}/api/emojis/${emoji.id}`, { headers: { Cookie: cookie } });
  assert.deepEqual([shown.status, shown.headers.get("content-type"), shown.headers.get("content-security-policy"), shown.headers.get("x-content-type-options")],
    [200, "image/png", "default-src 'none'; sandbox", "nosniff"]);
  assert.deepEqual(Buffer.from(await shown.arrayBuffer()), png);
  assert.equal((await fetch(`http://127.0.0.1:${panelPort}/api/emojis/${emoji.id}`)).status, 401);
  // Someone connecting now is told of it, and reacts with it.
  const cat = await connect(3, "cat");
  assert.deepEqual(cat.emojis, [{ id: emoji.id, name: "gg" }]);
  await good("DELETE", `/emojis/${emoji.id}`);
  assert.deepEqual((await ana.next(r => r.event === "emojis")).emojis, []);
  await wears(undefined);
  refused(await api("DELETE", `/emojis/${emoji.id}`), 404, "not_found", "That emoji no longer exists.");
  assert.equal((await fetch(`http://127.0.0.1:${panelPort}/api/emojis/${emoji.id}`, { headers: { Cookie: cookie } })).status, 404);
  cat.process.stdin.end();

  const iconed = (await good("PUT", `/categories/${made.id}/image`, { data: gif.toString("base64") })).category;
  assert.equal(iconed.image, `/api/category-icons/${made.id}?v=1`);
  const icon = await fetch(`http://127.0.0.1:${panelPort}${iconed.image}`, { headers: { Cookie: cookie } });
  assert.deepEqual([icon.status, icon.headers.get("content-type")], [200, "image/gif"]);
  assert.deepEqual(Buffer.from(await icon.arrayBuffer()), gif);
  assert.equal((await good("PUT", `/categories/${made.id}/image`, { data: png.toString("base64") })).category.image, `/api/category-icons/${made.id}?v=2`);
  refused(await api("PUT", "/categories/cat_nothing/image", { data: png.toString("base64") }), 404, "not_found", "That category no longer exists.");
  // Only the image in use is kept: the replaced one and the refused one are gone.
  const kept = () => readdirSync(join(data, "files")).length;
  assert.equal(kept(), 1);
  assert.equal((await good("DELETE", `/categories/${made.id}/image`)).category.image, null);
  for (const end = Date.now() + 3000; kept() !== 0; await sleep(50)) assert(Date.now() < end, "a removed image stayed on disk");
  refused(await api("GET", `/category-icons/${made.id}`), 404, "not_found", "That category has no icon.");

  // The server's own icon, from the panel and from the app: the same checks,
  // and everyone connected is told either way.
  const iconAt = n => `/api/server-icon?v=${n}`;
  const appIcon = (method, token, body, { path = "/api/server-icon", headers = {} } = {}) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: clientPort, path, method, ca: cert, agent: false, servername: "localhost",
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", signal: AbortSignal.timeout(8000),
      headers: { ...(token && { Authorization: `Bearer ${token}` }), ...(body && { "Content-Type": "image/png", ...(!headers["Transfer-Encoding"] && { "Content-Length": body.length }) }), ...headers } }, res => {
      const parts = [];
      res.on("data", part => parts.push(part));
      res.on("end", () => {
        const bytes = Buffer.concat(parts);
        const json = res.headers["content-type"]?.startsWith("application/json") && method !== "HEAD" ? JSON.parse(bytes) : {};
        resolve({ status: res.statusCode, headers: res.headers, bytes, ...json });
      });
    }).on("error", reject);
    req.end(body);
  });
  const nextIcon = async client => (await client.next(r => r.event === "server")).server.icon;
  const gus = await connect(21, "gus");
  assert(gus.hello.features.includes("server.icon"));
  assert.equal(gus.hello.server.icon, null);
  for (const client of [ana, gus]) client.forget(r => r.event === "server");
  assert.equal((await good("GET", "/settings")).icon, null);
  refused(await api("GET", "/server-icon"), 404, "not_found", "This server has no icon.");
  refused(await appIcon("GET", gus.token), 404, "not_found", "This server has no icon.");
  // Removing when there is none is fine, and is news to nobody.
  assert.deepEqual(await good("DELETE", "/server-icon"), { status: 200, ok: true });

  // The panel.
  const tooMuch = Buffer.concat([png, Buffer.alloc(256 * 1024)]);
  refused(await api("PUT", "/server-icon", {}), 400, "invalid", "Choose an image.");
  refused(await api("PUT", "/server-icon", { data: Buffer.from("<svg onload=alert(1)>").toString("base64") }), 400, "invalid", "A server icon is a PNG, GIF, WebP or JPEG image.");
  refused(await api("PUT", "/server-icon", { data: tooMuch.toString("base64") }), 413, "too_large", "A server icon can be up to 256 KB.");
  assert.equal((await good("PUT", "/server-icon", { data: png.toString("base64") })).icon, iconAt(1));
  const toldServer = (await gus.next(r => r.event === "server")).server;
  assert.deepEqual(toldServer, { ...gus.hello.server, icon: iconAt(1) });
  assert.equal(await nextIcon(ana), iconAt(1));
  assert.equal((await good("GET", "/settings")).icon, iconAt(1));
  const preview = await fetch(`http://127.0.0.1:${panelPort}${iconAt(1)}`, { headers: { Cookie: cookie } });
  assert.deepEqual([preview.status, preview.headers.get("content-type"), Buffer.from(await preview.arrayBuffer())], [200, "image/png", png]);
  assert.equal((await fetch(`http://127.0.0.1:${panelPort}${iconAt(1)}`)).status, 401);
  assert(!("icon" in await https("GET", "/api/info")), "the public description names the icon");

  // The app fetches it with its session, as a header or in the link, and not without.
  const fetched = await appIcon("GET", gus.token, undefined, { path: iconAt(1) });
  assert.deepEqual([fetched.status, fetched.headers["content-type"], fetched.headers["x-content-type-options"], fetched.headers["content-security-policy"], fetched.headers["cache-control"]],
    [200, "image/png", "nosniff", "default-src 'none'; sandbox", "private, max-age=86400, immutable"]);
  assert.deepEqual(fetched.bytes, png);
  assert.deepEqual((await appIcon("GET", "", undefined, { path: `${iconAt(1)}&token=${gus.token}` })).bytes, png);
  assert.equal((await appIcon("HEAD", gus.token)).headers["content-length"], String(png.length));
  for (const token of ["", "wrong"]) for (const method of ["GET", "PUT", "DELETE"]) {
    refused(await appIcon(method, token, method === "PUT" ? gif : undefined), 401, "signed_out", "Connect to the server first.");
  }

  // Changing it from the app needs server.manage, said before anything wrong with the picture.
  const denied = "You don't have permission to do that.";
  refused(await appIcon("PUT", gus.token, gif), 403, "forbidden", denied);
  refused(await appIcon("PUT", gus.token, tooMuch), 403, "forbidden", denied);
  refused(await appIcon("DELETE", gus.token), 403, "forbidden", denied);
  const keeper = (await good("POST", "/roles", { name: "Keeper", permissions: ["server.manage"] })).role;
  await good("POST", "/members/21/roles", { roleIds: [keeper.id] });
  const webp = Buffer.concat([Buffer.from("RIFF"), Buffer.alloc(4, 1), Buffer.from("WEBP"), Buffer.alloc(20, 2)]);
  const jpeg = Buffer.concat([Buffer.from("ffd8ffe0", "hex"), Buffer.alloc(20, 2)]);
  const swapped = await appIcon("PUT", gus.token, webp);
  assert.deepEqual([swapped.status, JSON.parse(swapped.bytes)], [200, { ok: true, icon: iconAt(2) }]);
  for (const client of [ana, gus]) assert.equal(await nextIcon(client), iconAt(2));
  assert.equal((await appIcon("GET", ana.token, undefined, { path: iconAt(2) })).headers["content-type"], "image/webp");
  // The type is what the bytes prove, whatever the request calls them.
  assert.equal((await appIcon("PUT", gus.token, jpeg, { headers: { "Content-Type": "text/html" } })).icon, iconAt(3));
  assert.equal((await appIcon("GET", ana.token)).headers["content-type"], "image/jpeg");
  refused(await appIcon("PUT", gus.token, Buffer.from("<svg onload=alert(1)>")), 400, "invalid", "A server icon is a PNG, GIF, WebP or JPEG image.");
  refused(await appIcon("PUT", gus.token), 400, "invalid", "Choose an image.");
  refused(await appIcon("PUT", gus.token, tooMuch), 413, "too_large", "A server icon can be up to 256 KB.");
  // Exactly the limit is taken; without a Content-Length too.
  const most = Buffer.concat([png, Buffer.alloc(256 * 1024 - png.length, 9)]);
  const chunked = await appIcon("PUT", gus.token, most, { headers: { "Transfer-Encoding": "chunked" } });
  assert.equal(chunked.icon, iconAt(4), JSON.stringify(chunked));
  assert.deepEqual((await appIcon("GET", gus.token)).bytes, most);
  // Only the picture in use stays on disk.
  for (const end = Date.now() + 3000; kept() !== 1; await sleep(50)) assert(Date.now() < end, `${kept()} files for one icon`);

  for (const client of [ana, gus]) for (const n of [3, 4]) assert.equal(await nextIcon(client), iconAt(n));

  // Removed from the app: nothing to fetch, and everyone is told.
  const taken = await appIcon("DELETE", gus.token);
  assert.deepEqual([taken.status, JSON.parse(taken.bytes)], [200, { ok: true }]);
  for (const client of [ana, gus]) assert.equal(await nextIcon(client), null);
  refused(await appIcon("GET", gus.token), 404, "not_found", "This server has no icon.");
  for (const end = Date.now() + 3000; kept() !== 0; await sleep(50)) assert(Date.now() < end, "a removed icon stayed on disk");
  assert.equal((await appIcon("DELETE", gus.token)).ok, true);
  // Ten changes a minute for one person, refused pictures included; the panel goes on.
  let last;
  for (let n = 0; n < 10 && !last?.error; n++) last = await appIcon("DELETE", gus.token);
  assert.deepEqual([last.status, last.error, last.message], [429, "slow_down", "You're changing the server's icon too quickly."]);
  assert(last.retryAfter > 0 && last.retryAfter <= 60_000, JSON.stringify(last));
  // It counts on from the last one, so a kept copy is never taken for the new icon.
  assert.equal((await good("PUT", "/server-icon", { data: gif.toString("base64") })).icon, iconAt(5));
  assert.equal(await nextIcon(gus), iconAt(5));
  assert.deepEqual((await good("GET", "/audit")).entries.filter(e => e.action === "server.icon").map(e => `${e.actor}|${e.detail}`).reverse(),
    ["panel|set", "gus|set", "gus|set", "gus|set", "gus|removed", "panel|set"]);
  // Saving the settings form leaves it alone.
  await good("PUT", "/settings", { serverName: "Iconic" });
  assert.deepEqual((await gus.next(r => r.event === "server")).server, { ...gus.hello.server, name: "Iconic", icon: iconAt(5) });

  // The name and name colour from the app: whoever may manage the server, one or both at a time.
  assert(gus.hello.features.includes("server.update"));
  const update = (client, id, fields) => { client.send({ op: "server.update", id, ...fields }); return client.next(r => r.re === id); };
  // Everything before this is read, then dropped.
  await ana.next(r => r.event === "server" && r.server.name === "Iconic");
  ana.forget(r => r.event === "server");
  const current = { ...gus.hello.server, icon: iconAt(5) };
  const ida = await connect(23, "ida");
  assert.deepEqual(await update(ida, "no", { name: "Ida's" }), { re: "no", ok: false, error: "forbidden", message: denied });
  const both = { ...current, name: "The Den", nameColour: "#3e63dd" };
  assert.deepEqual(await update(gus, "u1", { name: " The\u202e Den\n", nameColour: "#3E63DD" }), { re: "u1", ok: true, server: both });
  for (const client of [ana, gus, ida]) assert.deepEqual(await client.next(r => r.event === "server"), { event: "server", server: both });
  assert.equal((await https("GET", "/api/info")).name, "The Den");
  // What is already set is news to nobody, and neither is what is refused.
  assert.deepEqual((await update(gus, "u2", { name: "The Den", nameColour: "#3e63DD" })).server, both);
  const [badName, badColour] = ["The server name must be 1 to 60 characters.", "The name colour must be #rrggbb, or empty for none."];
  for (const [id, fields, message] of [["u3", {}, "Give a name or a name colour to change."], ["u4", { name: "x".repeat(61) }, badName],
    ["u5", { name: null }, badName], ["u6", { name: "Half", nameColour: "red" }, badColour]]) {
    assert.deepEqual(await update(gus, id, fields), { re: id, ok: false, error: "invalid", message });
  }
  assert(await ana.quiet(r => r.event === "server", 300), "a server event for nothing");
  const form = (await good("GET", "/settings")).settings;
  assert.deepEqual([form.serverName, form.nameColour], ["The Den", "#3e63dd"]);
  assert.deepEqual((await update(gus, "u7", { nameColour: null })).server, { ...both, nameColour: null });
  assert.deepEqual((await update(gus, "u8", { name: "Iconic" })).server, { ...both, name: "Iconic", nameColour: null });
  for (const client of [ana, gus]) for (const name of ["The Den", "Iconic"]) assert.equal((await client.next(r => r.event === "server")).server.name, name);
  // Ten a minute for one person, refused ones included; the panel goes on.
  for (const id of ["u9", "u10"]) assert.equal((await update(gus, id, {})).error, "invalid");
  const slowed = await update(gus, "u11", { name: "Too soon" });
  assert.deepEqual([slowed.ok, slowed.error, slowed.message], [false, "slow_down", "You're changing the server's settings too quickly."]);
  assert(slowed.retryAfter > 0 && slowed.retryAfter <= 60_000, JSON.stringify(slowed));
  assert.equal((await good("PUT", "/settings", { serverName: "Icon\u200bic 2" })).settings.serverName, "Iconic 2");
  assert.equal((await gus.next(r => r.event === "server")).server.name, "Iconic 2");
  assert.deepEqual((await good("GET", "/audit")).entries.filter(e => e.action === "server.update").map(e => `${e.actor}|${e.detail}`).reverse(),
    ["gus|name: The Den, name colour: #3e63dd", "gus|name colour: none", "gus|name: Iconic"]);
  ida.process.stdin.end();
  gus.process.stdin.end();

  // The AFK channel from the Settings tab: checked as channel.update checks it, and told to apps.
  const settings = (await good("GET", "/settings")).settings;
  assert.deepEqual([settings.afkChannel, settings.afkMinutes], ["", 15]);
  refused(await api("PUT", "/settings", { afkChannel: lobby }), 400, "invalid", "The default channel can't be the AFK channel; everyone lands there when they connect.");
  refused(await api("PUT", "/settings", { afkChannel: notes.id }), 400, "invalid", "Only a voice channel can be the AFK channel.");
  refused(await api("PUT", "/settings", { afkMinutes: "0" }), 400, "invalid", "The AFK timeout must be a whole number from 1 to 240.");
  refused(await api("PUT", "/settings", { afkChannel: room.id, afkMinutes: "241" }), 400, "invalid", "The AFK timeout must be a whole number from 1 to 240.");
  // The whole form, as the panel sends it.
  const chosen = await good("PUT", "/settings", { ...settings, hasServerPassword: undefined, afkChannel: room.id, afkMinutes: "20" });
  assert.deepEqual([chosen.settings.afkChannel, chosen.settings.afkMinutes], [room.id, 20]);
  const marked = await ana.next(r => r.event === "channels" && r.channels.find(c => c.id === room.id)?.isAfk);
  assert.equal(marked.channels.find(c => c.id === room.id).afkMinutes, 20);
  assert.deepEqual((await good("GET", "/channels")).channels.filter(c => c.isAfk).map(c => [c.id, c.afkMinutes]), [[room.id, 20]]);
  refused(await api("PATCH", `/channels/${room.id}`, { password: "x" }), 400, "invalid", "The AFK channel can't have a password.");
  assert.equal((await good("PUT", "/settings", { afkChannel: room.id, afkMinutes: 25 })).settings.afkMinutes, 25);
  await ana.next(r => r.event === "channels" && r.channels.find(c => c.id === room.id)?.afkMinutes === 25);
  const cleared = await good("PUT", "/settings", { afkChannel: "", afkMinutes: 25 });
  assert.deepEqual([cleared.settings.afkChannel, cleared.settings.afkMinutes], ["", 25]);
  await ana.next(r => r.event === "channels" && !r.channels.some(c => c.isAfk));

  // Pictures need the server's public address of each family, unless an interface has one. A private one doesn't count.
  const mine = Object.values(networkInterfaces()).flat().map(({ address }) => address);
  const own4 = mine.some(a => isIP(a) === 4 && !/^(0|10|127|169\.254|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(a));
  const own6 = mine.some(a => isIP(a) === 6 && /^[23]/.test(a));
  const { publicIp } = (await good("GET", "/settings")).settings;
  const needsAddress = own4 ? "" : own6 ? "IPv4" : "any";
  for (const [set, wanted] of [["198.41.0.4", ""], ["[2a00:1450::7]", own4 ? "" : "IPv4"], ["192.168.1.2", needsAddress], ["", needsAddress]]) {
    await good("PUT", "/settings", { publicIp: set });
    assert.equal((await good("GET", "/webhooks")).needsAddress, wanted, set);
  }
  // Webhooks are made in the app; the panel lists and deletes them, and turns the port they are posted to on and off.
  assert.deepEqual(await good("GET", "/webhooks"), { status: 200, webhooks: [], port: 0, problem: "", needsAddress });
  await good("POST", "/members/1/admin", { admin: true });
  const hook = await ana.ask({ op: "webhook.create", name: "GitHub", channelId: notes.id });
  assert.equal(hook.ok, true, JSON.stringify(hook));
  const told = await ana.next(r => r.event === "webhooks" && r.channels.includes(notes.id));
  assert.equal(told.integrationsPort, 0);
  assert.deepEqual((await good("GET", "/webhooks")).webhooks, [hook.webhook]);
  const outside = await freePort();
  refused(await api("PUT", "/settings", { integrationsPort: clientPort }), 400, "invalid", "The webhook port can't be the same as the app port.");
  assert.equal((await good("PUT", "/settings", { integrationsPort: outside })).restartNeeded, false);
  await ana.next(r => r.event === "webhooks" && r.integrationsPort === outside);
  assert.equal((await good("GET", "/webhooks")).port, outside);
  assert.equal((await good("PUT", "/settings", { integrationsPort: 0 })).settings.integrationsPort, 0);
  await ana.next(r => r.event === "webhooks" && r.integrationsPort === 0);
  // Pictures in posts are on until turned off.
  assert.equal((await good("GET", "/settings")).settings.webhookPictures, true);
  const plain = await good("PUT", "/settings", { webhookPictures: false });
  assert.deepEqual([plain.settings.webhookPictures, plain.restartNeeded], [false, false]);
  refused(await api("PUT", "/settings", { webhookPictures: "maybe" }), 400, "invalid", "webhookPictures is on or off.");
  assert.equal((await good("GET", "/webhooks")).needsAddress, "");
  await good("PUT", "/settings", { webhookPictures: true, publicIp });
  // A port something else has is a problem the panel shows.
  const holder = createServer().listen(0, "0.0.0.0");
  await once(holder, "listening");
  await good("PUT", "/settings", { integrationsPort: holder.address().port });
  for (const end = Date.now() + 5000; !(await good("GET", "/webhooks")).problem; await sleep(50)) assert(Date.now() < end, "the panel never said the port is taken");
  const { warnings } = await good("GET", "/overview");
  assert(warnings.some(w => w.startsWith(`The webhook port ${holder.address().port} could not be opened: `)), warnings);
  holder.close();
  await good("PUT", "/settings", { integrationsPort: 0 });
  await good("DELETE", `/webhooks/${hook.webhook.id}`);
  await ana.next(r => r.event === "webhooks" && !r.channels.includes(notes.id));
  refused(await api("DELETE", `/webhooks/${hook.webhook.id}`), 404, "not_found", "That webhook no longer exists.");
  refused(await api("DELETE", "/webhooks/x"), 404, "not_found", "Not found.");
  refused(await api("POST", "/webhooks", { name: "x", channelId: notes.id }), 404, "not_found", "Not found.");
  assert.deepEqual((await good("GET", "/webhooks")).webhooks, []);
  // Bots are made in the app too. The panel lists them, gives them roles and deletes them.
  assert.deepEqual(await good("GET", "/bots"), { status: 200, bots: [] });
  const { bot, token } = await ana.ask({ op: "bot.create", name: "Helper" });
  assert.match(token, /^[\w-]{43}$/);
  assert.deepEqual((await good("GET", "/bots")).bots, [bot]);
  const helper = async () => (await good("GET", "/members")).members.find(m => m.id === bot.id);
  assert.deepEqual([(await helper()).username, (await helper()).kind], ["Helper", "bot"]);
  assert((await good("GET", "/members")).members.every(m => m.id === bot.id || !("kind" in m)));
  await good("POST", `/members/${bot.id}/roles`, { roleIds: ["admin"] });
  assert.equal((await helper()).admin, true);
  for (const [action, body] of [["mute", { muted: true }], ["kick", {}], ["ban", {}]]) {
    refused(await api("POST", `/members/${bot.id}/${action}`, body), 400, "invalid", "That is a bot, not a person. Whoever manages the server can delete it.");
  }
  refused(await api("POST", "/bots", { name: "x" }), 404, "not_found", "Not found.");
  refused(await api("DELETE", "/bots/x"), 404, "not_found", "Not found.");
  // A device of its can be removed there; nobody else's.
  const lost = "A".repeat(ana.deviceId.length);
  const add = new DatabaseSync(join(data, "voice.db"));
  add.prepare("INSERT INTO devices (device_id,user_id,bundle,created_at,last_seen) VALUES (?,?,'{}',1,2)").run(lost, bot.id);
  add.close();
  assert.deepEqual((await good("GET", "/bots")).bots[0].devices, [{ id: lost, createdAt: 1, lastSeen: 2, connected: false }]);
  await good("DELETE", `/bots/${bot.id}/devices/${lost}`);
  assert.deepEqual((await good("GET", "/bots")).bots[0].devices, []);
  refused(await api("DELETE", `/bots/${bot.id}/devices/${ana.deviceId}`), 400, "invalid", "Only a bot's device is removed here.");
  await good("DELETE", `/bots/${bot.id}`);
  await ana.next(r => r.event === "member.forgotten" && r.userId === bot.id);
  refused(await api("DELETE", `/bots/${bot.id}`), 404, "not_found", "That bot no longer exists.");
  assert.deepEqual((await good("GET", "/bots")).bots, []);
  await good("POST", "/members/1/admin", { admin: false });

  // A channel deleted from the panel goes for everyone.
  await good("DELETE", `/channels/${notes.id}`);
  await ana.next(r => r.event === "channels" && !r.channels.some(c => c.id === notes.id));
  await good("DELETE", `/categories/${made.id}`);
  refused(await api("GET", "/channels/a.b/overrides"), 404, "not_found", "Not found.");

  // A device nobody has used for 90 days is removed; one connected now is not, however old its record.
  ana.forget(r => r.event === "devices");
  const direct = new DatabaseSync(join(data, "voice.db"));
  direct.exec("PRAGMA busy_timeout=5000");
  direct.prepare("INSERT INTO devices (device_id,user_id,bundle,created_at,last_seen) VALUES ('unused',1,?,1,1)").run(JSON.stringify({ deviceId: "unused" }));
  direct.prepare("UPDATE devices SET last_seen=?").run(Date.now() - 91 * 24 * 3600_000);
  direct.close();
  const left = (await ana.next(r => r.event === "devices", 15000)).devices.map(d => d.deviceId);
  assert(left.includes(ana.deviceId) && !left.includes("unused"), `after the sweep: ${left}`);
  const after = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
  assert(after.prepare("SELECT last_seen FROM devices WHERE device_id=?").get(ana.deviceId).last_seen > Date.now() - 60_000);
  assert.equal(after.prepare("SELECT count(*) AS n FROM devices WHERE device_id='unused'").get().n, 0);
  after.close();

  // Five devices of one person at once; a sixth is told why and turned away.
  const many = [];
  for (let n = 0; n < 5; n++) many.push(await connect(9, "eve"));
  const sixth = await connect(9, "eve", true);
  const why = "You can be connected from up to 5 devices at once. Disconnect one first.";
  assert.deepEqual(sixth.told, { event: "too_many_devices", max: 5, message: why });
  assert.deepEqual([sixth.reply.ok, sixth.reply.error], [false, "too_many_devices"]);
  for (const client of many) client.process.kill();
  const entries = (await good("GET", "/audit")).entries;
  const audit = entries.map(e => `${e.actor}|${e.action}`);
  for (const action of ["emoji.add", "emoji.delete", "category.image", "channel.create", "category.create", "role.create", "member.roles", "member.kick", "member.ban", "member.unban", "members.prune", "channel.delete", "channel.reorder", "member.move", "webhook.delete", "bot.delete"]) {
    assert(audit.includes(`panel|${action}`), `no audit entry for ${action}: ${audit.join(" ")}`);
  }
  // Names rather than numbers, and a channel password said to change but never shown.
  const details = entries.map(e => `${e.action}|${e.detail}`);
  for (const entry of ["member.unban|ben", "member.move|ben out of voice", "channel.update|Tactics: password set", "channel.update|Tactics: password removed",
    "channel.update|Tactics: AFK channel, AFK after 20 min", "channel.update|Tactics: AFK after 25 min", "channel.update|Tactics: no longer the AFK channel"]) {
    assert(details.includes(entry), `no audit entry ${entry}: ${details.join(" ")}`);
  }
  assert(!details.some(entry => entry.includes("tactics")), details.join(" "));

  // Voice stopped from the panel, and a restart, say which they are.
  const dan = await connect(4, "dan");
  await good("POST", "/voice", { action: "stop" });
  assert.deepEqual(await ana.next(r => r.event === "closing"), { event: "closing", reason: "Voice was stopped from the panel.", kind: "voice_off" });
  assert.equal((await dan.next(r => r.event === "closing")).kind, "voice_off");
  assert(await dan.quiet(r => r.event === "member.gone" && r.userId === 1, 300), "member.gone while voice stops");
  await good("POST", "/voice", { action: "start" });
  const fay = await connect(6, "fay");
  await good("POST", "/voice", { action: "restart" });
  assert.equal((await fay.next(r => r.event === "closing")).kind, "restart");
  const eli = await connect(5, "eli");
  const mark = log.length;
  await good("POST", "/restart", {});
  assert.deepEqual(await eli.next(r => r.event === "closing"), { event: "closing", reason: "The server is restarting.", kind: "restart" });
  for (const end = Date.now() + 15000; !log.slice(mark).some(line => line.includes("Web panel: ")); await sleep(50)) assert(Date.now() < end, log.join("\n"));
  // The icon is still there after the restart.
  const hal = await connect(22, "hal");
  assert.equal(hal.hello.server.icon, iconAt(5));
  assert.deepEqual((await appIcon("GET", hal.token, undefined, { path: iconAt(5) })).bytes, gif);
  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  console.log("The web panel managed channels, roles and people on a live server");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
