// HTTPS bootstrap and two reliable QUIC streams against the packaged relay.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { Agent, fetch as request } from "undici";
import { spawn } from "node:child_process";
import { sign } from "node:crypto";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { App } from "../src/app.ts";
import { findBinary } from "../src/nativeRelay.ts";
import { silenceLogs } from "../src/log.ts";
import { Store } from "../src/store.ts";
import { makeSelfSigned } from "../src/tls.ts";
import { makeCommit, makeDevice, makeSealed, makeIssuer, tempDir } from "./helpers.ts";

silenceLogs(true);
type Frame = Record<string, any>;

const binary = findBinary();
const skip = existsSync(binary) ? false : "Run npm run build:relay first";

async function freePorts(count: number): Promise<number[]> {
  const servers = await Promise.all(Array.from({ length: count }, () => new Promise<ReturnType<typeof createServer>>((resolve) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => resolve(server));
  })));
  const ports = servers.map((server) => (server.address() as { port: number }).port);
  await Promise.all(servers.map((server) => new Promise((resolve) => server.close(resolve))));
  return ports;
}

const issuer = makeIssuer();
const dataDir = tempDir("data");
let app: App;
let client: string;
let panel: string;
let serverId: string;
// The certificate is self-signed; the app pins it, the test just accepts it.
const insecure = new Agent({ connect: { rejectUnauthorized: false } });

const call = async (url: string, init: { method?: string; body?: object; cookie?: string } = {}) => {
  const response = await request(url, {
    method: init.method ?? (init.body ? "POST" : "GET"),
    headers: { ...(init.body && { "Content-Type": "application/json" }), ...(init.cookie && { Cookie: init.cookie }) },
    body: init.body && JSON.stringify(init.body),
    dispatcher: insecure,
  });
  return { status: response.status, headers: response.headers, body: await response.json() as Frame };
};

/** A connected app: frames received, and `ask` for a request and its reply. */
async function connect(user: { id: number; name: string }) {
  const device = makeDevice(user.id);
  const session = await call(`${client}/api/session`, { body: { protocol: 2, deviceId: device.deviceId, pass: issuer.pass(serverId, user) } });
  assert.equal(session.status, 200, JSON.stringify(session.body));
  const peer = fileURLToPath(new URL("../native/target/debug/examples/peer" + (process.platform === "win32" ? ".exe" : ""), import.meta.url));
  const socket = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
  // The roster answers below can fire after a test has closed this peer's input.
  const send = (frame: Frame) => { if (!socket.stdin.writableEnded) socket.stdin.write(JSON.stringify(frame) + "\n"); };
  send({ cert: app.certificate.cert, port: session.body.port, ticket: session.body.ticket });
  const frames: Frame[] = [];
  const waiting: { test: (frame: Frame) => boolean; resolve: (frame: Frame) => void }[] = [];
  createInterface({ input: socket.stdout }).on("line", (data) => {
    const frame = JSON.parse(String(data)) as Frame;
    frames.push(frame);
    // Opaque fixture bytes exercise server admission and readiness ordering.
    const [scope, action] = String(frame.event).split(".");
    if (scope === "voice" || scope === "text") {
      const { channelId, generation } = frame;
      const submit = (name: string, body: Frame) => send({ id: ++counter, op: scope + "." + name, channelId, generation, ...body });
      if (action === "roster") submit("package", { package: "YQ" });
      if (action === "packages") submit("welcome", { welcome: "Yg" });
      if (action === "packages" || action === "welcome" || (action === "roster" && frame.roster.length === 1)) {
        submit("confirm", { confirmation: Buffer.alloc(32).toString("base64url") });
      }
    }
    for (const waiter of waiting.filter((entry) => entry.test(frame))) {
      waiting.splice(waiting.indexOf(waiter), 1);
      waiter.resolve(frame);
    }
  });
  const next = (check: (frame: Frame) => boolean) => new Promise<Frame>((resolve, reject) => {
    const found = frames.find(check);
    if (found) return resolve(found);
    waiting.push({ test: check, resolve });
    setTimeout(() => reject(new Error("timed out waiting for a frame")), 8000).unref();
  });
  let counter = 0;
  const ask = (payload: Frame) => {
    const id = ++counter;
    send({ id, ...payload });
    return next((frame) => frame.re === id);
  };
  const hello = await next((frame) => frame.event === "hello");
  // The app registers its encryption device on every connect.
  const challenge = Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge]));
  const proof = sign(null, challenge, device.privateKey).toString("base64url");
  assert.equal((await ask({ op: "device.register", proof, bundle: device.bundle })).ok, true);
  /** Sends a sealed message, making the channel's first text epoch if it has none. */
  const say = async (channelId: string, extra: Frame = {}) => {
    let { latest } = await ask({ op: "e2ee.keys", channelId });
    if (latest === 0) {
      const devices = (await next((frame) => frame.event === "devices" && frame.devices.some((bundle: Frame) => bundle.deviceId === device.deviceId))).devices;
      const made = await ask({ op: "e2ee.commit", commit: makeCommit(device, "text", channelId, 1, devices.map((bundle: Frame) => bundle.deviceId)) });
      assert.equal(made.ok, true, JSON.stringify(made));
      latest = 1;
    }
    const { generation } = await ask({ op: "text.prepare", channelId });
    await next((frame) => frame.event === "text.ready" && frame.generation === generation);
    const sealed = { ...makeSealed(device, latest), v: 2, generation, mls: Buffer.alloc(32).toString("base64url") };
    return ask({ op: "text.send", channelId, sealed, ...extra });
  };
  return { socket, frames, next, ask, hello, device, say, token: session.body.token as string };
}

before(async () => {
  if (skip) return;
  const [clientPort, panelPort] = await freePorts(2);
  const store = new Store(join(dataDir, "voice.db"));
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  // No STUN lookup in tests.
  store.setSetting("publicIp", "127.0.0.1");
  serverId = store.serverId;
  store.close();
  app = new App({ dataDir, keysSource: issuer.keysFile });
  await app.start();
  client = `https://127.0.0.1:${clientPort}`;
  panel = `http://127.0.0.1:${panelPort}`;
});

after(async () => {
  await app?.stop();
  await insecure.close();
});

test("the app's port describes the server and refuses a bad pass", { skip }, async () => {
  const info = await call(`${client}/api/info`);
  assert.equal(info.status, 200);
  assert.equal(info.body.serverId, serverId);
  assert.equal(info.body.protocol, 2);
  assert.deepEqual(info.body.features, ["categories", "channel.description", "channel.limit", "members.list", "category.image", "member.leave"]);
  assert.equal(info.headers.get("access-control-allow-origin"), "*");
  assert.equal(app.voice.state, "running");

  const stranger = makeIssuer();
  const bad = await call(`${client}/api/session`, { body: { protocol: 2, deviceId: makeDevice(1).deviceId, pass: stranger.pass(serverId, { id: 1, name: "x" }) } });
  assert.equal(bad.status, 401);
  assert.equal(bad.body.error, "bad_pass");
  assert.equal((await call(`${client}/api/session`, { body: { protocol: 2, deviceId: makeDevice(1).deviceId } })).status, 401);
  // A request that can't succeed is refused before the pass's single use is spent.
  const pass = issuer.pass(serverId, { id: 9, name: "late" });
  assert.equal((await call(`${client}/api/session`, { body: { pass } })).status, 409);
  assert.equal((await call(`${client}/api/session`, { body: { protocol: 2, deviceId: makeDevice(9).deviceId, pass } })).status, 200);
  assert.equal((await call(`${client}/nope`)).status, 404);
});

test("two people connect, join a channel, confirm the voice roster and chat", { skip }, async () => {
  const ana = await connect({ id: 1, name: "ana" });
  const ben = await connect({ id: 2, name: "ben" });
  const lobby = ana.hello.channels[0];

  const joined = await ana.ask({ op: "channel.join", channelId: lobby.id });
  assert.equal(joined.ok, true, JSON.stringify(joined));
  await ben.next((frame) => frame.event === "presence" && frame.members.some((member: Frame) => member.id === 1 && member.channelId === lobby.id));

  assert.equal(joined.token, undefined);
  await ana.next((frame) => frame.event === "voice.grant" && frame.epoch === 1 && frame.microphone);
  const plain = await ben.ask({ op: "text.send", channelId: lobby.id, body: "anyone on?" });
  assert.deepEqual([plain.ok, plain.error], [false, "invalid"]);
  const sent = await ben.say(lobby.id);
  assert.equal(sent.ok, true, JSON.stringify(sent));
  const heard = await ana.next((frame) => frame.event === "message");
  assert.deepEqual(heard.message.sealed, sent.message.sealed);
  assert.equal(heard.message.author.username, "ben");
  // Ana's device was a recipient of ben's first epoch.
  assert.equal((await ana.next((frame) => frame.event === "e2ee.commit")).commit.wraps[0].device, ana.device.deviceId);
  const history = await ana.ask({ op: "text.history", channelId: lobby.id });
  assert.equal(history.messages.length, 1);

  const denied = await ben.ask({ op: "channel.create", name: "Mine" });
  assert.deepEqual([denied.ok, denied.error], [false, "forbidden"]);
  // A normal close ends the session: the token opens nothing any more.
  const closed = new Promise((done) => ana.socket.once("close", done));
  ana.socket.stdin.end();
  await closed;
  await new Promise((done) => setTimeout(done, 50));
  assert.throws(() => app.hub.sessionConnection(ana.token));
  ben.socket.stdin.end();
});

/** A connection that completes QUIC but never sends a ticket. Resolves whether it got in. */
function holder(cert = app.certificate.cert) {
  const peer = fileURLToPath(new URL("../native/target/debug/examples/peer" + (process.platform === "win32" ? ".exe" : ""), import.meta.url));
  const child = spawn(peer, [], { stdio: ["pipe", "pipe", "ignore"] });
  child.stdin.write(JSON.stringify({ cert, port: (app.voice as unknown as { port: number }).port, hold: true }) + "\n");
  const held = new Promise<boolean>((resolve) => {
    createInterface({ input: child.stdout }).on("line", (line) => { if (line.includes("held")) resolve(true); });
    child.once("exit", () => resolve(false));
  });
  return { held, stop: () => { child.stdin.end(); child.kill(); } };
}

test("unauthenticated connections are limited per address and freed when they time out", { skip }, async () => {
  const holders = Array.from({ length: 16 }, () => holder());
  try {
    assert.deepEqual(await Promise.all(holders.map((h) => h.held)), Array(16).fill(true));
    const extra = holder();
    assert.equal(await extra.held, false, "a 17th pending connection from one address is refused");
    // Without a ticket the relay closes them after its handshake wait.
    await new Promise((done) => setTimeout(done, 6000));
    const later = holder();
    assert.equal(await later.held, true, "slots are freed when pending connections end");
    later.stop();
    // An authenticated client still gets in.
    const ana = await connect({ id: 31, name: "after-holders" });
    ana.socket.stdin.end();
  } finally {
    for (const h of holders) h.stop();
  }
});

test("a renewed certificate serves new connections while existing ones carry on", { skip }, async () => {
  const before = await connect({ id: 41, name: "before-renewal" });
  const next = await makeSelfSigned(["localhost"]);
  const renewals = app.voice.renewals;
  app.certificate = { ...app.certificate, ...next };
  app.voice.renew(app.certificate);
  for (let i = 0; app.voice.renewals === renewals; i++) {
    assert.ok(i < 100, "the relay applied the renewal");
    await new Promise((done) => setTimeout(done, 20));
  }
  assert.equal(app.voice.state, "running");
  const after = await connect({ id: 42, name: "after-renewal" });
  // The connection made before renewal still works.
  const lobby = before.hello.channels[0];
  assert.equal((await before.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  assert.equal((await after.ask({ op: "channel.join", channelId: lobby.id })).ok, true);
  before.socket.stdin.end();
  after.socket.stdin.end();
});

test("a channel file uploads and downloads over HTTP with a session, and the ping is measured", { skip }, async () => {
  const ana = await connect({ id: 1, name: "ana" });
  const ben = await connect({ id: 2, name: "ben" });
  const lobby = ana.hello.channels[0].id;
  assert.equal((await ana.say(lobby)).ok, true);
  const bytes = Buffer.from("round 14 onwards is the bit to watch\n".repeat(2000));
  const send = (token: string, body: Buffer, length = body.length) => request(
    `${client}/api/files?token=${token}&channel=${lobby}&name=${encodeURIComponent("tuesday demo.txt")}`,
    { method: "POST", body, headers: { "Content-Length": String(length), "Content-Type": "application/octet-stream" }, dispatcher: insecure },
  );

  const refusedUpload = await send("not-a-session", bytes);
  assert.equal(refusedUpload.status, 401);
  await refusedUpload.arrayBuffer();

  const stored = await send(ana.token, bytes);
  const answer = await stored.json() as Frame;
  assert.equal(stored.status, 200, JSON.stringify(answer));
  assert.equal(answer.file.size, bytes.length);
  await ben.next((frame) => frame.event === "files" && frame.channelId === lobby);
  const listed = await ben.ask({ op: "files.list", channelId: lobby });
  assert.equal(listed.files[0].name, "tuesday demo.txt");

  const download = await request(`${client}/api/files/${answer.file.id}?token=${ben.token}`, { dispatcher: insecure });
  assert.equal(download.status, 200);
  assert.equal(download.headers.get("content-type"), "application/octet-stream");
  assert.match(String(download.headers.get("content-disposition")), /^attachment; filename\*=UTF-8''tuesday%20demo\.txt$/);
  assert.ok(Buffer.from(await download.arrayBuffer()).equals(bytes));

  const noSession = await request(`${client}/api/files/${answer.file.id}`, { dispatcher: insecure });
  assert.equal(noSession.status, 401);
  await noSession.arrayBuffer();

  // The QUIC round trip gives client info its ping.
  let info: Frame = {};
  for (let attempt = 0; attempt < 40 && typeof info.ping !== "number"; attempt += 1) {
    await new Promise((done) => setTimeout(done, 50));
    ({ info } = await ana.ask({ op: "member.info", userId: 2 }));
  }
  assert.equal(typeof info.ping, "number");
  assert.equal(info.username, "ben");

  assert.equal((await ana.ask({ op: "file.delete", fileId: answer.file.id })).ok, true);

  // A sealed file: the session in an Authorization header, the record in X-Invid-Meta.
  const meta = makeSealed(ana.device, 1, 200);
  const sealedFile = await request(`${client}/api/files?channel=${lobby}`, {
    method: "POST", body: bytes,
    headers: { Authorization: `Bearer ${ana.token}`, "Content-Type": "application/octet-stream", "X-Invid-Meta": Buffer.from(JSON.stringify(meta)).toString("base64url") },
    dispatcher: insecure,
  });
  const sealedStored = (await sealedFile.json() as Frame).file;
  assert.equal(sealedFile.status, 200, JSON.stringify(sealedStored));
  assert.deepEqual([sealedStored.name, sealedStored.meta], ["file", meta]);
  const bearer = await request(`${client}/api/files/${sealedStored.id}`, { dispatcher: insecure, headers: { Authorization: `Bearer ${ben.token}` } });
  assert.equal(bearer.status, 200);
  assert.ok(Buffer.from(await bearer.arrayBuffer()).equals(bytes));
  const huge = await request(`${client}/api/files?channel=${lobby}`, {
    method: "POST", body: bytes, headers: { Authorization: `Bearer ${ana.token}`, "X-Invid-Meta": "A".repeat(5000) }, dispatcher: insecure,
  });
  assert.equal(huge.status, 400);
  await huge.arrayBuffer();

  // A chat attachment is ciphertext: uploaded as octet-stream with its kind, served only as a download.
  const blob = Buffer.alloc(2000, 7);
  const sent = await request(`${client}/api/attachments?channel=${lobby}&kind=image`, {
    method: "POST", body: blob, headers: { Authorization: `Bearer ${ana.token}`, "Content-Type": "application/octet-stream", "Content-Length": String(blob.length) }, dispatcher: insecure,
  });
  const attachment = (await sent.json() as Frame).attachment;
  assert.equal(sent.status, 200, JSON.stringify(attachment));
  assert.equal(attachment.kind, "image");
  const posted = await ana.say(lobby, { attachmentIds: [attachment.id] });
  assert.equal(posted.message.attachments[0].id, attachment.id);
  const shown = await request(`${client}/api/attachments/${attachment.id}`, { dispatcher: insecure, headers: { Authorization: `Bearer ${ben.token}`, Range: "bytes=0-7" } });
  assert.equal(shown.status, 206);
  assert.equal(shown.headers.get("content-type"), "application/octet-stream");
  assert.match(String(shown.headers.get("content-disposition")), /^attachment;/);
  assert.equal(shown.headers.get("x-content-type-options"), "nosniff");
  assert.equal(shown.headers.get("cache-control"), "no-store");
  assert.equal(shown.headers.get("content-range"), `bytes 0-7/${blob.length}`);
  assert.match(String(shown.headers.get("content-security-policy")), /sandbox/);
  assert.ok(Buffer.from(await shown.arrayBuffer()).equals(blob.subarray(0, 8)));
  // A readable upload (an old app) is refused, as is a missing kind.
  const plain = await request(`${client}/api/attachments?token=${ana.token}&channel=${lobby}&kind=image`, {
    method: "POST", body: Buffer.from("89504e47", "hex"), headers: { "Content-Type": "image/png" }, dispatcher: insecure,
  });
  assert.equal(plain.status, 415);
  await plain.arrayBuffer();
  const noKind = await request(`${client}/api/attachments?token=${ana.token}&channel=${lobby}`, {
    method: "POST", body: blob, headers: { "Content-Type": "application/octet-stream" }, dispatcher: insecure,
  });
  assert.equal(noKind.status, 400);
  await noKind.arrayBuffer();
  ana.socket.stdin.end();
  ben.socket.stdin.end();
});

test("the relay outlives malformed commands and lone surrogates, and a burst of requests is slowed, not dropped", { skip }, async () => {
  const ana = await connect({ id: 1, name: "ana" });
  const lobby = ana.hello.channels[0].id;
  // A long name cut across an emoji used to leave half of it, which the relay refused, taking everyone down.
  const name = "a".repeat(117) + "😀😀😀" + ".txt";
  const upload = await request(`${client}/api/files?token=${ana.token}&channel=${lobby}&name=${encodeURIComponent(name)}`, {
    method: "POST", body: "x", headers: { "Content-Length": "1", "Content-Type": "application/octet-stream" }, dispatcher: insecure,
  });
  assert.equal(upload.status, 200, await upload.text());
  const listed = await ana.ask({ op: "files.list", channelId: lobby });
  assert.equal(listed.files[0].name, "a".repeat(116) + ".txt");
  assert.equal(listed.files[0].name.isWellFormed(), true);

  // Lines the relay can't use are logged and skipped; sessions carry on.
  const relay = (app.voice as unknown as { child: { stdin: NodeJS.WritableStream } }).child;
  relay.stdin.write("not json\n");
  relay.stdin.write(`{"op":"deliver","session":"x","text":false,"record":{"bad":"\\ud83d"}}\n`);
  relay.stdin.write(`{"op":"issue","ticket":"short","grant":{}}\n`);
  assert.equal((await ana.ask({ op: "e2ee.keys", channelId: lobby })).ok, true);
  assert.equal(app.voice.state, "running");

  const replies = await Promise.all(Array.from({ length: 100 }, () => ana.ask({ op: "e2ee.keys", channelId: lobby })));
  assert.ok(replies.some((reply) => reply.error === "busy"), "some requests are refused as busy");
  assert.ok(replies.some((reply) => reply.ok === true));
  await new Promise((resolve) => setTimeout(resolve, 1500));
  assert.equal((await ana.ask({ op: "e2ee.keys", channelId: lobby })).ok, true, "the connection survives");
  ana.socket.stdin.end();
});


test("the panel needs the setup code, then starts and stops voice and manages the server", { skip }, async () => {
  assert.deepEqual((await call(`${panel}/api/state`)).body, { setup: true, signedIn: false, version: (await call(`${client}/api/info`)).body.version });
  assert.equal((await call(`${panel}/api/overview`)).status, 401);
  const wrong = await call(`${panel}/api/setup`, { body: { code: "guess", password: "a long password" } });
  assert.equal(wrong.status, 403);
  const short = await call(`${panel}/api/setup`, { body: { code: app.store.secret("setupCode", () => ""), password: "short" } });
  assert.equal(short.status, 400);

  const done = await call(`${panel}/api/setup`, { body: { code: app.store.secret("setupCode", () => ""), password: "a long password", serverName: "Test Server" } });
  assert.equal(done.status, 200, JSON.stringify(done.body));
  const cookie = String(done.headers.get("set-cookie")).split(";")[0];
  // Neither the setup code nor the first privilege key stays in the database; the panel password is a costly hash.
  assert.equal(app.store.peekSecret("setupCode"), undefined);
  assert.equal(app.store.peekSecret("initialPrivilegeKey"), undefined);
  assert.match(app.store.setting("panelPassword"), /^scrypt\$N=131072,r=8,p=1\$/);
  assert.equal((await call(`${panel}/api/setup`, { body: { code: "x", password: "another long one" } })).status, 409);
  assert.equal((await call(`${panel}/api/login`, { body: { password: "wrong" } })).status, 403);
  assert.equal((await call(`${panel}/api/login`, { body: { password: "a long password" } })).status, 200);

  const overview = await call(`${panel}/api/overview`, { cookie });
  assert.equal(overview.body.server.name, "Test Server");
  assert.equal(overview.body.voice.state, "running");
  assert.match(overview.body.tls.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.match(overview.body.initialKey, /^\w{5}-\w{5}-\w{5}-\w{5}$/);
  assert.deepEqual(overview.body.warnings, []);

  // Stopping voice reaches a connected app; text keeps working.
  const ana = await connect({ id: 1, name: "ana" });
  const stopped = await call(`${panel}/api/voice`, { body: { action: "stop" }, cookie });
  assert.equal(stopped.body.voice.state, "stopped");
  await ana.next((frame) => frame.event === "voice" && frame.voice === "stopped");
  const offline = await ana.ask({ op: "channel.join", channelId: ana.hello.channels[0].id });
  assert.equal(offline.error, "voice_offline");
  assert.equal((await ana.say(ana.hello.channels[0].id)).ok, true);
  const started = await call(`${panel}/api/voice`, { body: { action: "restart" }, cookie });
  assert.equal(started.body.voice.state, "running");
  await ana.next((frame) => frame.event === "voice" && frame.voice === "running");

  // The first-start key makes ana an admin; the panel then sees one.
  assert.equal((await ana.ask({ op: "key.redeem", key: overview.body.initialKey })).ok, true);
  const after = await call(`${panel}/api/overview`, { cookie });
  assert.equal(after.body.counts.admins, 1);
  assert.equal(after.body.initialKey, "");
  assert.equal(after.body.online[0].username, "ana");

  // Removing inactive members: counted first, refused cross-site and signed out, then done.
  app.store.touchMember(901, "long-gone", null);
  const longAgo = Date.now() - 200 * 24 * 60 * 60 * 1000;
  (app.store as unknown as { db: { exec(sql: string): void } }).db.exec(`UPDATE members SET left_at = ${longAgo}, last_seen = ${longAgo} WHERE id = 901`);
  assert.deepEqual((await call(`${panel}/api/members/inactive/90`, { cookie })).body, { count: 1 });
  assert.equal((await call(`${panel}/api/members/inactive/3`, { cookie })).status, 400);
  assert.equal((await call(`${panel}/api/members/inactive/90`)).status, 401);
  assert.equal((await call(`${panel}/api/members/prune`, { body: { days: 90 } })).status, 401);
  const crossSite = await request(`${panel}/api/members/prune`, {
    method: "POST", body: JSON.stringify({ days: 90 }),
    headers: { "Content-Type": "application/json", Cookie: cookie, Origin: "https://elsewhere.example" },
  });
  assert.equal(crossSite.status, 403);
  await crossSite.text();
  const pruned = await call(`${panel}/api/members/prune`, { body: { days: 90 }, cookie });
  assert.deepEqual(pruned.body, { ok: true, removed: 1 });
  const people = (await call(`${panel}/api/members`, { cookie })).body.members as Frame[];
  assert.ok(!people.some((person) => person.id === 901), "removed people leave the panel's list");
  assert.ok(people.some((person) => person.id === 1), "ana, connected, stays");

  const made = await call(`${panel}/api/channels`, { body: { name: "Panel made" }, cookie });
  assert.equal(made.status, 200);
  await ana.next((frame) => frame.event === "channels" && frame.channels.some((channel: Frame) => channel.name === "Panel made"));
  const category = await call(`${panel}/api/categories`, { body: { name: "Games", icon: "sports_esports" }, cookie });
  assert.equal(category.status, 200);
  await ana.next((frame) => frame.event === "categories" && frame.categories[0]?.name === "Games");
  assert.equal((await call(`${panel}/api/categories`, { body: { name: "Odd", icon: "nope" }, cookie })).status, 400);
  const placed = await call(`${panel}/api/channels/${made.body.channel.id}`, { method: "PATCH", body: { categoryId: category.body.category.id, description: "Hi\nthere", userLimit: 3 }, cookie });
  assert.deepEqual([placed.body.channel.categoryId, placed.body.channel.description, placed.body.channel.userLimit], [category.body.category.id, "Hi\nthere", 3]);
  // A category icon: uploaded in the panel, served to the app with a session at the path it is given.
  const png = Buffer.from("89504e470d0a1a0a0000000d49484452", "hex");
  const iconPath = `${panel}/api/categories/${category.body.category.id}/image`;
  assert.equal((await call(iconPath, { method: "PUT", body: { data: "PHN2Zz4=" }, cookie })).status, 400, "an SVG is refused");
  const withIcon = await call(iconPath, { method: "PUT", body: { data: png.toString("base64") }, cookie });
  const image = withIcon.body.category.image as string;
  assert.equal(image, `/api/category-icons/${category.body.category.id}?v=1`);
  await ana.next((frame) => frame.event === "categories" && frame.categories[0]?.image === image);
  const icon = await request(`${client}${image}`, { dispatcher: insecure, headers: { Authorization: `Bearer ${ana.token}` } });
  assert.equal(icon.status, 200);
  assert.equal(icon.headers.get("content-type"), "image/png");
  assert.equal(icon.headers.get("x-content-type-options"), "nosniff");
  assert.match(String(icon.headers.get("content-security-policy")), /sandbox/);
  assert.ok(Buffer.from(await icon.arrayBuffer()).equals(png));
  const signedOut = await request(`${client}${image}`, { dispatcher: insecure });
  assert.equal(signedOut.status, 401);
  await signedOut.arrayBuffer();
  const inPanel = await request(`${panel}${image}`, { headers: { Cookie: cookie } });
  assert.deepEqual([inPanel.status, inPanel.headers.get("content-type"), inPanel.headers.get("x-content-type-options")], [200, "image/png", "nosniff"]);
  await inPanel.arrayBuffer();
  const noCookie = await request(`${panel}${image}`);
  assert.equal(noCookie.status, 401);
  await noCookie.arrayBuffer();
  assert.equal((await call(iconPath, { method: "DELETE", cookie })).body.category.image, null);
  const gone = await request(`${client}${image}`, { dispatcher: insecure, headers: { Authorization: `Bearer ${ana.token}` } });
  assert.equal(gone.status, 404);
  await gone.arrayBuffer();
  assert.equal((await call(`${panel}/api/categories/${category.body.category.id}`, { method: "PATCH", body: { name: "Gaming" }, cookie })).body.category.name, "Gaming");
  assert.equal((await call(`${panel}/api/categories/${category.body.category.id}`, { method: "DELETE", cookie })).status, 200);
  assert.deepEqual((await call(`${panel}/api/categories`, { cookie })).body.categories, []);
  assert.equal((await call(`${panel}/api/channels/${made.body.channel.id}`, { method: "DELETE", cookie })).status, 200);

  const saved = await call(`${panel}/api/settings`, { method: "PUT", body: { maxUsers: 10, serverPassword: "hunter22" }, cookie });
  assert.deepEqual([saved.body.restartNeeded, saved.body.settings.maxUsers, saved.body.settings.hasServerPassword], [false, 10, true]);
  const coloured = await call(`${panel}/api/settings`, { method: "PUT", body: { nameColour: "#3E63DD" }, cookie });
  assert.deepEqual([coloured.body.restartNeeded, coloured.body.settings.nameColour], [false, "#3e63dd"]);
  const badColour = await call(`${panel}/api/settings`, { method: "PUT", body: { nameColour: "red; background: url(x)" }, cookie });
  assert.equal(badColour.status, 400);
  const plain = await call(`${panel}/api/settings`, { method: "PUT", body: { nameColour: null }, cookie });
  assert.equal(plain.body.settings.nameColour, "");
  // Updates: shown, and refused here since this copy was not installed from a package.
  const updates = await call(`${panel}/api/update`, { cookie });
  assert.deepEqual([updates.body.packaged, updates.body.auto, /^\d+\.\d+\.\d+$/.test(updates.body.current)], [false, true, true]);
  assert.equal((await call(`${panel}/api/update`, { method: "POST", body: { action: "check" }, cookie })).status, 409);
  assert.equal((await call(`${panel}/api/update`, { method: "POST", body: { action: "reboot" }, cookie })).status, 400);
  const manual = await call(`${panel}/api/settings`, { method: "PUT", body: { autoUpdate: false }, cookie });
  assert.deepEqual([manual.body.restartNeeded, manual.body.settings.autoUpdate], [false, false]);
  assert.equal((await call(`${panel}/api/update`, { cookie })).body.auto, false);
  assert.equal((await call(`${panel}/api/settings`, { method: "PUT", body: { autoUpdate: "sometimes" }, cookie })).status, 400);
  assert.equal(JSON.stringify(saved.body).includes("scrypt"), false, "hashes never leave the server");
  const locked = await call(`${client}/api/session`, { body: { protocol: 2, deviceId: makeDevice(3).deviceId, pass: issuer.pass(serverId, { id: 3, name: "cy" }) } });
  assert.deepEqual([locked.status, locked.body.error], [403, "password_required"]);
  const ports = await call(`${panel}/api/settings`, { method: "PUT", body: { clientPort: 70000 }, cookie });
  assert.equal(ports.status, 400);

  // Another site cannot drive the panel with the operator's cookie.
  const cross = await request(`${panel}/api/voice`, { method: "POST", headers: { "Content-Type": "application/json", Cookie: cookie, Origin: "https://evil.example" }, body: "{\"action\":\"stop\"}" });
  assert.equal(cross.status, 403);

  const kicked = await call(`${panel}/api/members/1/kick`, { body: { reason: "test over" }, cookie });
  assert.equal(kicked.status, 200);
  assert.equal((await ana.next((frame) => frame.event === "kicked")).reason, "test over");
  assert.ok((await call(`${panel}/api/audit`, { cookie })).body.entries.some((entry: Frame) => entry.action === "member.kick"));
});
