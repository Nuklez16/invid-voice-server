// The whole server with a real livekit-server: TLS, a session from a voice
// pass, live state over the WebSocket, LiveKit signalling through /rtc, and
// the web panel. Skipped when the LiveKit binary has not been fetched
// (npm run fetch:livekit).

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { Agent, fetch as request } from "undici";
import { WebSocket } from "ws";
import { App } from "../src/app.ts";
import { findBinary } from "../src/livekit.ts";
import { silenceLogs } from "../src/log.ts";
import { Store } from "../src/store.ts";
import { makeIssuer, tempDir } from "./helpers.ts";

silenceLogs(true);
type Frame = Record<string, any>;

const binary = findBinary();
const skip = existsSync(binary) ? false : "livekit-server is not in bin/ (npm run fetch:livekit)";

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
  const session = await call(`${client}/api/session`, { body: { pass: issuer.pass(serverId, user) } });
  assert.equal(session.status, 200, JSON.stringify(session.body));
  const socket = new WebSocket(`${client.replace("https", "wss")}/api/ws?token=${session.body.token}`, { rejectUnauthorized: false });
  const frames: Frame[] = [];
  const waiting: { test: (frame: Frame) => boolean; resolve: (frame: Frame) => void }[] = [];
  socket.on("message", (data) => {
    const frame = JSON.parse(String(data)) as Frame;
    frames.push(frame);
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
    socket.send(JSON.stringify({ id, ...payload }));
    return next((frame) => frame.re === id);
  };
  const hello = await next((frame) => frame.event === "hello");
  return { socket, frames, next, ask, hello, token: session.body.token as string };
}

before(async () => {
  if (skip) return;
  const [clientPort, panelPort, livekitPort, rtcTcp, rtcUdp] = await freePorts(5);
  const store = new Store(join(dataDir, "voice.db"));
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  store.setSetting("rtcTcpPort", String(rtcTcp));
  store.setSetting("rtcUdpPort", String(rtcUdp));
  // No STUN lookup in tests.
  store.setSetting("publicIp", "127.0.0.1");
  serverId = store.serverId;
  store.close();
  app = new App({ dataDir, keysSource: issuer.keysFile, livekitPort });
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
  assert.equal(info.body.protocol, 1);
  assert.equal(info.headers.get("access-control-allow-origin"), "*");
  assert.equal(app.voice.state, "running");

  const stranger = makeIssuer();
  const bad = await call(`${client}/api/session`, { body: { pass: stranger.pass(serverId, { id: 1, name: "x" }) } });
  assert.equal(bad.status, 401);
  assert.equal(bad.body.error, "bad_pass");
  assert.equal((await call(`${client}/api/session`, { body: {} })).status, 401);
  assert.equal((await call(`${client}/nope`)).status, 404);
});

test("two people connect, join a channel, reach LiveKit through /rtc and chat", { skip }, async () => {
  const ana = await connect({ id: 1, name: "ana" });
  const ben = await connect({ id: 2, name: "ben" });
  const lobby = ana.hello.channels[0];

  const joined = await ana.ask({ op: "channel.join", channelId: lobby.id });
  assert.equal(joined.ok, true, JSON.stringify(joined));
  await ben.next((frame) => frame.event === "presence" && frame.members.some((member: Frame) => member.id === 1 && member.channelId === lobby.id));

  // The media token opens LiveKit's signalling socket through the proxy.
  const signal = new WebSocket(`${client.replace("https", "wss")}/rtc?access_token=${joined.token}&protocol=16&auto_subscribe=1&sdk=js&version=2.0.0`, { rejectUnauthorized: false });
  const first = await new Promise<Buffer>((resolve, reject) => {
    signal.once("message", (data) => resolve(data as Buffer));
    signal.once("error", reject);
    signal.once("unexpected-response", (_request, response) => reject(new Error(`LiveKit answered ${response.statusCode}`)));
  });
  assert.ok(first.length > 20, "LiveKit sent its join response");
  assert.ok(first.includes(lobby.id), "for the channel's room");
  signal.close();

  // A made-up token is refused by LiveKit itself.
  const refused = await new Promise<number>((resolve) => {
    const fake = new WebSocket(`${client.replace("https", "wss")}/rtc?access_token=nope`, { rejectUnauthorized: false });
    fake.once("unexpected-response", (_request, response) => resolve(response.statusCode ?? 0));
    fake.once("open", () => resolve(101));
    fake.once("error", () => resolve(0));
  });
  assert.equal(refused, 401);

  const sent = await ben.ask({ op: "text.send", channelId: lobby.id, body: "anyone on?" });
  assert.equal(sent.ok, true);
  const heard = await ana.next((frame) => frame.event === "message");
  assert.equal(heard.message.body, "anyone on?");
  assert.equal(heard.message.author.username, "ben");
  const history = await ana.ask({ op: "text.history", channelId: lobby.id });
  assert.equal(history.messages.length, 1);

  const denied = await ben.ask({ op: "channel.create", name: "Mine" });
  assert.deepEqual([denied.ok, denied.error], [false, "forbidden"]);
  ana.socket.close();
  ben.socket.close();
});

test("a channel file uploads and downloads over HTTP with a session, and the ping is measured", { skip }, async () => {
  const ana = await connect({ id: 1, name: "ana" });
  const ben = await connect({ id: 2, name: "ben" });
  const lobby = ana.hello.channels[0].id;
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

  // The WebSocket ping gives client info its ping.
  let info: Frame = {};
  for (let attempt = 0; attempt < 40 && typeof info.ping !== "number"; attempt += 1) {
    await new Promise((done) => setTimeout(done, 50));
    ({ info } = await ana.ask({ op: "member.info", userId: 2 }));
  }
  assert.equal(typeof info.ping, "number");
  assert.equal(info.username, "ben");

  assert.equal((await ana.ask({ op: "file.delete", fileId: answer.file.id })).ok, true);

  // A chat image uploads, then is served as the type its bytes proved, in ranges.
  const png = Buffer.concat([Buffer.from("89504e470d0a1a0a0000000d49484452", "hex"), Buffer.alloc(2000, 7)]);
  const sent = await request(`${client}/api/attachments?token=${ana.token}&channel=${lobby}&name=shot.png`, {
    method: "POST", body: png, headers: { "Content-Type": "image/png", "Content-Length": String(png.length) }, dispatcher: insecure,
  });
  const attachment = (await sent.json() as Frame).attachment;
  assert.equal(sent.status, 200);
  const posted = await ana.ask({ op: "text.send", channelId: lobby, body: "look", attachmentIds: [attachment.id] });
  assert.equal(posted.message.attachments[0].id, attachment.id);
  const shown = await request(`${client}/api/attachments/${attachment.id}?token=${ben.token}`, { dispatcher: insecure, headers: { Range: "bytes=0-7" } });
  assert.equal(shown.status, 206);
  assert.equal(shown.headers.get("content-type"), "image/png");
  assert.equal(shown.headers.get("content-range"), `bytes 0-7/${png.length}`);
  assert.match(String(shown.headers.get("content-security-policy")), /sandbox/);
  assert.ok(Buffer.from(await shown.arrayBuffer()).equals(png.subarray(0, 8)));
  const lie = await request(`${client}/api/attachments?token=${ana.token}&channel=${lobby}&name=x.png`, {
    method: "POST", body: Buffer.from("<svg onload=alert(1)>"), headers: { "Content-Type": "image/png" }, dispatcher: insecure,
  });
  assert.equal(lie.status, 400);
  await lie.arrayBuffer();
  ana.socket.close();
  ben.socket.close();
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
  assert.equal((await call(`${panel}/api/setup`, { body: { code: "x", password: "another long one" } })).status, 409);
  assert.equal((await call(`${panel}/api/login`, { body: { password: "wrong" } })).status, 403);
  assert.equal((await call(`${panel}/api/login`, { body: { password: "a long password" } })).status, 200);

  const overview = await call(`${panel}/api/overview`, { cookie });
  assert.equal(overview.body.server.name, "Test Server");
  assert.equal(overview.body.voice.state, "running");
  assert.match(overview.body.tls.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.match(overview.body.initialKey, /^\w{5}-\w{5}-\w{5}-\w{5}$/);

  // Stopping voice reaches a connected app; text keeps working.
  const ana = await connect({ id: 1, name: "ana" });
  const stopped = await call(`${panel}/api/voice`, { body: { action: "stop" }, cookie });
  assert.equal(stopped.body.voice.state, "stopped");
  await ana.next((frame) => frame.event === "voice" && frame.voice === "stopped");
  const offline = await ana.ask({ op: "channel.join", channelId: ana.hello.channels[0].id });
  assert.equal(offline.error, "voice_offline");
  assert.equal((await ana.ask({ op: "text.send", channelId: ana.hello.channels[0].id, body: "still here" })).ok, true);
  const started = await call(`${panel}/api/voice`, { body: { action: "restart" }, cookie });
  assert.equal(started.body.voice.state, "running");
  await ana.next((frame) => frame.event === "voice" && frame.voice === "running");

  // The first-start key makes ana an admin; the panel then sees one.
  assert.equal((await ana.ask({ op: "key.redeem", key: overview.body.initialKey })).ok, true);
  const after = await call(`${panel}/api/overview`, { cookie });
  assert.equal(after.body.counts.admins, 1);
  assert.equal(after.body.initialKey, "");
  assert.equal(after.body.online[0].username, "ana");

  const made = await call(`${panel}/api/channels`, { body: { name: "Panel made" }, cookie });
  assert.equal(made.status, 200);
  await ana.next((frame) => frame.event === "channels" && frame.channels.some((channel: Frame) => channel.name === "Panel made"));
  assert.equal((await call(`${panel}/api/channels/${made.body.channel.id}`, { method: "DELETE", cookie })).status, 200);

  const saved = await call(`${panel}/api/settings`, { method: "PUT", body: { maxUsers: 10, serverPassword: "hunter22" }, cookie });
  assert.deepEqual([saved.body.restartNeeded, saved.body.settings.maxUsers, saved.body.settings.hasServerPassword], [false, 10, true]);
  assert.equal(JSON.stringify(saved.body).includes("scrypt"), false, "hashes never leave the server");
  const locked = await call(`${client}/api/session`, { body: { pass: issuer.pass(serverId, { id: 3, name: "cy" }) } });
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
