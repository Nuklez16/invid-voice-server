// Posting to a webhook from outside: the integrations port of a real server,
// over ordinary TLS, with Discord's JSON. What becomes of a post inside is in
// webhook-post.mjs; the certificate's renewal on this port is in acme.mjs.
//   node webhook-http.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { connect as tcp, createServer } from "node:net";
import { connect as tls } from "node:tls";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-webhook-http-"));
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
/** Whether anything listens there. */
const open = port => new Promise(resolve => {
  const socket = tcp(port, "127.0.0.1", () => { socket.destroy(); resolve(true); }).on("error", () => resolve(false));
});
const until = async (what, matches) => {
  for (const end = Date.now() + 15000; !(await matches()); await sleep(100)) assert(Date.now() < end, `never ${what}`);
};
try {
  const [clientPort, panelPort, hookPort] = [await freePort(), await freePort(), await freePort()];
  mkdirSync(data);
  const store = new Store(join(data, "voice.db"));
  const server = store.serverId;
  const news = store.createChannel({ name: "News", kind: "text" }).id;
  for (const [id, name] of [[1, "ana"], [2, "ben"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  store.close();
  const code = cli("setup-code");
  const log = [];
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "pipe"] });
  for (const stream of [child.stdout, child.stderr]) createInterface({ input: stream }).on("line", line => log.push(line));
  await until("started", () => log.some(line => line.includes("Web panel: ")));
  const ca = readFileSync(join(data, "tls/self-signed.crt"), "utf8");

  /** One request; the app port gets the TLS it wants, the webhook port what Node does by itself. */
  const https = (port, method, path, { headers = {}, body, from = "127.0.0.1", ...options } = {}) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, localAddress: from, path, method, ca, agent: false, servername: "localhost",
      ...(port === clientPort ? { minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" } : {}), headers, signal: AbortSignal.timeout(20000), ...options }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text, json: text.startsWith("{") ? JSON.parse(text) : null }));
    }).on("error", reject);
    req.end(body);
  });
  const json = { "Content-Type": "application/json" };
  const login = (id, name, device, from) => https(clientPort, "POST", "/api/session", { headers: json, from,
    body: JSON.stringify({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId }) });

  /** Signs in and registers a device whose text keys the peer keeps. */
  async function connect(id, name) {
    const device = makeDevice(id);
    const grant = await login(id, name, device);
    assert.equal(grant.status, 200, grant.text);
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    peers.push(process);
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { device,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          pending ??= lines.next();
          const result = await Promise.race([pending, sleep(Math.max(1, end - Date.now()), null, { ref: false })]);
          if (result) pending = undefined;
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen.filter(r => !r.datagram && !r.devices)).slice(-900)}`);
          seen.push(JSON.parse(result.value));
        }
      },
      async good(record) {
        const id = ++n;
        client.send({ id, ...record });
        const reply = await client.next(r => r.re === id);
        assert.equal(reply.ok, true, JSON.stringify([record, reply]));
        return reply;
      },
    };
    client.send({ cert: ca, port: grant.json.port, ticket: grant.json.ticket, device: device.keys, webhooks: true });
    const hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    client.webhooks = await client.next(r => r.event === "webhooks");
    return client;
  }
  const ana = await connect(1, "ana");
  const ben = await connect(2, "ben");

  // Off until it is given a port, which needs no restart, and then everyone is told.
  assert.equal(ana.webhooks.integrationsPort, 0);
  assert.equal(await open(hookPort), false);
  const made = async (name, channelId) => {
    const { webhook, token } = await ana.good({ op: "webhook.create", name, channelId });
    return { id: webhook.id, path: `/api/webhooks/${webhook.id}/${token}` };
  };
  const hook = await made("GitHub", news);
  for (const client of [ana, ben]) assert.equal((await client.next(r => r.event === "webhooks" && r.channels.includes(news))).integrationsPort, 0);
  cli("set", "integrationsPort", String(hookPort));
  await until("opened", () => open(hookPort));
  for (const client of [ana, ben]) assert.equal((await client.next(r => r.event === "webhooks")).integrationsPort, hookPort);
  assert.equal((await ana.good({ op: "webhook.list" })).integrationsPort, hookPort);
  assert(log.some(line => line.includes(`Webhooks are taken on port ${hookPort}`)));

  /** Posts, and then waits for the webhook's next window if this one is used up. */
  const post = async (path, body, options = {}) => {
    const reply = await https(hookPort, "POST", path, { headers: json, body: typeof body === "string" ? body : JSON.stringify(body), ...options });
    if (reply.headers["x-ratelimit-remaining"] === "0") await sleep(Number(reply.headers["x-ratelimit-reset-after"]) * 1000 + 50);
    return reply;
  };
  /** A post whose token was taken and whose body is still to come: the server says so (`Expect`). */
  const begun = (port, path, from = "127.0.0.1") => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, localAddress: from, path, method: "POST", ca, agent: false, servername: "localhost",
      headers: { ...json, "Transfer-Encoding": "chunked", Expect: "100-continue" }, signal: AbortSignal.timeout(20000) });
    const reply = new Promise((answered, failed) => req.on("error", failed).on("response", res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => answered({ status: res.statusCode, headers: res.headers, text, json: text.startsWith("{") ? JSON.parse(text) : null }));
    }));
    reply.then(early => reject(new Error(`answered ${early.status} at once`)), reject);
    req.on("continue", () => resolve({ finish: body => { req.end(typeof body === "string" ? body : JSON.stringify(body)); return reply; } }));
    req.flushHeaders();
  });
  /** What a connection still says before it is closed. */
  const rest = async socket => {
    const chunks = [];
    socket.on("data", chunk => chunks.push(chunk)).on("error", () => {});
    if (!socket.closed) await once(socket, "close");
    return Buffer.concat(chunks).toString();
  };
  /** How a request fails when its connection is closed before the handshake. */
  const cut = /ECONNRESET|socket hang up|disconnected|EPIPE/;
  /** A refusal's status, and that it says why as Discord does. */
  const refused = (reply, status, about) => {
    assert.equal(reply.status, status, reply.text);
    assert.match(reply.json.message, about);
    assert.equal(typeof reply.json.code, "number");
    assert.match(reply.headers["content-type"], /^application\/json/);
    for (const name of ["server", "access-control-allow-origin"]) assert.equal(reply.headers[name], undefined);
  };

  // Before anyone has given the server the channel's key, there is nothing to seal with.
  const early = await post(hook.path, { content: "too soon" });
  refused(early, 503, /key hasn't reached the server/);
  assert.equal(early.headers["retry-after"], "30");
  ana.send({ start: { id: "start", channelId: news, epoch: 1, to: [ben.device.bundle] } });
  assert.equal((await ana.next(r => r.re === "start")).created, true);
  await until("ready", async () => (await ana.good({ op: "webhook.list" })).webhooks[0].ready);

  // Discord's own format, answered as Discord does, and read by the people there.
  const embeds = [{ title: "Build 42", url: "https://ci.example/42", color: 3066993, timestamp: "2026-12-31T10:00:00+01:00", picture: "x", "10": 1, "9": 1,
    fields: [{ name: "Took", value: "3 min", inline: true }], footer: { text: "CI", icon_url: "https://ci.example/i.png", icon_picture: "x" } }];
  const quiet = await post(hook.path, { content: "Deployed \u{1f680}", username: "CI", avatar_url: "https://ci.example/a.png", tts: false, allowed_mentions: { parse: [] }, embeds });
  assert.deepEqual([quiet.status, quiet.text], [204, ""]);
  assert.deepEqual(["limit", "remaining"].map(name => quiet.headers[`x-ratelimit-${name}`]), ["5", "3"]);
  assert(Number(quiet.headers["x-ratelimit-reset-after"]) <= 2);
  const seen = [];
  for (const client of [ana, ben]) {
    const { message } = await client.next(r => r.event === "message");
    seen.push(message.id);
    assert.deepEqual([message.channelId, message.author.id, message.author.kind, message.body], [news, hook.id, "webhook", ""]);
    assert.deepEqual([message.opened.body, message.opened.webhook, message.opened.pictures], ["Deployed \u{1f680}", { name: "CI", avatar: null }, []]);
    assert.deepEqual(message.opened.embeds, [{ title: "Build 42", url: "https://ci.example/42", color: 3066993, timestamp: "2026-12-31T09:00:00.000Z",
      fields: [{ name: "Took", value: "3 min", inline: true }], footer: { text: "CI", icon_url: "https://ci.example/i.png" } }]);
  }
  assert.equal(seen[0], seen[1]);
  const waited = await post(`${hook.path}?wait=true`, { content: "second" }, { headers: { "Content-Type": "application/json; charset=utf-8" } });
  assert.equal(waited.status, 200);
  const { message } = await ana.next(r => r.event === "message");
  assert.deepEqual(waited.json, { id: String(message.id), type: 0, channel_id: news, webhook_id: String(hook.id), timestamp: new Date(message.createdAt).toISOString() });
  assert(!waited.text.includes(message.sealed.ct));
  console.log("A post in Discord's format arrives and opens");

  // curl, as the panel's guide shows it.
  if (spawnSync("curl", ["--version"]).error) console.log("curl is not here: skipped");
  else {
    writeFileSync(join(dir, "ca.pem"), ca);
    const curl = spawnSync("curl", ["--silent", "--show-error", "--cacert", join(dir, "ca.pem"), "--write-out", "%{http_code}", "--header", "Content-Type: application/json",
      "--data", JSON.stringify({ content: "from curl" }), `https://localhost:${hookPort}${hook.path}`], { encoding: "utf8", timeout: 20000 });
    assert.deepEqual([curl.stdout, curl.stderr], ["204", ""]);
    assert.equal((await ana.next(r => r.event === "message")).message.opened.body, "from curl");
    console.log("curl can post");
  }

  // Ordinary key exchanges, the hybrid one too, and nothing before TLS 1.3.
  const shakes = (port, options) => new Promise(resolve => {
    const socket = tls({ host: "127.0.0.1", port, ca, servername: "localhost", ...options }, () => { const version = socket.getProtocol(); socket.destroy(); resolve(version); })
      .on("error", () => resolve(null));
  });
  for (const ecdhCurve of ["X25519", "P-256", "X25519MLKEM768"]) assert.equal(await shakes(hookPort, { ecdhCurve }), "TLSv1.3", ecdhCurve);
  assert.equal(await shakes(hookPort, { maxVersion: "TLSv1.2" }), null);
  assert.equal(await shakes(clientPort, { ecdhCurve: "X25519" }), null);

  // Each port serves its own things only.
  refused(await https(clientPort, "POST", hook.path, { headers: json, body: "{}" }).then(r => ({ ...r, headers: { "content-type": r.headers["content-type"] }, json: { message: r.json.code, code: 0 } })), 404, /^not_found$/);
  for (const [method, path] of [["GET", "/"], ["GET", "/api/info"], ["POST", "/api/session"], ["GET", "/api/files/x"], ["POST", "/api/attachments"], ["GET", "/api/state"],
    ["POST", "/api/webhooks"], ["POST", `/api/webhooks/${hook.id}`], ["POST", `${hook.path}/github`], ["POST", `${hook.path}/`], ["OPTIONS", "/api/info"]]) {
    refused(await https(hookPort, method, path, { headers: json, body: method === "POST" ? "{}" : undefined }), 404, /Not Found/);
  }
  for (const method of ["GET", "DELETE", "PATCH", "OPTIONS", "PUT"]) {
    const reply = await https(hookPort, method, hook.path);
    refused(reply, 405, /Not Allowed/);
    assert.equal(reply.headers.allow, "POST");
  }

  // What can't be taken, and says so.
  const other = await made("Other", news);
  refused(await post(other.path, "x=1", { headers: { "Content-Type": "application/x-www-form-urlencoded" } }), 415, /application\/json/);
  refused(await post(other.path, "{}", { headers: {} }), 415, /application\/json/);
  refused(await post(other.path, "--x--", { headers: { "Content-Type": "multipart/form-data; boundary=x" } }), 400, /doesn't take files/);
  refused(await post(other.path, "{"), 400, /invalid JSON/);
  refused(await post(other.path, { username: "CI" }), 400, /empty message/);
  refused(await post(other.path, { embeds: [{ title: "x", color: 1.5 }] }), 400, /embeds\[0\]\.color/);
  refused(await post(other.path, { content: "x".repeat(2001) }), 400, /content must be 2000/);
  // Within Discord's limits, but more than one sealed message holds.
  refused(await post(other.path, { content: "\u{1f680}".repeat(2000), embeds: [{ description: "\u{1f680}".repeat(4000) }] }), 400, /12 KB/);
  const large = JSON.stringify({ content: "x", more: "x".repeat(65536) });
  refused(await post(other.path, large), 413, /64 KB/);
  refused(await post(other.path, large, { headers: { ...json, "Transfer-Encoding": "chunked" } }), 413, /64 KB/);
  refused(await post(other.path, JSON.stringify({ more: "x".repeat(900_000) })), 413, /64 KB/);
  refused(await (await begun(hookPort, other.path)).finish(JSON.stringify({ more: "x".repeat(900_000) })), 413, /64 KB/);
  refused(await post(`${other.path}?wait=true&thread_id=123`, { content: "x" }), 400, /threads.*thread_id/);
  refused(await post(other.path, { content: "x", thread_name: "y" }), 400, /threads.*thread_name/);
  refused(await post(other.path, { embeds: [{ title: "x", url: "https://good.example@evil.example" }] }), 400, /embeds\[0\]\.url/);
  assert.equal((await post(other.path, { content: "still\0 fine" })).status, 204);
  assert.equal((await ana.next(r => r.event === "message")).message.opened.body, "still fine");
  console.log("What can't be posted is refused with a reason");

  // Whoever is slow is cut off, by the times that really hold.
  const lazy = "127.0.3.1";
  const raw = () => tcp({ port: hookPort, host: "127.0.0.1", localAddress: lazy });
  const shaken = async () => { const socket = tls({ host: "127.0.0.1", port: hookPort, ca, servername: "localhost", localAddress: lazy }); await once(socket, "secureConnect"); return socket; };
  const drip = (socket, bytes) => { const timer = setInterval(() => socket.write(bytes), 400); socket.on("close", () => clearInterval(timer)); };
  const [silent, heading, sending] = [raw(), await shaken(), await shaken()];
  const began = Date.now();
  heading.write(`POST ${other.path} HTTP/1.1\r\nX-Slow: `);
  drip(heading, "x");
  sending.write(`POST ${other.path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 60000\r\n\r\n{`);
  drip(sending, " ");
  const [handshake, trickle, body] = await Promise.all([silent, heading, sending].map(async socket => ({ said: await rest(socket), took: Date.now() - began })));
  assert.equal(handshake.said, "");
  assert(!/^HTTP\/1\.1 2/.test(trickle.said), trickle.said);
  for (const { took } of [handshake, trickle]) assert(took > 4000 && took < 9000, `${took} ms`);
  assert.match(body.said, /^HTTP\/1\.1 408 [^]*took too long/);
  assert(body.took > 9500 && body.took < 16000, `${body.took} ms`);

  // One address has eight connections, whatever it does with them; another isn't kept waiting.
  const many = Array.from({ length: 8 }, raw);
  await Promise.all(many.map(socket => once(socket, "connect")));
  await assert.rejects(post(other.path, { content: "x" }, { from: lazy }), cut);
  assert.equal((await post(other.path, { content: "x" })).status, 204);
  assert(many.every(socket => !socket.closed));
  for (const socket of many) socket.destroy();
  await until("let in again", () => post(other.path, { content: "x" }, { from: lazy }).then(r => r.status === 204, () => false));
  console.log("Slow and greedy connections are cut off");

  // Five in two seconds for each webhook, and no matter for another.
  const fast = await made("Fast", news);
  const burst = await Promise.all(Array.from({ length: 6 }, (_, n) => https(hookPort, "POST", fast.path, { headers: json, body: JSON.stringify({ content: `fast ${n}` }) })));
  assert.deepEqual(burst.map(r => r.status).sort(), [204, 204, 204, 204, 204, 429]);
  const slow = burst.find(r => r.status === 429);
  assert.deepEqual(Object.keys(slow.json).sort(), ["global", "message", "retry_after"]);
  assert.deepEqual([slow.json.message, slow.json.global], ["You are being rate limited.", false]);
  assert(slow.json.retry_after > 0 && slow.json.retry_after <= 2, slow.text);
  assert.equal(slow.headers["retry-after"], String(Math.ceil(slow.json.retry_after)));
  assert.deepEqual(["limit", "remaining"].map(name => slow.headers[`x-ratelimit-${name}`]), ["5", "0"]);
  assert.equal((await post(other.path, { content: "another" })).status, 204);
  await sleep(slow.json.retry_after * 1000 + 50);
  assert.equal((await post(fast.path, { content: "again" })).status, 204);

  // An unknown id and a wrong token look the same; twenty different ones shut the address out here, and nowhere else.
  const from = "127.0.1.1";
  const guess = n => `${String(n).padStart(3, "0")}${"x".repeat(40)}`;
  const good = other.path.split("/").at(-1);
  const wrong = [`/api/webhooks/${hook.id}/${guess(0)}`, `/api/webhooks/${2 ** 52 + 400}/${guess(1)}`, `/api/webhooks/${hook.id}/${good}`, "/api/webhooks/none/x", `/api/webhooks/1/${guess(2)}`,
    // A right token, but the id not as this server writes it, or none it could have.
    ...[`+${other.id}`, `0${other.id}`, `00${other.id}`, `${2n ** 64n + BigInt(other.id)}`].map(id => `/api/webhooks/${id}/${good}`)];
  const bare = ({ status, headers, text }) => { const { date, ...others } = headers; return { status, others, text }; };
  const answers = [];
  for (const path of wrong) answers.push(await post(path, { content: "x" }, { from }));
  refused(answers[0], 401, /^Invalid Webhook Token$/);
  for (const answer of answers) assert.deepEqual(bare(answer), bare(answers[0]));
  // The same one again counts for nothing: whoever else is at that address goes on posting.
  for (let n = 0; n < 25; n++) assert.deepEqual(bare(await post(wrong[0], { content: "x" }, { from })), bare(answers[0]));
  assert.equal((await post(other.path, { content: "same address" }, { from })).status, 204);
  // A connection opened before the last one was wrong is told; later ones are closed unheard.
  const before = await begun(hookPort, other.path, from);
  // The four odd ids are one: no webhook has id 0.
  const counted = wrong.length - 3;
  for (let n = counted; n < 19; n++) assert.equal((await post(`/api/webhooks/${hook.id}/${guess(n + 10)}`, { content: "x" }, { from })).status, 401);
  const waiting = tls({ host: "127.0.0.1", port: hookPort, ca, servername: "localhost", localAddress: from });
  await once(waiting, "secureConnect");
  assert.equal((await post(`/api/webhooks/${hook.id}/${guess(99)}`, { content: "x" }, { from })).status, 401);
  await assert.rejects(post(other.path, { content: "x" }, { from }), cut);
  waiting.write(`POST ${other.path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}`);
  const told = await rest(waiting);
  assert.match(told, /^HTTP\/1\.1 429 /);
  const retry = JSON.parse(told.split("\r\n\r\n")[1]).retry_after;
  assert(retry > 500 && retry <= 600, told);
  assert.match(told, new RegExp(`\r\nretry-after: ${retry}\r\n`, "i"));
  assert.equal((await before.finish({ content: "had begun" })).status, 204);
  assert.equal((await post(other.path, { content: "from elsewhere" })).status, 204);
  assert.equal((await login(2, "ben", makeDevice(2), from)).status, 200);
  // The operator can see why, in one line for all of its connections.
  for (let n = 0; n < 3; n++) await assert.rejects(post(other.path, { content: "x" }, { from }), cut);
  await until("logged", () => log.some(line => line.includes(`${from} is shut out of the webhook port`)));
  assert.equal(log.filter(line => line.includes("is shut out of the webhook port")).length, 1);
  console.log("Limits hold, and a broken webhook locks nobody out");

  // An address that was replaced, or whose webhook is gone, is no longer good.
  const { token } = await ana.good({ op: "webhook.token", webhookId: other.id });
  refused(await post(other.path, { content: "old" }), 401, /Invalid Webhook Token/);
  assert.equal((await post(`/api/webhooks/${other.id}/${token}`, { content: "new" })).status, 204);
  await ana.good({ op: "webhook.delete", webhookId: fast.id });
  const gone = await post(fast.path, { content: "gone" });
  refused(gone, 401, /Invalid Webhook Token/);
  assert.deepEqual(bare(gone), bare(answers[0]));

  // Nothing is taken while the operator has stopped the server; the port closes when it is turned off.
  let cookie;
  const panel = async (method, path, body) => {
    const reply = await fetch(`http://127.0.0.1:${panelPort}/api${path}`, { method, headers: { ...json, ...(cookie ? { Cookie: cookie } : {}) }, body: JSON.stringify(body) });
    cookie = reply.headers.get("set-cookie")?.split(";")[0] ?? cookie;
    assert.equal(reply.status, 200, await reply.text());
  };
  await panel("POST", "/setup", { code, password: "correct horse battery" });
  const late = await begun(hookPort, hook.path);
  await panel("POST", "/voice", { action: "stop" });
  refused(await late.finish({ content: "too late" }), 503, /stopped/);
  const stopped = await post(hook.path, { content: "x" });
  refused(stopped, 503, /stopped/);
  assert.equal(stopped.headers["retry-after"], "30");
  await panel("POST", "/voice", { action: "start" });
  assert.equal((await post(hook.path, { content: "x" })).status, 204);
  const moved = await freePort(), left = await begun(hookPort, hook.path);
  await panel("PUT", "/settings", { integrationsPort: moved });
  await until("moved", async () => await open(moved) && !(await open(hookPort)));
  refused(await left.finish({ content: "too late" }), 503, /no longer takes webhooks on this port/);
  assert.equal((await post(hook.path, { content: "x" }, { port: moved })).status, 204);
  await panel("PUT", "/settings", { integrationsPort: 0 });
  await until("closed", async () => !(await open(moved)));
  // No address or token of a webhook is ever logged.
  assert(!log.some(line => line.includes("/api/webhooks") || line.includes(token)), log.join("\n"));
  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  console.log("Webhooks were posted to from outside");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
