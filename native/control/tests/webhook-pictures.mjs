// The pictures a webhook post names: fetched once by the server from a host
// here, stored encrypted, and opened again with the key in the sealed message.
// A post always goes out, with the pictures that could be had.
//   node webhook-pictures.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createDecipheriv, randomBytes, sign } from "node:crypto";
import { createServer as createHost } from "node:http";
import { request } from "node:https";
import { connect as connectTo, createServer, isIP } from "node:net";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { networkInterfaces, tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join, dirname } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";
import { ADMIN_ROLE } from "../../../src/permissions.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-webhook-pictures-"));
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
const until = async (what, matches) => {
  for (const end = Date.now() + 15000; !(await matches()); await sleep(50)) assert(Date.now() < end, `never ${what}`);
};

const starts = { png: Buffer.from("89504e470d0a1a0a", "hex"), jpeg: Buffer.from("ffd8ffe0", "hex"), gif: Buffer.from("GIF89a"), webp: Buffer.from("RIFF\x10\0\0\0WEBPVP8 ") };
const LARGEST = 2 * 1024 * 1024;
/** What the host serves: the type each path proves to be, and its bytes. */
const pictures = Object.fromEntries(Object.entries(starts).map(([kind, start]) => [`/${kind}`, Buffer.concat([start, randomBytes(3000)])]));
pictures["/largest"] = Buffer.concat([starts.png, randomBytes(LARGEST - 8)]);
/** The path of every request the host got, and its headers. */
const asked = [];
/** How many connections it got, whatever came over them. */
let reached = 0;
const host = createHost((req, res) => {
  asked.push({ path: req.url, headers: req.headers });
  const path = req.url.split("?")[0];
  // What it says of itself is never believed.
  const say = (status, headers, body) => { res.writeHead(status, { "Content-Type": "text/html", ...headers }); res.end(body); };
  if (path === "/moved") return say(302, { Location: "/png" });
  if (path === "/missing") return say(404, {}, pictures["/png"]);
  if (path === "/html") return say(200, { "Content-Type": "image/png" }, "<html><script>alert(1)</script></html>");
  if (path === "/svg") return say(200, { "Content-Type": "image/svg+xml" }, "<svg xmlns='http://www.w3.org/2000/svg'/>");
  if (path === "/oversized") return say(200, { "Content-Length": LARGEST + 1 }, Buffer.concat([starts.png, Buffer.alloc(LARGEST - 7)]));
  if (path === "/endless") {
    res.writeHead(200, { "Content-Type": "image/png" });
    res.write(starts.png);
    const more = () => { while (!res.destroyed && res.write(Buffer.alloc(65536))); };
    res.on("drain", more).on("error", () => {});
    return more();
  }
  if (path === "/silent") return;
  if (path === "/slow") {
    res.writeHead(200, {});
    res.write(starts.png);
    const timer = setInterval(() => res.write("x"), 200);
    return res.on("close", () => clearInterval(timer));
  }
  say(200, {}, pictures[path]);
}).on("connection", () => { reached++; });
try {
  host.listen(0, "127.0.0.1");
  await once(host, "listening");
  const at = `127.0.0.1:${host.address().port}`;
  const from = (path, name = at) => `http://${name}${path}`;
  mkdirSync(data);
  const [clientPort, panelPort, hookPort] = [await freePort(), await freePort(), await freePort()];
  const store = new Store(join(data, "voice.db"));
  const server = store.serverId;
  const news = store.createChannel({ name: "News", kind: "text" }).id;
  const quiet = store.createChannel({ name: "Quiet", kind: "text" }).id;
  for (const [id, name] of [[1, "ana"], [2, "ben"], [3, "cy"]]) store.touchMember(id, name, null);
  store.grantRole(1, ADMIN_ROLE, "fixture");
  const reader = store.createRole({ name: "Reader", colour: null, permissions: [], mentionable: false, hoist: false });
  store.setOverride(news, "everyone", [], ["channel.view"]);
  store.setOverride(news, reader.id, ["channel.view"], []);
  store.grantRole(2, reader.id, "fixture");
  store.setSetting("clientPort", String(clientPort));
  store.setSetting("panelPort", String(panelPort));
  // Nothing is fetched before the server knows its own address. This is a name server's, which it never asks.
  store.setSetting("publicIp", "198.41.0.4");
  store.close();
  cli("set", "integrationsPort", String(hookPort));
  const code = cli("setup-code");
  const log = [];
  // Only a debug build has a way to fetch from an address like this, and only from this one.
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, INVID_TEST_PICTURE_HOST: at, http_proxy: "http://127.0.0.1:9", HTTP_PROXY: "http://127.0.0.1:9", ALL_PROXY: "http://127.0.0.1:9" } });
  for (const stream of [child.stdout, child.stderr]) createInterface({ input: stream }).on("line", line => log.push(line));
  await until("started", () => log.some(line => line.includes(`Webhooks are taken on port ${hookPort}`)));
  const ca = readFileSync(join(data, "tls/self-signed.crt"), "utf8");
  const files = () => readdirSync(join(data, "files"));

  const https = (port, method, path, { headers = {}, body } = {}) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method, ca, agent: false, servername: "localhost",
      ...(port === clientPort ? { minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" } : {}), headers, signal: AbortSignal.timeout(20000) }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, data: Buffer.concat(chunks) }));
    }).on("error", reject);
    req.end(body);
  });
  const json = { "Content-Type": "application/json" };

  async function connect(id, name) {
    const device = makeDevice(id);
    const login = await https(clientPort, "POST", "/api/session", { headers: json,
      body: JSON.stringify({ pass: issuer.pass(server, { id, name }), protocol: 2, deviceId: device.deviceId }) });
    const grant = JSON.parse(login.data);
    assert.equal(login.status, 200, login.data);
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    peers.push(process);
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1, pending;
    const client = { device, token: grant.token,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const found = seen.findIndex(matches);
          if (found >= 0) return seen.splice(found, 1)[0];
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
    client.send({ cert: ca, port: grant.port, ticket: grant.ticket, device: device.keys, webhooks: true });
    const hello = await client.next(r => r.event === "hello");
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  const [ana, ben, cy] = [await connect(1, "ana"), await connect(2, "ben"), await connect(3, "cy")];
  const made = async name => {
    const { webhook, token } = await ana.good({ op: "webhook.create", name, channelId: news });
    return `/api/webhooks/${webhook.id}/${token}`;
  };
  let hook = await made("CI");
  await ana.next(r => r.event === "webhooks" && r.channels.includes(news));
  ana.send({ start: { id: "start", channelId: news, epoch: 1, to: [ben.device.bundle] } });
  assert.equal((await ana.next(r => r.re === "start")).created, true);
  await until("ready", async () => (await ana.good({ op: "webhook.list" })).webhooks[0].ready);

  /** Posts, and answers the message as ben gets it, how long the post took and what the host was asked for meanwhile. */
  const post = async (body, path = hook) => {
    const before = asked.length, began = Date.now();
    const reply = await https(hookPort, "POST", path, { headers: json, body: JSON.stringify({ content: "x", ...body }) });
    const took = Date.now() - began;
    assert.equal(reply.status, 204, reply.data.toString());
    if (reply.headers["x-ratelimit-remaining"] === "0") await sleep(Number(reply.headers["x-ratelimit-reset-after"]) * 1000 + 50);
    const { message } = await ben.next(r => r.event === "message");
    assert(message.opened, "ben could not open it");
    assert.deepEqual((message.pictures ?? []).map(p => p.id), message.opened.pictures.map(p => p.id));
    return { message, opened: message.opened, took, asked: asked.slice(before).map(r => r.path) };
  };
  const images = (...urls) => ({ embeds: urls.map(url => ({ title: "t", image: { url } })) });
  const fetched = (id, client = ben) => https(clientPort, "GET", `/api/attachments/${id}`, { headers: { Authorization: `Bearer ${client.token}` } });
  /** Fetches a picture as an app does and opens it with the key the message gave. */
  const open = async (message, id) => {
    const { key, iv, size } = message.opened.pictures.find(p => p.id === id);
    const listed = message.pictures.find(p => p.id === id);
    const { status, data } = await fetched(id);
    assert.deepEqual([status, data.length, listed.size], [200, size + 16, size + 16]);
    const decipher = createDecipheriv("aes-256-gcm", Buffer.from(key, "base64url"), Buffer.from(iv, "base64url"));
    decipher.setAuthTag(data.subarray(-16));
    return Buffer.concat([decipher.update(data.subarray(0, -16)), decipher.final()]);
  };

  // Every place a picture can be named, each getting its own.
  const whole = await post({ avatar_url: from("/png?a=1&b=%20"), embeds: [
    { title: "t", author: { name: "ana", icon_url: from("/webp") }, footer: { text: "f", icon_url: from("/png?icon") }, image: { url: from("/jpeg") }, thumbnail: { url: from("/gif") } },
    { image: { url: from("/jpeg") } },
  ] });
  const [first, second] = whole.opened.embeds;
  const places = [[whole.opened.webhook.avatar, "/png", "image/png"], [first.author.icon_picture, "/webp", "image/webp"], [first.footer.icon_picture, "/png", "image/png"],
    [first.image.picture, "/jpeg", "image/jpeg"], [first.thumbnail.picture, "/gif", "image/gif"], [second.image.picture, "/jpeg", "image/jpeg"]];
  for (const [id, path, type] of places) {
    assert.equal(whole.opened.pictures.find(p => p.id === id)?.type, type, path);
    assert.deepEqual(await open(whole.message, id), pictures[path]);
  }
  // The same address twice is one picture, asked for once.
  assert.equal(first.image.picture, second.image.picture);
  assert.equal(whole.opened.pictures.length, 5);
  assert.deepEqual([...whole.asked].sort(), ["/gif", "/jpeg", "/png?a=1&b=%20", "/png?icon", "/webp"]);
  for (const { headers } of asked) assert.deepEqual(headers, { host: at, connection: "close", accept: headers.accept, "user-agent": "Mozilla/5.0 (compatible; webhook picture fetcher)" });
  assert.deepEqual([whole.message.attachments, "previews" in whole.message], [[], false]);
  assert.deepEqual(whole.message.pictures[0], { id: whole.opened.webhook.avatar, kind: "image", type: "application/octet-stream", name: "attachment", size: 3024 });
  // On disk it is not what was fetched, and who can't see the channel can't have it.
  const stored = readFileSync(join(data, "files", whole.opened.webhook.avatar));
  assert(!stored.includes(pictures["/png"].subarray(0, 8)) && !stored.includes(pictures["/png"].subarray(100, 120)));
  assert.equal((await fetched(whole.opened.webhook.avatar, cy)).status, 404);
  const page = await ben.good({ op: "text.history", channelId: news });
  assert.deepEqual(page.messages.at(-1).pictures, whole.message.pictures);
  console.log("Pictures are fetched once, encrypted, and open to the bytes they were");

  // With every post, but fetched for the first only; each message has a copy of its own.
  const again = await post({ avatar_url: from("/png?a=1&b=%20") });
  assert.deepEqual(again.asked, []);
  assert.notEqual(again.opened.webhook.avatar, whole.opened.webhook.avatar);
  assert.notEqual(again.opened.pictures[0].key, whole.opened.pictures[0].key);
  await ana.good({ op: "text.delete", messageId: whole.message.id });
  const gone = await ben.next(r => r.event === "message.updated" && r.message.id === whole.message.id);
  assert.equal(gone.message.deleted, true);
  assert.equal("pictures" in gone.message, false);
  await until("deleted", () => whole.message.pictures.every(p => !existsSync(join(data, "files", p.id))));
  for (const { id } of whole.message.pictures) assert.equal((await fetched(id)).status, 404);
  assert.deepEqual(await open(again.message, again.opened.webhook.avatar), pictures["/png"]);
  assert.deepEqual(files(), [again.opened.webhook.avatar]);
  console.log("A message's pictures go with it, and with no other");

  // What is no picture is left out, and the rest is there.
  const mixed = await post(images(from("/moved"), from("/html"), from("/svg"), from("/missing"), from("/oversized"), from("/png?ok")));
  assert.deepEqual([...mixed.asked].sort(), ["/html", "/missing", "/moved", "/oversized", "/png?ok", "/svg"]);
  assert.deepEqual(mixed.opened.embeds.map(e => Boolean(e.image.picture)), [false, false, false, false, false, true]);
  assert.equal(mixed.opened.embeds[0].image.url, from("/moved"));
  const sizes = await post(images(from("/endless"), from("/largest")));
  assert.deepEqual(sizes.opened.embeds.map(e => Boolean(e.image.picture)), [false, true]);
  assert.deepEqual(await open(sizes.message, sizes.opened.embeds[1].image.picture), pictures["/largest"]);
  // What failed is not asked for again at once.
  assert.deepEqual((await post(images(from("/moved")))).asked, []);
  // Of seven, six.
  hook = await made("Many");
  const seven = await post(images(...[1, 2, 3, 4, 5, 6, 7].map(n => from(`/png?${n}`))));
  assert.deepEqual(seven.opened.embeds.map(e => Boolean(e.image.picture)), [true, true, true, true, true, true, false]);
  assert.equal(seven.asked.length, 6);

  // A host that says nothing, and one that never finishes, hold a post up for five seconds together.
  const slow = await post(images(from("/silent"), from("/slow"), from("/gif?quick")));
  assert.deepEqual(slow.opened.embeds.map(e => Boolean(e.image.picture)), [false, false, true]);
  assert(slow.took > 4500 && slow.took < 6500, `${slow.took} ms`);
  assert((await post(images(from("/silent")))).took < 1000, "a silent host holds up every post");
  console.log("Whatever a picture's host does, the post goes out in time");

  // Addresses that lead inside: refused at once and never connected to, also this host by another name.
  // With other ports it is the port that is refused, so each is also there without one. Where this machine lets the
  // test have port 80, something is there to be reached; the guard's unit tests cover the rest.
  hook = await made("Inside");
  let inner = 0;
  const web = createServer(socket => { inner++; socket.destroy(); });
  const open80 = await new Promise(resolve => web.once("error", () => resolve(false)).listen(80, "127.0.0.1", () => resolve(true)));
  if (open80) {
    const control = connectTo(80, "127.0.0.1").on("error", () => {});
    await once(control, "close");
    assert.equal(inner, 1);
  } else console.log("(Port 80 is not to be had here: nothing listens inside)");
  const port = host.address().port;
  const inside = [`http://127.0.0.1:${clientPort}/`, `http://127.0.0.1:${panelPort}/api/state`, `https://127.0.0.1:${hookPort}/`, "http://127.0.0.1/", "http://localhost/",
    `http://localhost:${port}/png`, `http://127.1:${port}/png`, `http://2130706433:${port}/png`, `http://0x7f.1:${port}/png`, `http://0177.0.0.1:${port}/png`, `http://127.0.0.1.:${port}/png`,
    `http://[::ffff:127.0.0.1]:${port}/png`, `http://[::1]:${port}/png`, "http://[::ffff:169.254.169.254]/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/", "http://192.168.0.1/",
    "http://172.16.0.1/", "http://100.64.0.1/", "http://0.0.0.0/", "http://[fd00:ec2::254]/", "http://[64:ff9b::7f00:1]/", "http://[2002:7f00:1::]/", `http://127.0.0.2:${port}/png`, `https://127.0.0.1:${port}/png`,
    "http://127.1/", "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/", "http://127.0.0.1./", "http://[::ffff:127.0.0.1]/", "http://[::1]/", "http://127.0.0.2/", "https://127.0.0.1/", "http://a.localhost/",
    "http://intranet/", "http://nas.local/", "http://router.lan/", "http://198.41.0.4/", "http://[64:ff9b::c629:4]/"];
  for (let n = 0; n < inside.length; n += 5) {
    const before = reached;
    // One that is allowed, in the same post, shows that pictures are fetched at all.
    const refused = await post(images(...inside.slice(n, n + 5), from(`/png?inside${n}`)));
    assert.deepEqual([refused.opened.pictures.length, refused.asked, reached - before], [1, [`/png?inside${n}`], 1]);
    assert(refused.opened.embeds.at(-1).image.picture);
    assert(refused.took < 1500, `${refused.took} ms`);
  }
  assert.equal(inner, open80 ? 1 : 0);
  web.close();
  console.log("Nothing inside is reached");

  // Whatever refuses a post does so before anything is fetched for it.
  hook = await made("Refused");
  const cookies = {};
  const panel = async (method, path, body) => {
    const reply = await fetch(`http://127.0.0.1:${panelPort}/api${path}`, { method, headers: { ...json, ...cookies }, body: JSON.stringify(body) });
    const cookie = reply.headers.get("set-cookie")?.split(";")[0];
    if (cookie) cookies.Cookie = cookie;
    assert.equal(reply.status, 200, await reply.text());
  };
  const unfetched = async (status, path = hook, body = {}) => {
    const before = reached;
    const reply = await https(hookPort, "POST", path, { headers: json, body: JSON.stringify({ content: "x", avatar_url: from("/png?refused"), ...body }) });
    assert.equal(reply.status, status, reply.data.toString());
    await sleep(100);
    assert.equal(reached, before, `fetched for a ${status}`);
    return reply;
  };
  const rocket = "\u{1f680}";
  await unfetched(400, hook, { content: rocket.repeat(2000), embeds: [{ description: rocket.repeat(4000) }] });
  await unfetched(400, hook, { content: "", embeds: [] });
  await unfetched(401, `${hook}x`);
  const { webhook: early, token } = await ana.good({ op: "webhook.create", name: "Early", channelId: quiet });
  await unfetched(503, `/api/webhooks/${early.id}/${token}`);
  // Eight at once, of which a webhook may post five.
  hook = await made("Many at once");
  const burst = await Promise.all(Array.from({ length: 8 }, (_, n) => https(hookPort, "POST", hook, { headers: json, body: JSON.stringify({ content: "x", avatar_url: from(`/png?burst${n}`) }) })));
  const passed = burst.map((reply, n) => reply.status === 204 ? `/png?burst${n}` : "").filter(Boolean);
  assert.deepEqual(burst.map(r => r.status).sort(), [204, 204, 204, 204, 204, 429, 429, 429]);
  assert.deepEqual(asked.map(r => r.path).filter(path => path.includes("burst")).sort(), passed.sort());
  for (let n = 0; n < 5; n++) await ben.next(r => r.event === "message");
  console.log("Nothing is fetched for a post that is refused");

  // Without room for them, or told not to, the server takes no pictures.
  hook = await made("Full");
  // Set from the command line, and followed within a second or so.
  const change = async (key, value) => { cli("set", key, String(value)); await sleep(2500); };
  const held = files().length;
  await change("filesQuotaMb", 1);
  const full = await post({ avatar_url: from("/png?full") });
  assert.deepEqual([full.opened.webhook, full.opened.pictures, full.asked], [{ name: null, avatar: null }, [], ["/png?full"]]);
  await until("cleaned up", () => files().length === held);
  await change("filesQuotaMb", 2048);
  assert.equal((await post({ avatar_url: from("/png?full") })).opened.pictures.length, 1);
  await change("webhookPictures", 0);
  const off = await post({ avatar_url: from("/png?off"), ...images(from("/png?full"), from("/gif?off")) });
  assert.deepEqual([off.opened.pictures, off.asked, off.opened.embeds[0].image], [[], [], { url: from("/png?full") }]);
  await change("webhookPictures", 1);
  assert.equal((await post({ avatar_url: from("/png?on") })).opened.pictures.length, 1);
  // What was remembered went when they were turned off.
  assert.deepEqual((await post({ avatar_url: from("/png?full") })).asked, ["/png?full"]);
  console.log("Storage limits and the setting hold");

  // A server that can't tell which address is its own fetches nothing, and says why once.
  const blind = async (why, since = 0) => {
    for (const n of [1, 2]) {
      const before = reached;
      const { opened } = await post({ avatar_url: from(`/png?blind${n}`) });
      assert.deepEqual([opened.pictures, reached], [[], before]);
    }
    assert.equal(log.slice(since).filter(line => line.includes("Pictures in webhook messages are left out") && line.includes(why)).length, 1);
  };
  await change("domain", "voice.invalid");
  await blind("could not look up its own domain");
  await change("domain", "");
  assert.equal((await post({ avatar_url: from("/png?known") })).opened.pictures.length, 1);
  const own = Object.values(networkInterfaces()).flat().map(({ address }) => address);
  const own4 = own.some(a => isIP(a) === 4 && !/^(0|10|127|169\.254|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(a));
  if (own4) console.log("(This machine has a public IPv4 address: a server that doesn't know its own is not checked)");
  else {
    // Knowing its address of one kind says nothing of the other, which its router may have. Were these asked for, they
    // would take the 5 seconds. Hosts with both kinds are in the guard's unit tests: there is no such name here.
    const own6 = own.some(a => isIP(a) === 6 && /^[23]/.test(a));
    for (const [known, url] of [["[2a00:1450::7]", "http://198.41.0.4/"], ...(own6 ? [] : [["198.41.0.4", "http://[2a00:1450::7]/"]])]) {
      await change("publicIp", known);
      hook = await made("Family");
      const family = await post(images(url, from("/png?family")));
      assert.deepEqual(family.opened.embeds.map(e => Boolean(e.image.picture)), [false, true]);
      assert(log.some(line => line.includes(`webhook ${hook.split("/")[3]} was left out`) && line.includes("no public address of its own of that kind")), log.slice(-3).join("\n"));
    }
    if (!own6) {
      await change("publicIp", "");
      await blind("no public address of this server is known");
      // A private address is no public one, and is said once more, the settings being others.
      const since = log.length;
      await change("publicIp", "192.168.1.2");
      await blind("no public address of this server is known", since);
    }
  }
  console.log("Without its own address nothing is fetched");

  // Every file is some message's.
  const db = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
  const rows = db.prepare("SELECT id FROM attachments").all().map(row => row.id);
  db.close();
  assert.deepEqual(rows.sort(), files().sort());
  // No address is in the log, but that a webhook's pictures are missing is, once each.
  assert(!log.some(line => line.includes(at)), log.join("\n"));
  const said = log.filter(line => line.includes("was left out"));
  assert(said.length >= 3 && said.length <= 6, said.join("\n"));
  // Nor is anything fetched while the operator has stopped the server, which disconnects everyone.
  await panel("POST", "/setup", { code, password: "correct horse battery" });
  const before = reached;
  // One post is under way: its body comes only after that.
  const late = request({ host: "127.0.0.1", port: hookPort, path: hook, method: "POST", ca, agent: false, servername: "localhost",
    headers: { ...json, "Transfer-Encoding": "chunked", Expect: "100-continue" }, signal: AbortSignal.timeout(20000) });
  late.flushHeaders();
  await once(late, "continue");
  await panel("POST", "/voice", { action: "stop" });
  late.end(JSON.stringify({ content: "x", avatar_url: from("/png?late") }));
  const [answer] = await once(late, "response");
  answer.resume();
  assert.deepEqual([answer.statusCode, reached], [503, before]);
  await unfetched(503);
  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  console.log("Webhook picture checks passed");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  host.closeAllConnections();
  host.close();
  for (const path of [dir, dirname(issuer.keysFile)]) rmSync(path, { recursive: true, force: true });
}
