// Hostile and malformed input against the installed native server: every
// operation with fields of the wrong type, sizes and nesting, broken frames,
// and broken HTTP requests. The server must answer or close the one session,
// never crash, keep serving everyone else, and not grow without bound.
//   node hostile.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-hostile-"));
const data = join(dir, "data");
const issuer = makeIssuer();
const peers = new Set();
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
const alive = () => child.exitCode === null && child.signalCode === null;
const rss = () => Number(readFileSync(`/proc/${child.pid}/status`, "utf8").match(/VmRSS:\s+(\d+)/)[1]);

try {
  const [clientPort, panelPort] = [await freePort(), await freePort()];
  cli("set", "clientPort", String(clientPort));
  cli("set", "panelPort", String(panelPort));
  const log = [];
  child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "pipe"] });
  createInterface({ input: child.stdout }).on("line", line => log.push(line));
  createInterface({ input: child.stderr }).on("line", line => log.push(line));
  for (const end = Date.now() + 15000; !log.some(line => line.includes("Web panel: ")); await sleep(50)) assert(Date.now() < end, log.join("\n"));
  const cert = readFileSync(join(data, "tls/self-signed.crt"), "utf8");
  const https = (method, path, body, headers = { "Content-Type": "application/json" }) => new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port: clientPort, path, method, ca: cert, agent: false, servername: "localhost",
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers, signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, text }));
    }).on("error", error => resolve({ status: 0, text: String(error) }));
    req.end(body);
  });
  const info = JSON.parse((await https("GET", "/api/info")).text);

  /** A registered client; `closed` turns true when the server ends its session. */
  // One device per person, so a reconnection replaces the session it follows.
  const devices = new Map();
  async function connect(id, name) {
    if (!devices.has(id)) devices.set(id, makeDevice(id));
    const device = devices.get(id);
    const grant = JSON.parse((await https("POST", "/api/session", JSON.stringify({ pass: issuer.pass(info.serverId, { id, name }), protocol: 2, deviceId: device.deviceId }))).text);
    assert(grant.ticket, JSON.stringify(grant));
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "ignore"] });
    peers.add(process);
    const client = { process, closed: false, seen: [], waiters: [] };
    process.stdin.on("error", () => {});
    createInterface({ input: process.stdout }).on("line", line => {
      try { client.seen.push(JSON.parse(line)); } catch { return; }
      for (const wake of client.waiters.splice(0)) wake();
    });
    process.on("exit", () => { client.closed = true; peers.delete(process); for (const wake of client.waiters.splice(0)) wake(); });
    client.send = record => { if (!client.closed) process.stdin.write(JSON.stringify(record) + "\n"); };
    client.next = async (matches, wait = 8000) => {
      const end = Date.now() + wait;
      for (;;) {
        const at = client.seen.findIndex(matches);
        if (at >= 0) return client.seen.splice(at, 1)[0];
        if (client.closed || Date.now() >= end) return null;
        await Promise.race([new Promise(wake => client.waiters.push(wake)), sleep(end - Date.now())]);
      }
    };
    let n = 1;
    client.ask = async record => {
      const id = ++n;
      client.send({ ...record, id });
      return client.next(r => r.re === id, 4000);
    };
    client.send({ cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    assert(hello, `${name}: no hello`);
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    const listed = await client.next(r => r.event === "channels");
    assert(listed, `${name}: no channels; saw ${JSON.stringify(client.seen).slice(0, 600)} closed=${client.closed}`);
    client.channels = listed.channels;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }

  // Someone well-behaved, who must be served throughout.
  const steady = await connect(1, "steady");
  const lobby = steady.channels[0].id;
  const check = async () => {
    assert(alive(), `the server exited: ${log.slice(-5).join("\n")}`);
    const reply = await steady.ask({ op: "text.history", channelId: lobby });
    assert(reply && !steady.closed, "the well-behaved session stopped being served");
  };
  await check();
  const before = rss();

  // Every operation with fields of the wrong type, size and nesting.
  const ops = ["bans.list", "category.create", "category.delete", "category.image", "category.update", "channel.create", "channel.delete",
    "channel.description", "channel.join", "channel.leave", "channel.limit", "channel.permissions", "channel.reorder", "channel.update",
    "device.register", "device.remove", "e2ee.commit", "e2ee.keys", "file.delete", "files.list", "key.redeem", "member.admin", "member.ban",
    "member.info", "member.kick", "member.known", "member.list", "member.move", "member.mute", "member.poke", "member.refresh",
    "member.roles", "members.list", "member.timeout", "message.pin", "pins.list", "reaction.add", "read.mark", "role.create", "role.delete",
    "role.reorder", "role.update", "stats.report", "text.delete", "text.edit", "text.history", "text.send", "thread.create", "threads.list",
    "thread.update", "poll.create", "poll.vote", "poll.end", "watch.add", "watch.join", "watch.leave", "watch.play", "watch.pause", "watch.seek", "watch.skip", "watch.ended", "watch.remove", "watch.move", "watch.handover", "watch.take", "watch.stop", "share.watch", "share.keyframe", "share.report", "client.caps", "client.info", "server.icon", "server.update", "nickname.set", "invite.create", "invite.list", "invite.update", "invite.revoke", "invite.check", "invite.use", "webhook.create", "webhook.list", "webhook.update", "webhook.delete", "webhook.token", "bot.create", "bot.list", "bot.update", "bot.delete", "bot.token", "bot.check", "command.set", "voice.state", "voice.package", "voice.welcome", "voice.confirm", "voice.reject", "voice.priority", "whisper.targets", "whisper.open", "whisper.close", "no.such.op", "", "__proto__"];
  const fields = ["channelId", "userId", "id", "messageId", "threadId", "roleId", "categoryId", "deviceId", "name", "body", "sealed", "roles",
    "bundle", "commit", "epoch", "emoji", "position", "order", "permissions", "muted", "deafened", "until", "seconds", "reason", "mentions",
    "devices", "generation", "package", "welcome", "confirm", "before", "limit", "key", "enabled", "kind", "topic", "image", "share", "device",
    "attachmentIds", "previewIds", "status", "token", "hours", "maxUses", "recording", "on", "users", "whisperId", "webhookId", "botId", "hash", "version", "os", "nameColour", "command", "commands", "removeDevices"];
  // Deeper than this, the peer's own JSON reader refuses it; deeper input goes as raw bytes below.
  let deep = []; for (let i = 0; i < 100; i++) deep = [deep];
  const big = "x".repeat(200_000);
  const shapes = [null, -1, 2 ** 64, 1e308, 0.5, "", big, "\u0000\u202e", [], deep, { a: { b: { c: [1, "2", null] } } }, true, "../../etc/passwd", { __proto__: { admin: true } }];
  // member.leave takes no fields and is the sender leaving: it is not sent here.
  const harmless = new Set(["channel.leave", "stats.report", "members.list", "member.list", "files.list", "pins.list", "threads.list",
    "member.known", "member.refresh", "member.info", "voice.state", "read.mark", "text.history", "e2ee.keys", "bans.list",
    // Taking away one's own nickname, when there is none.
    "nickname.set",
    // Any short text will do for an app's version and system.
    "client.info"]);
  const accepted = new Set();
  const tables = ["channels", "categories", "roles", "member_roles", "bans", "messages", "channel_overrides", "settings", "devices", "text_epochs", "nicknames", "invites", "invite_uses", "webhooks", "bots", "members"];
  const counts = () => {
    const db = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
    try {
      return Object.fromEntries(tables.map(table => {
        try { return [table, db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n]; } catch { return [table, "absent"]; }
      }));
    } finally { db.close(); }
  };
  let client = await connect(2, "mallory");
  const kept = counts();
  let sent = 0, answered = 0, ended = 0;
  for (const op of ops) {
    for (const shape of shapes) {
      if (client.closed) { ended++; client = await connect(2, "mallory"); }
      const record = { op };
      for (const field of fields) record[field] = shape;
      const reply = await client.ask(record);
      sent++;
      if (reply) {
        answered++;
        if (reply.ok === false) assert.equal(typeof reply.error, "string");
        else {
          // Only requests that change nothing, or ignore what they are not given, may succeed.
          assert(harmless.has(op), `${op} with ${JSON.stringify(shape)?.slice(0, 40)} was accepted: ${JSON.stringify(reply).slice(0, 300)}`);
          accepted.add(op);
        }
      }
    }
    await check();
  }
  console.log(`  ${sent} malformed requests: ${answered} answered, ${ended} sessions ended; accepted only ${[...accepted].join(", ") || "none"}`);
  assert.deepEqual(counts(), kept, "malformed requests changed the server's data");

  // Someone who may change the server's name and colour, sending the same: neither changes.
  // Two people, as each may only ask ten times a minute.
  {
    const named = () => {
      const db = new DatabaseSync(join(data, "voice.db"), { readOnly: true });
      try { return db.prepare("SELECT key,value FROM settings WHERE key IN ('serverName','nameColour') ORDER BY key").all().map(r => ({ ...r })); } finally { db.close(); }
    };
    const was = named();
    for (const [id, name, bad] of [[7, "namer", shapes.map(shape => ({ name: shape })).filter(r => ![big, "../../etc/passwd"].includes(r.name))],
      [8, "painter", shapes.filter(shape => shape !== null && shape !== "").map(shape => ({ nameColour: shape }))]]) {
      const manager = await connect(id, name);
      const key = cli("privilege-key", name).split("\n").at(-1).trim();
      // The server takes a moment to read what the command line wrote.
      let redeemed;
      for (const end = Date.now() + 5000; !redeemed?.ok && Date.now() < end; await sleep(200)) redeemed = await manager.ask({ op: "key.redeem", key });
      assert.equal(redeemed?.ok, true, JSON.stringify(redeemed));
      const codes = [];
      for (const record of bad) {
        const reply = await manager.ask({ op: "server.update", ...record });
        assert.equal(reply?.ok, false, `${JSON.stringify(record).slice(0, 60)}: ${JSON.stringify(reply)}`);
        codes.push(reply.error);
      }
      assert.deepEqual(codes, bad.map((_, n) => n < 10 ? "invalid" : "slow_down"));
      manager.process.kill();
    }
    assert.deepEqual(named(), was, "hostile input renamed the server");
    assert(await steady.next(r => r.event === "server", 300) === null, "a server event for nothing");
    await check();
  }

  const hex = text => Buffer.from(text).toString("hex");
  const frame = text => { const body = Buffer.from(text); const head = Buffer.alloc(4); head.writeUInt32BE(body.length); return Buffer.concat([head, body]).toString("hex"); };

  // A well-formed request the server doesn't handle, or one on the wrong
  // stream, is answered with unknown_op and the session kept. It still
  // spends the request budget, and a record with no usable id still ends it.
  {
    const curious = await connect(4, "curious");
    const unknown = await curious.ask({ op: "no.such.op" });
    assert.equal(unknown?.ok, false, JSON.stringify(unknown));
    assert.equal(unknown.error, "unknown_op");
    assert.equal(typeof unknown.message, "string");
    curious.send({ raw: frame(JSON.stringify({ op: "member.list", id: "on-text" })), stream: "text" });
    assert.equal((await curious.next(r => r.re === "on-text"))?.error, "unknown_op");
    curious.send({ raw: frame(JSON.stringify({ op: "text.history", channelId: lobby, id: "on-control" })) });
    assert.equal((await curious.next(r => r.re === "on-control"))?.error, "unknown_op");
    assert(!curious.closed, "an unknown request closed the session");
    for (let i = 0; i < 100; i++) curious.send({ op: "no.such.op", id: `flood${i}` });
    const flood = [];
    for (let i = 0; i < 100; i++) flood.push(await curious.next(r => r.re === `flood${i}`));
    assert(flood.every(r => r && r.ok === false), "every unknown request is answered");
    assert(flood.some(r => r.error === "busy" && r.retryAfter), "unknown requests are within the request budget");
    assert(!curious.closed, "a flood of unknown requests closed the session");
    await sleep(3100); // the budget refills
    assert((await curious.ask({ op: "text.history", channelId: lobby }))?.ok, "the session is still served");
    curious.send({ op: "no.such.op", id: null });
    for (const end = Date.now() + 5000; !curious.closed && Date.now() < end;) await sleep(50);
    assert(curious.closed, "a record with no usable id kept its session");
    await check();
  }

  // Broken frames end only the session that sent them.
  const broken = [
    { name: "not JSON", raw: frame("{not json") },
    { name: "a JSON list", raw: frame("[1,2,3]") },
    { name: "a JSON string", raw: frame("\"op\"") },
    { name: "an empty frame", raw: "00000000" },
    { name: "a frame over 1 MiB", raw: "00200000" + "7b".repeat(16) },
    { name: "a length of 4 GiB", raw: "ffffffff" },
    { name: "a cut-off frame", raw: "00000100" + hex("{\"op\":"), finish: true },
    { name: "invalid UTF-8", raw: frame("{\"op\":\"text.history\",\"channelId\":\"") .slice(0, -2) + "ff22" + "7d" },
    { name: "nesting 5000 deep", raw: frame(`{"op":"text.send","channelId":${"[".repeat(5000)}${"]".repeat(5000)}}`) },
    { name: "a lone surrogate", raw: frame('{"op":"text.history","channelId":"\\ud800"}') },
    { name: "the text stream with a control op", raw: frame(JSON.stringify({ op: "member.ban", userId: 1, id: 5 })), stream: "text" },
  ];
  for (const each of broken) {
    const victim = await connect(3, "breaker");
    victim.send({ raw: each.raw, ...(each.stream ? { stream: each.stream } : {}), ...(each.finish ? { finish: true } : {}) });
    const end = Date.now() + 5000;
    while (!victim.closed && Date.now() < end) {
      const answer = await victim.ask({ op: "text.history", channelId: lobby });
      if (!answer) break;
      // A frame the server can still read past must at least not be acted on.
      if (each.stream === "text") break;
      await sleep(100);
    }
    await check();
    victim.process.kill();
  }

  // Broken HTTP requests are refused, not served.
  for (const [method, path, body, headers] of [
    ["POST", "/api/session", "{not json"],
    ["POST", "/api/session", JSON.stringify({ pass: 5, protocol: "2", deviceId: [] })],
    ["POST", "/api/session", "[".repeat(100_000) + "]".repeat(100_000)],
    ["POST", "/api/session", "x".repeat(3_000_000)],
    ["POST", "/api/session", JSON.stringify({ pass: "a.b.c", protocol: 2, deviceId: "AAAAAAAAAAAAAAAAAAAAAA" })],
    ["POST", "/api/session", "{}", { "Content-Type": "text/plain" }],
    ["GET", "/api/files/../../voice.db"],
    ["GET", "/api/attachments/%00"],
    ["PUT", "/api/info", "{}"],
    ["PUT", "/api/server-icon", "x".repeat(3_000_000)],
    ["PUT", "/api/server-icon?token=%00", "\x89PNG\r\n\x1a\n"],
    ["DELETE", "/api/server-icon"],
    ["POST", "/api/server-icon", "{}"],
    ["GET", "/api/server-icon/../../voice.db"],
    ["GET", "/" + "a".repeat(20_000)],
  ]) {
    const answer = await https(method, path, body, headers);
    assert(answer.status === 0 || (answer.status >= 400 && answer.status < 500), `${method} ${path.slice(0, 40)} answered ${answer.status}: ${answer.text.slice(0, 200)}`);
  }
  await check();

  // Many sessions opened and dropped leave nothing behind.
  for (let round = 0; round < 3; round++) {
    const batch = await Promise.all(Array.from({ length: 8 }, (_, i) => connect(100 + round * 10 + i, `crowd${i}`)));
    for (const each of batch) each.process.kill();
    await sleep(300);
  }
  await check();
  await sleep(1000);
  const grown = rss() - before;
  console.log(`  memory after the flood: ${Math.round(grown / 1024)} MB more than before`);
  assert(grown < 150 * 1024, `the server grew by ${grown} kB`);

  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  console.log("Malformed and hostile input was refused without harm to the server or anyone else");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
