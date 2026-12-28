// The service as it is installed: `invid-voice` makes its own database and
// certificate in an empty folder, serves applications, takes up changes made
// from the command line while it runs, and stops when asked.
//   node runtime.mjs <invid-voice> <peer>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { sign, X509Certificate } from "node:crypto";
import { request } from "node:https";
import { once } from "node:events";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { DatabaseSync } from "node:sqlite";
import { Store, SCHEMA } from "../../../src/store.ts";
import { makeIssuer, makeDevice } from "../../../test/helpers.ts";

const [, , program, peer] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-runtime-"));
const data = join(dir, "data");
const issuer = makeIssuer();
const peers = [];
let child;
const cli = (...args) => {
  const done = spawnSync(program, ["--data", data, ...args], { encoding: "utf8" });
  assert.ifError(done.error);
  return { status: done.status, out: done.stdout.trim(), err: done.stderr.trim() };
};
try {
  // The schema steps the Rust service embeds are the 1.0.0 server's own.
  assert.deepEqual(JSON.parse(readFileSync(new URL("../src/schema-steps.json", import.meta.url), "utf8")), SCHEMA);

  const free = createServer().listen(0, "127.0.0.1");
  await once(free, "listening");
  const port = free.address().port;
  free.close();

  // The command line makes the database on first use, with the checks the panel applies.
  assert.deepEqual(cli("set", "clientPort", String(port)), { status: 0, out: "Saved. Restart the server to apply it.", err: "" });
  assert.deepEqual(cli("set", "maxUsers", "0"), { status: 2, out: "", err: "The user limit must be between 1 and 1000." });
  assert.equal(cli("set", "colour", "red").status, 2);
  assert.match(cli("settings").out, new RegExp(`^clientPort = ${port}$`, "m"));
  assert.doesNotMatch(cli("settings").out, /scrypt|panelPassword|serverPassword/);
  const code = cli("setup-code").out;
  assert.match(code, /^[\w-]{12}$/);
  assert.equal(cli("setup-code").out, code);
  assert.equal(cli("--version").out, cli("-v").out);
  assert.equal(cli("--nope").status, 2);

  // A database made here is the database the 1.0.0 server makes.
  const shape = path => {
    const db = new DatabaseSync(path, { readOnly: true });
    const schema = db.prepare("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").all();
    const version = db.prepare("PRAGMA user_version").get().user_version;
    const channels = db.prepare("SELECT name,kind,topic,position,bitrate,screenshare,is_default,category_id,description,user_limit FROM channels ORDER BY position").all();
    const roles = db.prepare("SELECT * FROM roles ORDER BY position").all();
    db.close();
    return { schema, version, channels, roles };
  };
  new Store(join(dir, "node.db")).close();
  assert.deepEqual(shape(join(data, "voice.db")), shape(join(dir, "node.db")));

  /** Starts the service; resolves with what it logged once it is serving. */
  async function start() {
    child = spawn(program, ["--data", data, "--keys", issuer.keysFile], { stdio: ["ignore", "pipe", "inherit"] });
    const lines = createInterface({ input: child.stdout });
    const log = [];
    lines.on("line", line => log.push(line));
    const end = Date.now() + 15000;
    while (!log.some(line => line.includes("First start") || line.includes("Certificate fingerprint"))) {
      assert(Date.now() < end && child.exitCode === null, `the service did not start: ${log.join("\n")}`);
      await sleep(50);
    }
    await sleep(200);
    return log;
  }
  let log = await start();
  const cert = readFileSync(join(data, "tls/self-signed.crt"), "utf8");
  assert.equal(statSync(join(data, "tls/self-signed.key")).mode & 0o777, 0o600);
  const fingerprint = new X509Certificate(cert).fingerprint256;
  assert(log.some(line => line.endsWith(`Certificate fingerprint: ${fingerprint}`)), log.join("\n"));
  assert(log.some(line => line.endsWith(`Setup code:     ${code}`)));
  const key = log.map(line => /Privilege key: {2}(\S+)/.exec(line)?.[1]).find(Boolean);
  assert.match(key, /^(\w{5}-){3}\w{5}$/);
  assert.match(log.find(line => line.includes("[server]")), /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z INFO {2}\[server\] Invid Voice Server /);

  const https = (host, method, path, body) => new Promise((resolve, reject) => {
    const req = request({ host, port, path, method, ca: cert, agent: false, servername: "localhost",
      minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768", headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(8000) }, res => {
      let text = "";
      res.on("data", chunk => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, ...JSON.parse(text) }));
    }).on("error", reject);
    req.end(body && JSON.stringify(body));
  });
  // Both address families reach it on the one port.
  const info = await https("127.0.0.1", "GET", "/api/info");
  assert.deepEqual([info.status, info.protocol, info.name, info.passwordRequired, info.maxUsers], [200, 2, "Invid Voice Server", false, 64]);
  assert.equal((await https("::1", "GET", "/api/info")).serverId, info.serverId);

  async function connect(id, name, extra = {}) {
    const device = makeDevice(id);
    const grant = await https("127.0.0.1", "POST", "/api/session",
      { pass: issuer.pass(info.serverId, { id, name }), protocol: 2, deviceId: device.deviceId, ...extra });
    if (grant.status !== 200) return grant;
    const process = spawn(peer, [], { stdio: ["pipe", "pipe", "inherit"] });
    peers.push(process);
    const lines = createInterface({ input: process.stdout })[Symbol.asyncIterator]();
    const seen = [];
    let n = 1;
    const client = { process, seen,
      send: record => process.stdin.write(JSON.stringify(record) + "\n"),
      async next(matches, wait = 10000) {
        const end = Date.now() + wait;
        for (;;) {
          const at = seen.findIndex(matches);
          if (at >= 0) return seen.splice(at, 1)[0];
          const result = await Promise.race([lines.next(), sleep(Math.max(1, end - Date.now()), null, { ref: false })]);
          assert(result && !result.done, `${name}: nothing matched ${matches}; saw ${JSON.stringify(seen).slice(-600)}`);
          seen.push(JSON.parse(result.value));
        }
      },
      async ask(record) {
        const id = ++n;
        client.send({ id, ...record });
        return client.next(r => r.re === id);
      },
    };
    client.send({ cert, port: grant.port, ticket: grant.ticket });
    const hello = await client.next(r => r.event === "hello");
    assert.deepEqual(hello.channels, [], `${name}: hello channels before device proof`);
    assert.deepEqual(hello.members, [], `${name}: hello members before device proof`);
    assert.deepEqual(hello.devices, [], `${name}: hello devices before device proof`);
    client.hello = hello;
    const proof = sign(null, Buffer.from("invid-device-proof-v2\n" + JSON.stringify([device.deviceId, hello.challenge])), device.privateKey).toString("base64url");
    client.send({ id: 1, op: "device.register", proof, bundle: device.bundle });
    client.channels = (await client.next(r => r.event === "channels")).channels;
    assert.equal((await client.next(r => r.re === 1)).ok, true);
    return client;
  }
  // The keys came from the source the service was pointed at, not from the build.
  const ana = await connect(1, "ana");
  assert.deepEqual(ana.hello.server, { id: info.serverId, name: "Invid Voice Server", version: info.version, nameColour: null, icon: null });
  assert.deepEqual(ana.channels.map(c => c.name), ["Lobby", "Gaming"]);
  // The first privilege key makes its bearer an Admin, and is then no longer readable.
  assert.equal((await ana.ask({ op: "key.redeem", key })).ok, true);
  assert.equal((await ana.ask({ op: "key.redeem", key })).ok, false);

  // Changes from the command line reach a running service without ending sessions.
  assert.equal(cli("set", "serverName", "The Den").out, "Saved.");
  assert.equal(cli("set", "nameColour", "#AA00FF").out, "Saved.");
  const renamed = await ana.next(r => r.event === "server" && r.server.nameColour);
  assert.deepEqual(renamed.server, { id: info.serverId, name: "The Den", version: info.version, nameColour: "#aa00ff", icon: null });
  // So does the address for invite links, with the port apps connect on unless it names another.
  const place = async address => {
    assert.equal(cli("set", "publicIp", address).out, "Saved.");
    return (await ana.next(r => r.event === "server")).server;
  };
  assert(info.features.includes("server.address"));
  assert.deepEqual((await place("den.example.org")).address, { host: "den.example.org", port });
  assert.deepEqual((await place("[2001:db8::7]:9000")).address, { host: "2001:db8::7", port: 9000 });
  assert.deepEqual((await connect(1, "ana")).hello.server.address, { host: "2001:db8::7", port: 9000 });
  assert.deepEqual(await place(""), renamed.server);
  assert.equal(cli("set", "serverPassword", "open sesame").out, "Saved.");
  const spare = cli("privilege-key", "second", "admin").out;
  assert.match(spare, /^(\w{5}-){3}\w{5}$/);
  let now;
  for (let tries = 0; tries < 40 && !(now = await https("127.0.0.1", "GET", "/api/info")).passwordRequired; tries += 1) await sleep(100);
  assert.deepEqual([now.name, now.passwordRequired, now.online], ["The Den", true, 1]);
  assert.equal((await connect(2, "ben")).error ?? (await connect(2, "ben")).code, "password_required");
  const ben = await connect(2, "ben", { password: "open sesame" });
  assert.equal((await ben.ask({ op: "key.redeem", key: spare })).ok, true);
  assert.equal((await ana.ask({ op: "channel.join", channelId: ana.channels[0].id })).ok, true);

  // Asked to stop, it tells everyone and exits cleanly.
  child.kill("SIGTERM");
  const closing = await ana.next(r => r.event === "closing");
  assert.deepEqual([closing.reason, closing.kind], ["The server is shutting down.", "shutdown"]);
  assert.equal((await ben.next(r => r.event === "closing")).kind, "shutdown");
  // Everyone goes at once: nobody is told of anyone else going.
  await sleep(300);
  assert(![...ana.seen, ...ben.seen].some(r => r.event === "member.gone"), JSON.stringify(ben.seen));
  const [status] = child.exitCode === null ? await once(child, "exit") : [child.exitCode];
  assert.equal(status, 0);

  // It comes back as the same server: same certificate, same identity, and
  // the spent first key is not shown or made again.
  log = await start();
  assert(log.some(line => line.endsWith(`Certificate fingerprint: ${fingerprint}`)));
  assert(log.some(line => line.includes(`"The Den" (${info.serverId})`)));
  assert(log.some(line => line.endsWith(`Setup code:     ${code}`)) && !log.some(line => line.includes("Privilege key")));
  // Stopped while the updater is installing a new version, the server says it is updating.
  const cal = await connect(3, "cal", { password: "open sesame" });
  writeFileSync(join(data, "update-status.json"), JSON.stringify({ state: "installing", current: "1.0.0", latest: "9.0.0", target: "9.0.0", message: "", checkedAt: Date.now(), at: Date.now() }));
  child.kill("SIGINT");
  assert.deepEqual(await cal.next(r => r.event === "closing"), { event: "closing", reason: "The server is updating.", kind: "update" });
  assert.equal((await once(child, "exit"))[0], 0);
  rmSync(join(data, "update-status.json"));

  // The 1.0.0 server opens what this one wrote, and the reverse.
  const store = new Store(join(data, "voice.db"));
  assert.equal(store.serverId, info.serverId);
  assert.deepEqual(store.privilegeKeys().map(k => [k.label, Boolean(k.usedAt)]).sort(), [["First start", true], ["second admin", true]]);
  assert.equal(store.peekSecret("initialPrivilegeKey"), undefined);
  store.close();
  assert.match(cli("settings").out, /^serverName = The Den$/m);
  assert.equal(cli("reset-panel-password").out.split("\n")[1], "Restart the server, then open the panel to choose a new password.");
  assert.notEqual(cli("setup-code").out, code);
  console.log("The installed service started, served, followed command-line changes and stopped");
} finally {
  for (const process of peers) process.kill();
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
