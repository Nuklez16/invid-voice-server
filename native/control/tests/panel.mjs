// The web panel of the installed service: first-run setup, sign-in, and what
// a signed-in operator can read and change.
//   node panel.mjs <invid-voice>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout as sleep } from "node:timers/promises";
import { Store } from "../../../src/store.ts";

const [, , program] = process.argv;
const dir = mkdtempSync(join(tmpdir(), "invid-panel-"));
const data = join(dir, "data");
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
  child = spawn(program, ["--data", data, "--keys", "/nonexistent"], { stdio: ["ignore", "pipe", "inherit"] });
  createInterface({ input: child.stdout }).on("line", line => log.push(line));
  const logged = async (text, from = 0) => {
    for (const end = Date.now() + 15000; !log.slice(from).some(line => line.includes(text)); await sleep(50)) {
      assert(Date.now() < end && child.exitCode === null, `never logged "${text}":\n${log.join("\n")}`);
    }
  };
  await logged(`Web panel: http://127.0.0.1:${panelPort}`);
  // The tray icon and the installers read where it is from here.
  const published = () => JSON.parse(readFileSync(join(data, "panel.json"), "utf8"));
  assert.deepEqual(published(), { url: `http://127.0.0.1:${panelPort}`, port: panelPort });
  assert.equal(cli("panel-url"), `http://127.0.0.1:${panelPort}`);
  const firstKey = log.map(line => /Privilege key: {2}(\S+)/.exec(line)?.[1]).find(Boolean);

  let base = `http://127.0.0.1:${panelPort}`;
  let cookie = "";
  /** A request to the panel's API; keeps the session cookie it is given. */
  async function api(method, path, body, headers = {}) {
    const response = await fetch(`${base}/api${path}`, { method,
      headers: { ...(body === undefined ? {} : { "Content-Type": "application/json" }), ...(cookie ? { Cookie: cookie } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const set = response.headers.get("set-cookie");
    if (set) cookie = set.split(";")[0];
    return { status: response.status, set, cache: response.headers.get("cache-control"), ...(await response.json()) };
  }
  const refused = (reply, status, error, message) => assert.deepEqual([reply.status, reply.ok, reply.error, reply.message], [status, false, error, message], JSON.stringify(reply));

  // Before setup: only the state, the setup itself and the page are open.
  assert.deepEqual(await api("GET", "/state"), { status: 200, set: null, cache: "no-store", setup: true, signedIn: false, version: cli("--version") });
  refused(await api("GET", "/overview"), 401, "signed_out", "Sign in to the panel.");
  refused(await api("POST", "/login", { password: "anything at all" }), 403, "forbidden", "That password is wrong.");
  refused(await api("POST", "/setup", { code: "wrong", password: "correct horse battery" }), 403, "forbidden", "That setup code is wrong. It is printed in the server's log on first start.");
  refused(await api("POST", "/setup", { code }), 400, "invalid", "Choose a panel password.");
  refused(await api("POST", "/setup", { code, password: "short" }), 400, "invalid", "The panel password must be at least 10 characters.");
  refused(await api("POST", "/setup", { code, password: "correct horse battery" }, { Origin: "http://elsewhere.example" }), 403, "forbidden", "Cross-site request refused.");
  const text = await fetch(`${base}/api/setup`, { method: "POST", body: "code" });
  assert.equal(text.status, 415);
  const page = await fetch(`${base}/channels`);
  assert.deepEqual([page.status, page.headers.get("content-type"), page.headers.get("cache-control")], [200, "text/html; charset=utf-8", "no-cache"]);
  assert.match(page.headers.get("content-security-policy"), /^default-src 'self'; /);
  assert.match(await page.text(), /<div id="app">|<div id="root">|<body/);
  assert.equal((await fetch(`${base}/..%2f..%2fvoice.db`)).headers.get("content-type"), "text/html; charset=utf-8");
  assert.equal((await fetch(`${base}/`, { method: "POST" })).status, 405);

  // Setup signs the operator in, names the server and takes the codes out of the database.
  const setup = await api("POST", "/setup", { code: ` ${code} `, password: "correct horse battery", serverName: "The Den" });
  assert.equal(setup.ok, true);
  assert.match(setup.set, /^invid_voice_panel=[\w-]{43}; HttpOnly; SameSite=Strict; Path=\/; Max-Age=43200$/);
  refused(await api("POST", "/setup", { code, password: "correct horse battery" }), 409, "invalid", "This server is already set up.");
  assert.deepEqual(await api("GET", "/state").then(s => [s.setup, s.signedIn]), [false, true]);
  const overview = await api("GET", "/overview");
  assert.deepEqual(overview.server, { id: overview.server.id, name: "The Den", version: cli("--version") });
  assert.deepEqual(overview.voice, { state: "running", startedAt: overview.voice.startedAt, lastError: "", enabled: true });
  assert.deepEqual([overview.tls.mode, overview.tls.problem, overview.connect.port, overview.connect.address], ["self-signed", "", clientPort, null]);
  assert.match(overview.tls.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.deepEqual([overview.online, overview.counts, overview.warnings], [[], { members: 0, admins: 0, channels: 2, bans: 0 }, []]);
  // Webhooks and bots are rows among the members, and not people.
  const direct = new DatabaseSync(join(data, "voice.db"));
  direct.exec("INSERT INTO members (id,username,first_seen,last_seen,kind) VALUES (9007199254740000,'GitHub',0,0,'webhook'),(9007199254740001,'Helper',0,0,'bot'),(7,'gus',0,0,'user')");
  assert.equal((await api("GET", "/overview")).counts.members, 1);
  direct.exec("DELETE FROM members WHERE id IN (7,9007199254740000)");
  direct.close();
  // The first key is still shown, from memory: it is no longer at rest.
  assert.equal(overview.initialKey, firstKey);

  // Settings: read back without hashes, checked as the command line checks them, and applied.
  const before = await api("GET", "/settings");
  assert.deepEqual([before.settings.serverName, before.settings.hasServerPassword, before.settings.maxUsers, before.defaults.maxUsers], ["The Den", false, 64, "64"]);
  assert.equal(before.icon, null);
  assert(!JSON.stringify(before).includes("scrypt") && !("panelPassword" in before.settings));
  refused(await api("PUT", "/settings", { maxUsers: 0 }), 400, "invalid", "The user limit must be between 1 and 1000.");
  const saved = await api("PUT", "/settings", { maxUsers: 5, serverPassword: "open sesame", nameColour: "#00AAFF" });
  assert.deepEqual([saved.ok, saved.restartNeeded, saved.settings.maxUsers, saved.settings.hasServerPassword], [true, false, 5, true]);
  assert.equal((await api("PUT", "/settings", { clientPort: clientPort, panelHost: "127.0.0.1" })).restartNeeded, false);
  assert.equal((await api("PUT", "/settings", { voiceFrameMs: 5 })).restartNeeded, true);
  // The public address counts at once, for a self-signed server too.
  const placed = await api("PUT", "/settings", { publicIp: "Den.Example.org:9000" });
  assert.deepEqual([placed.restartNeeded, placed.settings.publicIp], [false, "den.example.org:9000"]);
  assert.deepEqual((await api("GET", "/overview")).connect.address, { host: "den.example.org", port: 9000 });
  assert.equal((await api("PUT", "/settings", { publicIp: "" })).ok, true);
  assert.equal((await api("GET", "/overview")).connect.address, null);
  const info = await fetch(`https://127.0.0.1:${clientPort}/api/info`).then(r => r.json(), () => null);
  assert(info === null, "the self-signed certificate was trusted");

  // Privilege keys: made, listed without the key itself, removed while unused.
  const made = await api("POST", "/keys", { label: "  ops  " });
  assert.match(made.key, /^(\w{5}-){3}\w{5}$/);
  const keys = (await api("GET", "/keys")).keys;
  assert.deepEqual(keys.map(k => [k.label, k.usedBy, k.usedAt]).sort(), [["First start", null, null], ["ops", null, null]]);
  assert(!JSON.stringify(keys).includes(made.key));
  assert.equal((await api("DELETE", `/keys/${made.id}`)).ok, true);
  refused(await api("DELETE", `/keys/${made.id}`), 404, "not_found", "That key was already used or removed.");
  assert.deepEqual((await api("GET", "/audit")).entries.filter(e => e.action === "key.revoke").map(e => [e.actor, e.detail]), [["panel", "ops"]]);
  refused(await api("GET", "/nothing"), 404, "not_found", "Not found.");

  // What the panel did is in the audit log, passwords left out, and the log has the start-up lines.
  const audit = (await api("GET", "/audit")).entries;
  assert.deepEqual(audit.map(e => [e.actor, e.action, e.detail]).reverse().slice(0, 4), [["panel", "panel.setup", ""], ["panel", "settings.update", "maxUsers, nameColour"],
    ["panel", "settings.update", "clientPort, panelHost"], ["panel", "settings.update", "voiceFrameMs"]]);
  const lines = (await api("GET", "/logs")).lines;
  assert(lines.some(l => l.level === "info" && l.source === "server" && l.text.startsWith("Web panel: ")) && lines.every(l => Number.isInteger(l.at)));

  // Stopping voice keeps applications out; starting lets them in again.
  assert.deepEqual((await api("POST", "/voice", { action: "stop" })).voice, { state: "stopped", lastError: "" });
  assert.deepEqual((await api("GET", "/overview")).voice, { state: "stopped", startedAt: 0, lastError: "", enabled: false });
  refused(await api("POST", "/voice", { action: "pause" }), 400, "invalid", "Unknown action.");
  assert.equal((await api("POST", "/voice", { action: "start" })).voice.state, "running");

  // A restart from the panel applies settings in place; sessions end with it.
  const mark = log.length;
  const movedPort = await freePort();
  assert.equal((await api("PUT", "/settings", { panelPort: movedPort })).restartNeeded, true);
  assert.equal(published().port, panelPort, "the panel has not moved yet");
  assert.equal((await api("POST", "/restart", {})).ok, true);
  await logged("Web panel: ", mark);
  await sleep(200);
  assert.deepEqual(published(), { url: `http://127.0.0.1:${movedPort}`, port: movedPort });
  assert.equal(cli("panel-url"), `http://127.0.0.1:${movedPort}`);
  base = `http://127.0.0.1:${movedPort}`;
  assert.deepEqual(await api("GET", "/state").then(s => [s.setup, s.signedIn]), [false, false]);
  assert(!log.slice(mark).some(line => line.includes("Setup code")));
  refused(await api("POST", "/login", { password: "correct horse batter" }), 403, "forbidden", "That password is wrong.");
  assert.equal((await api("POST", "/login", { password: "correct horse battery" })).ok, true);
  // The key shown from memory went with the restart.
  assert.equal((await api("GET", "/overview")).initialKey, "");
  assert.equal((await api("POST", "/logout", {})).ok, true);
  refused(await api("GET", "/overview"), 401, "signed_out", "Sign in to the panel.");

  // Sign-in attempts from one address are limited.
  for (let n = 0; n < 8; n += 1) await api("POST", "/login", { password: "guess number " + n });
  refused(await api("POST", "/login", { password: "correct horse battery" }), 429, "slow_down", "Too many failed attempts. Try again in a few minutes.");

  child.kill("SIGTERM");
  assert.equal((await once(child, "exit"))[0], 0);
  // The 1.0.0 server reads what the panel wrote.
  const store = new Store(join(data, "voice.db"));
  assert.deepEqual([store.setting("serverName"), store.setting("nameColour"), store.setting("maxUsers"), store.setting("voiceEnabled")], ["The Den", "#00aaff", "5", "1"]);
  assert.equal(store.peekSecret("setupCode"), undefined);
  assert.equal(store.peekSecret("initialPrivilegeKey"), undefined);
  store.close();
  console.log("The web panel set up, signed in, and managed the installed service");
} finally {
  if (child && child.exitCode === null) child.kill("SIGKILL");
  rmSync(dir, { recursive: true, force: true });
}
