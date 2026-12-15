// Signed updates end to end, against a feed and package served here: the
// check, the decision, the download checked against the feed, the package's
// installer, the status the panel shows and the panel's requests. A build for
// testing reads the feed, key and install folder from the environment; a
// release build does not. Needs root, as the real update does.
//   node update.mjs <invid-voice>
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { createServer as tcpServer } from "node:net";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const [, , program] = process.argv;
if (process.getuid() !== 0) {
  console.log("Signed update checks skipped: they need root, as the update itself does");
  process.exit(0);
}
// Beside the build, so the program can be linked into the install folder.
const dir = mkdtempSync(join(dirname(program), "update-test-"));
const data = join(dir, "data");
const prefix = join(dir, "opt");
const mark = join(dir, "installed");
let child;
const files = new Map();
const server = createServer((request, response) => {
  const found = files.get(request.url.split("?")[0]);
  response.writeHead(found ? 200 : 404, found ? { "Content-Length": found.length } : {}).end(found);
}).listen(0, "127.0.0.1");
await once(server, "listening");
const origin = `http://127.0.0.1:${server.address().port}/voice-server/`;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const env = { ...process.env, INVID_VOICE_UPDATE_ORIGIN: origin, INVID_VOICE_UPDATE_FEED: `${origin}stable-v1.json`,
  INVID_VOICE_UPDATE_KEY: publicKey.export({ format: "jwk" }).x.replace(/-/g, "+").replace(/_/g, "/") + "=", INVID_VOICE_PREFIX: prefix, INVID_MARK: mark };

/** A package as a release builds one: a folder with its version and installer. */
function pack(version, installer) {
  const stage = mkdtempSync(join(dir, "pack-"));
  const folder = join(stage, `invid-voice-server-${version}`);
  mkdirSync(folder);
  writeFileSync(join(folder, "VERSION"), `${version}\n`);
  writeFileSync(join(folder, "install.sh"), installer);
  const archive = join(stage, "package.tar.gz");
  assert.equal(spawnSync("tar", ["-czf", archive, "-C", stage, `invid-voice-server-${version}`]).status, 0);
  return readFileSync(archive);
}
/** Publishes `version` with `archive`; `change` alters the manifest or what is served. */
function publish(version, archive, change = {}) {
  const name = `invid-voice-server-${version}-linux-x64.tar.gz`;
  const manifest = { version, published: "2026-12-15T00:00:00.000Z",
    packages: { "linux-x64": { url: `${origin}${version}/${name}`, size: archive.length, sha256: createHash("sha256").update(archive).digest("hex"), ...change.entry } } };
  const signed = JSON.stringify(manifest);
  const signature = sign(null, Buffer.from(change.signedAs ?? signed), privateKey).toString("base64");
  files.set("/voice-server/stable-v1.json", Buffer.from(JSON.stringify({ signed, signature })));
  files.set(`/voice-server/${version}/${name}`, change.served ?? archive);
}
// Not spawnSync: the feed is served from this process while the command runs.
const run = async (...args) => {
  const ran = spawn(program, ["--data", data, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
  let [out, err] = ["", ""];
  ran.stdout.on("data", chunk => { out += chunk; });
  ran.stderr.on("data", chunk => { err += chunk; });
  const [code] = await once(ran, "close");
  return { code, out: out.trim().split("\n").at(-1), err: err.trim().split("\n").at(-1) };
};
const status = () => JSON.parse(readFileSync(join(data, "update-status.json"), "utf8"));
const staged = () => readdirSync(tmpdir()).filter(name => name.startsWith("invid-voice-update-")).length;
try {
  mkdirSync(data);
  const left = staged();
  const current = (await run("--version")).out.split("-")[0];
  const [major, minor, patch] = current.split(".").map(Number);
  const next = `${major}.${minor}.${patch + 1}`;
  const good = pack(next, `#!/bin/sh\necho "installing $(cat "$(dirname "$0")/VERSION")"\ncat "$(dirname "$0")/VERSION" > "$INVID_MARK"\n`);

  // Not installed from a package: nothing to update.
  publish(next, good);
  assert.deepEqual(await run("update", "run"), { code: 1, out: "", err: "This copy was not installed from the Linux package, so it cannot update itself." });
  mkdirSync(prefix);
  try { linkSync(program, join(prefix, "invid-voice")); } catch { copyFileSync(program, join(prefix, "invid-voice")); }
  assert.deepEqual(await run("update", "check"), { code: 0, out: `Version ${next} is available (this is ${current}).`, err: "" });
  assert.equal((await run("update")).code, 2);
  // The Windows side's commands refuse what is wrong, and change nothing here.
  assert.deepEqual(await run("update", "finish", "--target", "1.1", "--result", "ok"), { code: 1, out: "", err: "Usage: invid-voice update finish --target <version> --result ok|failed" });
  assert.deepEqual(await run("update", "finish", "--target", next, "--result", "maybe"), { code: 1, out: "", err: "Usage: invid-voice update finish --target <version> --result ok|failed" });
  assert.deepEqual(await run("service", "mode", "tray", "--user", "nobody"), { code: 1, out: "", err: "On Linux the installer sets up the systemd unit; \"service mode\" is for Windows." });
  assert(!existsSync(join(data, "update-status.json")));

  // With automatic updates off, a newer version is reported and left alone.
  writeFileSync(join(data, "update-request.json"), JSON.stringify({ auto: false, check: Date.now(), install: 0 }));
  assert.deepEqual(await run("update", "run"), { code: 0, out: `Version ${next} is available. Updates are not installed automatically on this server.`, err: "" });
  assert.deepEqual([status().state, status().current, status().latest, status().target, status().message], ["available", current, next, null, ""]);
  assert(status().checkedAt >= status().at - 5000 && !existsSync(mark));
  // The request it answered is cleared; the setting stays.
  assert.deepEqual(JSON.parse(readFileSync(join(data, "update-request.json"), "utf8")), { auto: false, check: 0, install: 0 });

  // A package that is not the one the feed signed is never unpacked or run.
  const other = pack(next, `#!/bin/sh\necho tampered > "$INVID_MARK"\n`);
  publish(next, good, { served: Buffer.concat([other, Buffer.alloc(Math.max(0, good.length - other.length))]).subarray(0, good.length) });
  let ran = await run("update", "run", "--install");
  assert.deepEqual([ran.code, ran.err], [1, `invid-voice-server-${next}-linux-x64.tar.gz does not match the SHA-256 in the signed feed.`]);
  assert.deepEqual([status().state, status().target, status().message], ["failed", next, ran.err]);
  publish(next, good, { served: Buffer.concat([good, Buffer.from("more")]) });
  assert.match((await run("update", "run", "--install")).err, /is larger than the feed says\.$/);
  publish(next, good, { served: good.subarray(0, good.length - 9) });
  assert.match((await run("update", "run", "--install")).err, new RegExp(`is ${good.length - 9} bytes; the feed says ${good.length}\\.$`));
  assert(!existsSync(mark));
  // A feed that was changed after signing, or names a package elsewhere, is refused whole.
  publish(next, good, { signedAs: "{}" });
  assert.deepEqual(await run("update", "run", "--install"), { code: 1, out: "", err: "The update feed's signature does not match the update key." });
  assert.deepEqual([status().state, status().message], ["failed", "Checking for updates failed: The update feed's signature does not match the update key."]);
  publish(next, good, { entry: { url: `http://127.0.0.1:${server.address().port}/elsewhere/${next}/invid-voice-server-${next}-linux-x64.tar.gz` } });
  assert.equal((await run("update", "run", "--install")).err, "A package in the update feed is not where releases are published.");

  // The version that just failed is left for a day unless someone asks.
  publish(next, good);
  writeFileSync(join(data, "update-request.json"), JSON.stringify({ auto: true, check: 0, install: 0 }));
  writeFileSync(join(data, "update-status.json"), JSON.stringify({ state: "failed", current, latest: next, target: next, message: "It broke.", checkedAt: 1, at: Date.now() - 3600_000 }));
  assert.deepEqual(await run("update", "run"), { code: 0, out: `The update to ${next} failed recently; it is tried again a day later, or now with Install now.`, err: "" });
  assert.deepEqual([status().state, status().message], ["failed", "It broke."]);

  // An installer that fails is reported with what it said last.
  publish(next, pack(next, `#!/bin/sh\necho "first" >&2\necho "the disk is full" >&2\nexit 3\n`));
  ran = await run("update", "run", "--install");
  assert.deepEqual([ran.code, ran.err], [1, `Installing ${next} failed: first the disk is full`]);
  assert.deepEqual([status().state, status().target, status().message], ["failed", next, "first the disk is full"]);

  // Asked for, the signed package is downloaded, checked, unpacked and its installer run.
  publish(next, good);
  ran = await run("update", "run", "--install");
  assert.deepEqual(ran, { code: 0, out: `Updated to ${next}.`, err: "" });
  assert.equal(readFileSync(mark, "utf8").trim(), next);
  assert.deepEqual([status().state, status().current, status().latest, status().target, status().message], ["done", current, next, next, ""]);
  assert.equal(staged(), left, "a download folder was left behind");
  // An older or equal version in the feed is nothing to do.
  publish(current, pack(current, "#!/bin/sh\nexit 9\n"));
  assert.deepEqual(await run("update", "run"), { code: 0, out: `Invid Voice Server ${current} is up to date.`, err: "" });
  assert.equal(status().state, "current");

  // The panel shows that status and passes on Check now and Install now, for an installed copy only.
  const ports = [];
  for (let n = 0; n < 2; n += 1) {
    const probe = tcpServer().listen(0, "127.0.0.1");
    await once(probe, "listening");
    ports.push(probe.address().port);
    probe.close();
  }
  await run("set", "clientPort", String(ports[0]));
  await run("set", "panelPort", String(ports[1]));
  const code = (await run("setup-code")).out;
  async function panel(binary, work) {
    child = spawn(binary, ["--data", data, "--keys", "/nonexistent"], { stdio: ["ignore", "pipe", "inherit"], env });
    const log = [];
    createInterface({ input: child.stdout }).on("line", line => log.push(line));
    for (const end = Date.now() + 15000; !log.some(line => line.includes("Web panel: ")); await sleep(50)) assert(Date.now() < end, log.join("\n"));
    let cookie = "";
    const api = async (method, path, body) => {
      const response = await fetch(`http://127.0.0.1:${ports[1]}/api${path}`, { method,
        headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...(cookie ? { Cookie: cookie } : {}) }, body: body && JSON.stringify(body) });
      cookie = response.headers.get("set-cookie")?.split(";")[0] ?? cookie;
      return { status: response.status, ...(await response.json()) };
    };
    const signedIn = await api("POST", "/setup", { code, password: "correct horse battery" });
    if (!signedIn.ok) assert.equal((await api("POST", "/login", { password: "correct horse battery" })).ok, true);
    await work(api);
    child.kill("SIGTERM");
    await once(child, "exit");
  }
  await panel(program, async api => {
    const shown = await api("GET", "/update");
    assert.deepEqual([shown.current, shown.packaged, shown.auto, shown.status.state, shown.checkNow],
      [current, false, true, "current", { available: false, reason: "Updates install only on a server installed from a release package." }]);
    assert.deepEqual(await api("POST", "/update", { action: "check" }).then(r => [r.status, r.error, r.message]), [409, "invalid", shown.checkNow.reason]);
  });
  // How the server is run: here by hand, with no systemd unit installed.
  await panel(program, async api => {
    const shown = await api("GET", "/service");
    assert.deepEqual([shown.platform, shown.running, shown.packaged, shown.service.installed, shown.boot, shown.switchTo], ["linux", "manual", false, false, null, null]);
    assert.deepEqual(await api("POST", "/service/boot", { enabled: true }).then(r => [r.status, r.message]), [409, "The systemd unit invid-voice is not installed."]);
    assert.deepEqual(await api("POST", "/service/boot", { enabled: "yes" }).then(r => [r.status, r.message]), [400, "enabled is true or false."]);
    assert.deepEqual(await api("POST", "/service/mode", { mode: "tray" }).then(r => [r.status, r.message]), [409, "This server cannot switch to that mode from here."]);
    assert.deepEqual(await api("POST", "/service/mode", { mode: "loud" }).then(r => [r.status, r.message]), [400, "Unknown mode."]);
  });
  await panel(join(prefix, "invid-voice"), async api => {
    assert.deepEqual(await api("GET", "/update").then(r => [r.packaged, r.checkNow]), [true, { available: true, reason: "" }]);
    assert.deepEqual(await api("POST", "/update", { action: "later" }).then(r => [r.status, r.message]), [400, "action is check or install."]);
    const before = Date.now();
    assert.equal((await api("POST", "/update", { action: "check" })).update.status.state, "current");
    let asked = JSON.parse(readFileSync(join(data, "update-request.json"), "utf8"));
    assert(asked.auto === true && asked.check >= before && asked.install === 0, JSON.stringify(asked));
    assert.equal((await api("POST", "/update", { action: "install" })).ok, true);
    asked = JSON.parse(readFileSync(join(data, "update-request.json"), "utf8"));
    assert(asked.install >= before);
    // Turning automatic updates off in the settings reaches the privileged side.
    assert.equal((await api("PUT", "/settings", { autoUpdate: false })).settings.autoUpdate, false);
    assert.equal(JSON.parse(readFileSync(join(data, "update-request.json"), "utf8")).auto, false);
    assert.equal((await api("GET", "/update")).auto, false);
    // While a check is under way another is not started.
    writeFileSync(join(data, "update-status.json"), JSON.stringify({ state: "downloading", current, latest: next, target: next, message: "", checkedAt: 1, at: Date.now() }));
    assert.deepEqual(await api("POST", "/update", { action: "check" }).then(r => [r.status, r.message]), [409, "An update check is already under way."]);
    const audit = (await api("GET", "/audit")).entries.map(e => e.action);
    assert(audit.includes("update.check") && audit.includes("update.install"));
  });
  console.log("Signed updates were checked, refused when wrong, installed when right, and shown in the panel with the service state");
} finally {
  if (child && child.exitCode === null) child.kill("SIGKILL");
  server.close();
  server.closeAllConnections();
  rmSync(dir, { recursive: true, force: true });
}
