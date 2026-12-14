import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { taskXml, updateTask, windowsLayout } from "../src/service.ts";
import {
  compareVersions,
  decide,
  download,
  packageKey,
  parseStatus,
  publicKey,
  readFeed,
  readRequest,
  RETRY_FAILED_MS,
  signFeed,
  UPDATE_ORIGIN,
  UPDATE_PUBLIC_KEY,
  writeRequest,
  type Manifest,
  type UpdateRequest,
  type UpdateStatus,
} from "../src/updater.ts";

const keys = generateKeyPairSync("ed25519");
const raw = keys.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
const testKey = publicKey(raw);
const NOW = 1_800_000_000_000;

function manifest(version = "0.5.2", extra: Partial<Manifest["packages"]["win-x64"]> = {}): Manifest {
  return {
    version,
    published: "2026-12-14T00:00:00.000Z",
    packages: {
      "win-x64": { url: `${UPDATE_ORIGIN}${version}/invid-voice-server-${version}-win-x64.zip`, size: 100, sha256: "a".repeat(64), ...extra },
      "linux-x64": { url: `${UPDATE_ORIGIN}${version}/invid-voice-server-${version}-linux-x64.tar.gz`, size: 100, sha256: "b".repeat(64) },
    },
  };
}

const feedText = (value: Manifest) => JSON.stringify(signFeed(value, keys.privateKey));
const request = (change: Partial<UpdateRequest> = {}): UpdateRequest => ({ auto: true, check: 0, install: 0, ...change });

test("versions compare by number, and only X.Y.Z counts", () => {
  assert.equal(compareVersions("0.5.10", "0.5.9"), 1);
  assert.equal(compareVersions("0.5.1", "0.5.1"), 0);
  assert.equal(compareVersions("0.4.9", "0.5.0"), -1);
  assert.throws(() => compareVersions("0.5.1-beta", "0.5.1"));
  assert.throws(() => compareVersions("05.1.0", "0.5.1"));
});

test("the built-in update key is a 32-byte Ed25519 key", () => {
  assert.equal(Buffer.from(UPDATE_PUBLIC_KEY, "base64").length, 32);
  assert.equal(publicKey().asymmetricKeyType, "ed25519");
});

test("a signed feed reads back as its manifest", () => {
  assert.deepEqual(readFeed(feedText(manifest()), testKey), manifest());
});

test("a feed is refused unless its signature matches the key", () => {
  const feed = signFeed(manifest(), keys.privateKey);
  // Another key's signature.
  assert.throws(() => readFeed(JSON.stringify(feed), publicKey()), /signature/);
  // The manifest changed after signing.
  const changed = { ...feed, signed: feed.signed.replace("0.5.2", "0.5.3") };
  assert.throws(() => readFeed(JSON.stringify(changed), testKey), /signature/);
  assert.throws(() => readFeed(JSON.stringify({ signed: feed.signed }), testKey), /not signed/);
  assert.throws(() => readFeed("not json", testKey), /not JSON/);
});

test("a signed feed is still refused when a package is not where updates live", () => {
  const elsewhere = manifest("0.5.2", { url: "https://example.com/invid-voice-server-0.5.2-win-x64.zip" });
  assert.throws(() => readFeed(feedText(elsewhere), testKey), /not under/);
  const otherVersion = manifest("0.5.2", { url: `${UPDATE_ORIGIN}0.5.1/invid-voice-server-0.5.1-win-x64.zip` });
  assert.throws(() => readFeed(feedText(otherVersion), testKey), /not under/);
  const climbing = manifest("0.5.2", { url: `${UPDATE_ORIGIN}0.5.2/../latest.json` });
  assert.throws(() => readFeed(feedText(climbing), testKey), /not under/);
  assert.throws(() => readFeed(feedText(manifest("0.5.2", { sha256: "xyz" })), testKey), /SHA-256/);
  assert.throws(() => readFeed(feedText(manifest("0.5.2", { size: 0 })), testKey), /size/);
});

test("packages exist for 64-bit Windows and Linux only", () => {
  assert.equal(packageKey("windows", "x64"), "win-x64");
  assert.equal(packageKey("linux", "x64"), "linux-x64");
  assert.equal(packageKey("linux", "arm64"), null);
  assert.equal(packageKey("other", "x64"), null);
});

test("a newer version installs automatically, an older or the same one does not", () => {
  const base = { key: "linux-x64" as const, previous: null, now: NOW };
  assert.equal(decide({ ...base, manifest: manifest("0.5.2"), current: "0.5.1", request: request() }).action, "install");
  assert.equal(decide({ ...base, manifest: manifest("0.5.1"), current: "0.5.1", request: request() }).action, "current");
  assert.equal(decide({ ...base, manifest: manifest("0.5.0"), current: "0.5.1", request: request() }).action, "current");
  const windowsOnly: Manifest = { ...manifest("0.5.2"), packages: { "win-x64": manifest("0.5.2").packages["win-x64"] } };
  assert.equal(decide({ ...base, manifest: windowsOnly, current: "0.5.1", request: request() }).action, "current");
});

test("with automatic updates off an update is only offered, until an admin asks", () => {
  const base = { key: "linux-x64" as const, manifest: manifest("0.5.2"), current: "0.5.1", previous: null, now: NOW };
  assert.deepEqual(decide({ ...base, request: request({ auto: false }) }), { action: "available", version: "0.5.2" });
  assert.equal(decide({ ...base, request: request({ auto: false, install: NOW - 60_000 }) }).action, "install");
  // An old Install now no longer counts.
  assert.equal(decide({ ...base, request: request({ auto: false, install: NOW - 3600_000 }) }).action, "available");
  assert.equal(decide({ ...base, request: request({ auto: false }), force: true }).action, "install");
});

test("a version that just failed waits a day unless an admin asks", () => {
  const failed: UpdateStatus = { state: "failed", current: "0.5.1", latest: "0.5.2", target: "0.5.2", message: "x", checkedAt: NOW, at: NOW - 3600_000 };
  const base = { key: "linux-x64" as const, manifest: manifest("0.5.2"), current: "0.5.1", now: NOW };
  assert.equal(decide({ ...base, request: request(), previous: failed }).action, "held");
  assert.equal(decide({ ...base, request: request(), previous: { ...failed, at: NOW - RETRY_FAILED_MS - 1 } }).action, "install");
  assert.equal(decide({ ...base, request: request({ install: NOW }), previous: failed }).action, "install");
  // A newer version than the one that failed goes ahead.
  assert.equal(decide({ ...base, manifest: manifest("0.5.3"), request: request(), previous: failed }).action, "install");
});

test("the status file is read field by field", () => {
  const status = parseStatus(JSON.stringify({ state: "done", current: "0.5.2", latest: "0.5.2", target: "0.5.2", message: "", checkedAt: 5, at: 6 }));
  assert.equal(status?.state, "done");
  assert.equal(parseStatus(JSON.stringify({ state: "rebooting", at: 1 })), null);
  assert.equal(parseStatus(JSON.stringify({ state: "done", target: "../x", at: 1 }))?.target, null);
  assert.equal(parseStatus("{"), null);
});

test("the request is rewritten only when it changes, so Linux's path unit runs only then", () => {
  const dir = mkdtempSync(join(tmpdir(), "invid-update-"));
  try {
    const paths = { status: join(dir, "status.json"), request: join(dir, "request.json"), staging: null };
    assert.deepEqual(readRequest(paths), { auto: true, check: 0, install: 0 });
    assert.equal(writeRequest(paths, { auto: true }), true);
    assert.equal(writeRequest(paths, { auto: true }), false);
    assert.equal(writeRequest(paths, { auto: false }), true);
    assert.equal(readRequest(paths).auto, false);
    writeFileSync(paths.request, "nonsense");
    assert.equal(readRequest(paths).auto, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a download is kept only when its size and SHA-256 match the signed feed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "invid-update-"));
  const body = Buffer.from("the package");
  const fake = (async () => new Response(body)) as typeof fetch;
  const item = { url: `${UPDATE_ORIGIN}0.5.2/invid-voice-server-0.5.2-linux-x64.tar.gz`, size: body.length, sha256: createHash("sha256").update(body).digest("hex") };
  try {
    const file = await download(item, dir, fake);
    assert.deepEqual(readFileSync(file), body);
    await assert.rejects(download({ ...item, sha256: "0".repeat(64) }, dir, fake), /SHA-256/);
    await assert.rejects(download({ ...item, size: body.length + 1 }, dir, fake), /bytes/);
    await assert.rejects(download({ ...item, size: body.length - 1 }, dir, fake), /larger/);
    await assert.rejects(download({ ...item, url: `${UPDATE_ORIGIN}0.5.2/evil.exe` }, dir, fake), /Unexpected package name/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the update task runs update.ps1 as SYSTEM after boot and every 6 hours", () => {
  const layout = windowsLayout("C:\\Program Files\\Invid Voice Server");
  const task = updateTask(layout, { SystemRoot: "C:\\Windows" });
  assert.equal(task.command, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.match(task.arguments, /-File "C:\\Program Files\\Invid Voice Server\\update\.ps1"$/);
  assert.equal(task.workingDirectory, "C:\\Windows\\System32");
  const xml = taskXml(task);
  assert.match(xml, /<UserId>S-1-5-18<\/UserId>/);
  assert.match(xml, /<BootTrigger><Delay>PT15M<\/Delay><\/BootTrigger>/);
  assert.match(xml, /<Interval>PT6H<\/Interval>/);
  assert.match(xml, /<StartWhenAvailable>true<\/StartWhenAvailable>/);
  // Tasks without a schedule still have no triggers.
  assert.doesNotMatch(taskXml({ ...task, schedule: undefined }), /Triggers/);
});

test("legacy clients must receive the signed bridge before native updates", async () => {
  const { publicationTargets, FEED_URL } = await import("../src/updater.ts");
  assert.deepEqual(publicationTargets("1.0.0"), ["stable-v1.json", "latest.json"]);
  assert.deepEqual(publicationTargets("1.1.0"), ["stable-v1.json"]);
  assert.equal(FEED_URL, UPDATE_ORIGIN + "stable-v1.json");
  assert.throws(() => publicationTargets("1.0.1"));
  for (const key of ["linux-x64", "win-x64"] as const) {
    const offer = (current: string, target: string, force = false) => decide({
      current, key, manifest: readFeed(feedText(manifest(target)), testKey),
      request: request(), previous: null, now: NOW, force,
    });
    assert.equal(offer("0.5.4", "1.0.0").action, "install");
    assert.equal(offer("1.0.0", "1.0.0").action, "current");
    assert.equal(offer("1.0.0", "1.1.0").action, "install");
    assert.throws(() => offer("0.5.4", "1.1.0", true), /1.0.0/);
    assert.throws(() => offer("0.5.4", "1.1.0"), /1.0.0/);
    assert.throws(() => offer("1.0.0", "1.0.1"));
    assert.throws(() => offer("1.0.1", "1.1.0", true));
  }
});
