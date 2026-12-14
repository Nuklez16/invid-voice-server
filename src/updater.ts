// Signed updates, published to https://updates.invid.au/voice-server/ by
// packaging/publish.ts.
//
// The feed, latest.json, is {"signed": "<manifest JSON>", "signature": "<base64>"}:
// an Ed25519 signature over the manifest's exact text, by the key whose public
// half is UPDATE_PUBLIC_KEY below. The manifest names the version and, for
// each platform, the package's address, size and SHA-256.
//
// Nothing here runs inside the server with privileges. The privileged side is
// `invid-voice update run`, started as root by a systemd timer (Linux) or as
// SYSTEM by a scheduled task through update.ps1 (Windows), every 6 hours and
// shortly after boot. It reads the feed, and when there is a newer version
// downloads and checks it, then runs the package's own installer, which
// stops the server, swaps the program files and starts it again (and puts the
// previous version back if the new one does not start). The server only shows
// the status and passes on the admin's requests (src/panelServer.ts).

import { execFile } from "node:child_process";
import { createHash, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { createWriteStream, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { appRoot, installedLayout, isElevated, platform, run, UPDATE_TASK, windows } from "./service.ts";
import { HttpError } from "./http.ts";

export const UPDATE_ORIGIN = "https://updates.invid.au/voice-server/";
export const BRIDGE = "1.0.0";
export const NATIVE = "1.1.0";
export const FEED_URL = `${UPDATE_ORIGIN}stable-v1.json`;

/** Old installations only know latest.json. Keep it pinned to the bridge. */
export function publicationTargets(version: string): string[] {
  if (version === BRIDGE) return ["stable-v1.json", "latest.json"];
  if (compareVersions(version, NATIVE) >= 0) return ["stable-v1.json"];
  throw new Error("Expected the 1.0.0 bridge or a native release from 1.1.0.");
}

export function checkUpgradePath(current: string, target: string): void {
  if (compareVersions(target, BRIDGE) > 0 && current !== BRIDGE && compareVersions(current, NATIVE) < 0)
    throw new Error("Install Invid Voice Server 1.0.0 before upgrading to the native server.");
  if (compareVersions(target, BRIDGE) > 0 && compareVersions(target, NATIVE) < 0)
    throw new Error("Unsupported bridge version.");
}
/** The update signing key's public half (raw Ed25519, base64). */
export const UPDATE_PUBLIC_KEY = "raFcUA/J4inKIHAjp2o0PABh3HHFiuvsNf+2g42iclc=";
/** How long a failed version is left alone before the timer tries it again. */
export const RETRY_FAILED_MS = 24 * 3600_000;
/** An admin's Install now or Check now counts for this long. */
const REQUEST_TTL_MS = 30 * 60_000;
const MAX_PACKAGE_BYTES = 512 * 1024 * 1024;

export type PackageKey = "win-x64" | "linux-x64";
export const PACKAGE_KEYS: PackageKey[] = ["win-x64", "linux-x64"];

export interface PackageInfo {
  url: string;
  size: number;
  sha256: string;
}

export interface Manifest {
  version: string;
  published: string;
  packages: Partial<Record<PackageKey, PackageInfo>>;
}

export interface SignedFeed {
  signed: string;
  signature: string;
}

export type UpdateState = "checking" | "current" | "available" | "downloading" | "installing" | "done" | "failed";

/** Written by the privileged side; read by the server, the panel and the tray. */
export interface UpdateStatus {
  state: UpdateState;
  /** The version that was running when this was written. */
  current: string;
  /** The newest version the feed offered at the last check. */
  latest: string | null;
  /** The version being, or last, installed. */
  target: string | null;
  message: string;
  checkedAt: number | null;
  at: number;
}

/** Written by the server for the privileged side. */
export interface UpdateRequest {
  /** Install updates as soon as they are found (the panel's setting). */
  auto: boolean;
  /** When an admin asked to check now, or 0. */
  check: number;
  /** When an admin asked to install now, or 0. */
  install: number;
}

export const currentVersion = (): string => JSON.parse(readFileSync(join(appRoot, "package.json"), "utf8")).version;

// ---------------------------------------------------------------------------
// Versions and the signed feed

const STABLE = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/;

export function compareVersions(a: string, b: string): number {
  const left = STABLE.exec(a);
  const right = STABLE.exec(b);
  if (!left || !right) throw new Error(`Not an X.Y.Z version: ${left ? b : a}`);
  for (let i = 1; i <= 3; i++) {
    const diff = Number(left[i]) - Number(right[i]);
    if (diff) return Math.sign(diff);
  }
  return 0;
}

/** An Ed25519 public key from its raw 32 bytes in base64. */
export function publicKey(raw = UPDATE_PUBLIC_KEY): KeyObject {
  const bytes = Buffer.from(raw, "base64");
  if (bytes.length !== 32) throw new Error("An Ed25519 public key is 32 bytes.");
  return createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), bytes]), format: "der", type: "spki" });
}

export function signFeed(manifest: Manifest, privateKey: KeyObject): SignedFeed {
  const signed = JSON.stringify(manifest);
  return { signed, signature: sign(null, Buffer.from(signed), privateKey).toString("base64") };
}

/** The manifest, only if the signature is good and every field is as a publish writes it. */
export function readFeed(text: string, key: KeyObject = publicKey()): Manifest {
  let feed: unknown;
  try {
    feed = JSON.parse(text);
  } catch {
    throw new Error("The update feed is not JSON.");
  }
  const { signed, signature } = (feed ?? {}) as Partial<SignedFeed>;
  if (typeof signed !== "string" || typeof signature !== "string") throw new Error("The update feed is not signed.");
  if (!verify(null, Buffer.from(signed), key, Buffer.from(signature, "base64"))) throw new Error("The update feed's signature does not match the update key.");
  const manifest = JSON.parse(signed) as Manifest;
  if (typeof manifest?.version !== "string" || !STABLE.test(manifest.version)) throw new Error("The update feed names no valid version.");
  if (typeof manifest.published !== "string") throw new Error("The update feed has no publish date.");
  if (!manifest.packages || typeof manifest.packages !== "object") throw new Error("The update feed lists no packages.");
  const packages: Manifest["packages"] = {};
  for (const name of PACKAGE_KEYS) {
    const item = manifest.packages[name];
    if (item === undefined) continue;
    if (typeof item?.url !== "string" || !item.url.startsWith(`${UPDATE_ORIGIN}${manifest.version}/`) || /[?#\\]|\.\./.test(item.url)) throw new Error(`The ${name} package is not under ${UPDATE_ORIGIN}${manifest.version}/.`);
    if (!Number.isSafeInteger(item.size) || item.size <= 0 || item.size > MAX_PACKAGE_BYTES) throw new Error(`The ${name} package has no valid size.`);
    if (typeof item.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(item.sha256)) throw new Error(`The ${name} package has no valid SHA-256.`);
    packages[name] = { url: item.url, size: item.size, sha256: item.sha256 };
  }
  return { version: manifest.version, published: manifest.published, packages };
}

/** This machine's package, or null where no package is built. */
export function packageKey(os = platform(), arch = process.arch): PackageKey | null {
  if (arch !== "x64") return null;
  return os === "windows" ? "win-x64" : os === "linux" ? "linux-x64" : null;
}

export type Decision =
  | { action: "current" }
  | { action: "available"; version: string }
  | { action: "held"; version: string }
  | { action: "install"; version: string; package: PackageInfo };

/**
 * What the privileged side does with a manifest. A newer version installs
 * when updates are automatic or an admin asked, unless the same version
 * failed within a day and nobody asked since.
 */
export function decide(input: { manifest: Manifest; current: string; key: PackageKey; request: UpdateRequest; previous: UpdateStatus | null; now: number; force?: boolean }): Decision {
  const { manifest, current, key, request, previous, now } = input;
  checkUpgradePath(current, manifest.version);
  const offered = manifest.packages[key];
  if (!offered || compareVersions(manifest.version, current) <= 0) return { action: "current" };
  const asked = input.force || (request.install > 0 && now - request.install <= REQUEST_TTL_MS);
  if (!asked && previous?.state === "failed" && previous.target === manifest.version && now - previous.at < RETRY_FAILED_MS) {
    return { action: "held", version: manifest.version };
  }
  if (!asked && !request.auto) return { action: "available", version: manifest.version };
  return { action: "install", version: manifest.version, package: offered };
}

// ---------------------------------------------------------------------------
// Where the files are

export interface UpdatePaths {
  /** The privileged side's status: readable by everyone who may see the server's state. */
  status: string;
  /** The server's requests, in the data folder it may write to. */
  request: string;
  /** Windows: an admin-only folder for the download, beside the program folder. */
  staging: string | null;
}

export function updatePaths(dataDir: string): UpdatePaths {
  const layout = installedLayout();
  if (layout) {
    return { status: win32.join(layout.stateDir, "update.json"), request: win32.join(dataDir, "update-request.json"), staging: `${layout.prefix}.update` };
  }
  return { status: join(dataDir, "update-status.json"), request: join(dataDir, "update-request.json"), staging: null };
}

export function parseStatus(text: string): UpdateStatus | null {
  try {
    const data = JSON.parse(text);
    const states: UpdateState[] = ["checking", "current", "available", "downloading", "installing", "done", "failed"];
    if (!states.includes(data?.state) || typeof data.at !== "number") return null;
    const version = (value: unknown) => (typeof value === "string" && STABLE.test(value) ? value : null);
    return {
      state: data.state,
      current: version(data.current) ?? "",
      latest: version(data.latest),
      target: version(data.target),
      message: typeof data.message === "string" ? data.message.slice(0, 2000) : "",
      checkedAt: typeof data.checkedAt === "number" ? data.checkedAt : null,
      at: data.at,
    };
  } catch {
    return null;
  }
}

export function readStatus(paths: UpdatePaths): UpdateStatus | null {
  try {
    return parseStatus(readFileSync(paths.status, "utf8"));
  } catch {
    return null;
  }
}

/** Written whole and renamed into place, so a reader never sees half of it. */
function writeJson(path: string, value: unknown): void {
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(value)}\n`, { mode: 0o644 });
  renameSync(temporary, path);
}

export function writeStatus(paths: UpdatePaths, status: UpdateStatus): void {
  mkdirSync(join(paths.status, ".."), { recursive: true });
  writeJson(paths.status, status);
}

export function readRequest(paths: UpdatePaths): UpdateRequest {
  try {
    const data = JSON.parse(readFileSync(paths.request, "utf8"));
    const time = (value: unknown) => (typeof value === "number" && Number.isFinite(value) && value > 0 ? value : 0);
    return { auto: data?.auto !== false, check: time(data?.check), install: time(data?.install) };
  } catch {
    return { auto: true, check: 0, install: 0 };
  }
}

/**
 * Changes the request, writing only when something changed: on Linux every
 * write starts the privileged side (the path unit watches the file). Written
 * in place, not renamed, which is what the path unit sees.
 */
export function writeRequest(paths: UpdatePaths, change: Partial<UpdateRequest>): boolean {
  const before = readRequest(paths);
  const next = { ...before, ...change };
  if (existsSync(paths.request) && JSON.stringify(next) === JSON.stringify(before)) return false;
  writeFileSync(paths.request, `${JSON.stringify(next)}\n`, { mode: 0o644 });
  return true;
}

// ---------------------------------------------------------------------------
// The privileged side

/** The feed, checked. */
export async function fetchManifest(fetchImpl: typeof fetch = fetch, url = process.env.INVID_VOICE_UPDATE_FEED || FEED_URL): Promise<Manifest> {
  const response = await fetchImpl(`${url}?t=${Date.now()}`, { signal: AbortSignal.timeout(30_000), headers: { "cache-control": "no-cache" } });
  if (!response.ok) throw new Error(`The update feed answered ${response.status}.`);
  const text = await response.text();
  if (text.length > 64 * 1024) throw new Error("The update feed is too large.");
  const manifest = readFeed(text);
  checkUpgradePath(currentVersion(), manifest.version);
  return manifest;
}

/** Downloads a package into dir, refusing it unless its size and SHA-256 match the signed manifest. */
export async function download(item: PackageInfo, dir: string, fetchImpl: typeof fetch = fetch): Promise<string> {
  const name = item.url.slice(item.url.lastIndexOf("/") + 1);
  if (!/^invid-voice-server-[\w.-]+\.(zip|tar\.gz)$/.test(name)) throw new Error(`Unexpected package name: ${name}`);
  const response = await fetchImpl(item.url, { signal: AbortSignal.timeout(15 * 60_000), redirect: "error" });
  if (!response.ok || !response.body) throw new Error(`Downloading ${name} failed: ${response.status}.`);
  const path = join(dir, name);
  const hash = createHash("sha256");
  const file = createWriteStream(path, { mode: 0o600 });
  let received = 0;
  try {
    for await (const chunk of response.body as AsyncIterable<Uint8Array>) {
      received += chunk.length;
      if (received > item.size) throw new Error(`${name} is larger than the feed says.`);
      hash.update(chunk);
      if (!file.write(chunk)) await new Promise<void>((done) => file.once("drain", () => done()));
    }
  } finally {
    await new Promise<void>((done) => file.end(() => done()));
  }
  if (received !== item.size) throw new Error(`${name} is ${received} bytes; the feed says ${item.size}.`);
  if (hash.digest("hex") !== item.sha256) throw new Error(`${name} does not match the SHA-256 in the signed feed.`);
  return path;
}

const EXTRACT_ZIP = [
  "$in = $env:INVID_VOICE_INPUT | ConvertFrom-Json",
  "Add-Type -AssemblyName System.IO.Compression.FileSystem",
  "[System.IO.Compression.ZipFile]::ExtractToDirectory($in.zip, $in.dir)",
].join("\n");

/** Unpacks a package into dir and returns its one top folder, checked against the version. */
export async function unpack(file: string, dir: string, version: string): Promise<string> {
  const into = join(dir, "unpacked");
  mkdirSync(into, { recursive: true });
  const ran = file.endsWith(".zip")
    ? await run(windows.powershell(EXTRACT_ZIP, JSON.stringify({ zip: file, dir: into })), 10 * 60_000)
    : await run({ file: "tar", args: ["-xzf", file, "-C", into, "--no-same-owner"] }, 10 * 60_000);
  if (ran.code !== 0) throw new Error(`Unpacking the update failed: ${(ran.stderr || ran.stdout).trim().split(/\r?\n/).slice(-2).join(" ")}`);
  const top = readdirSync(into);
  if (top.length !== 1) throw new Error("The update package should hold one folder.");
  const folder = join(into, top[0]);
  const packaged = readFileSync(join(folder, "VERSION"), "utf8").trim();
  if (packaged !== version) throw new Error(`The package says it is ${packaged}, not ${version}.`);
  return folder;
}

function say(line: string): void {
  console.log(line);
}

/**
 * `invid-voice update run`. Checks the feed, and when an update is due
 * downloads, checks and unpacks it. On Linux it then runs the package's
 * install.sh and reports the outcome. On Windows it prints "ready <folder>"
 * and "target <version>" for update.ps1, which runs install.ps1 from outside
 * the program folder (the installer stops everything running from there) and
 * reports through `update finish`.
 */
export async function runUpdate(options: { dataDir: string; force: boolean; fetchImpl?: typeof fetch }): Promise<number> {
  const os = platform();
  const key = packageKey(os);
  if (!key) return fail("Updates are published for 64-bit Windows and Linux only.");
  if (!(await isElevated())) return fail(os === "windows" ? "Run this elevated, or use the tray's Check for updates." : "Run this as root: sudo invid-voice update run");
  if (os === "windows" && !installedLayout()) return fail("This copy was not installed from the Windows package, so it cannot update itself.");
  if (os === "linux" && !existsSync("/opt/invid-voice/invid-voice")) return fail("This copy was not installed from the Linux package, so it cannot update itself.");

  const paths = updatePaths(options.dataDir);
  const current = currentVersion();
  const previous = readStatus(paths);
  const request = readRequest(paths);
  const now = Date.now();
  const base = { current, latest: previous?.latest ?? null, target: previous?.target ?? null, checkedAt: previous?.checkedAt ?? null };
  writeStatus(paths, { ...base, state: "checking", message: "", at: now });

  let manifest: Manifest;
  try {
    manifest = await fetchManifest(options.fetchImpl);
  } catch (error) {
    // A failed check changes nothing; show it, keep the last result otherwise.
    writeStatus(paths, { ...base, state: previous?.state === "checking" || !previous ? "failed" : previous.state, message: `Checking for updates failed: ${(error as Error).message}`, at: Date.now() });
    return 1;
  }
  const checked = { ...base, latest: manifest.version, checkedAt: Date.now() };
  const decision = decide({ manifest, current, key, request, previous, now, force: options.force });
  if (request.check || request.install) writeRequest(paths, { check: 0, install: 0 });

  if (decision.action === "current") {
    writeStatus(paths, { ...checked, state: "current", message: "", at: Date.now() });
    say(`Invid Voice Server ${current} is up to date.`);
    return 0;
  }
  if (decision.action === "available") {
    writeStatus(paths, { ...checked, state: "available", message: "", at: Date.now() });
    say(`Version ${decision.version} is available. Updates are not installed automatically on this server.`);
    return 0;
  }
  if (decision.action === "held") {
    writeStatus(paths, { ...checked, state: "failed", target: decision.version, message: previous?.message ?? "", at: previous?.at ?? Date.now() });
    say(`The update to ${decision.version} failed recently; it is tried again a day later, or now with Install now.`);
    return 0;
  }

  const target = decision.version;
  const staging = paths.staging ?? mkdtempSync(join(tmpdir(), "invid-voice-update-"));
  try {
    if (paths.staging) {
      rmSync(staging, { recursive: true, force: true });
      mkdirSync(staging, { recursive: true });
    }
    writeStatus(paths, { ...checked, state: "downloading", target, message: "", at: Date.now() });
    say(`Downloading Invid Voice Server ${target}…`);
    const file = await download(decision.package, staging, options.fetchImpl);
    const folder = await unpack(file, staging, target);
    writeStatus(paths, { ...checked, state: "installing", target, message: "", at: Date.now() });
    if (os === "windows") {
      // update.ps1 takes it from here.
      say(`ready ${folder}`);
      say(`target ${target}`);
      return 0;
    }
    say(`Installing ${target}…`);
    const installed = await runInstaller(join(folder, "install.sh"));
    writeStatus(paths, { ...checked, state: installed.ok ? "done" : "failed", target, message: installed.ok ? "" : installed.message, at: Date.now() });
    if (!installed.ok) return fail(`Installing ${target} failed: ${installed.message}`);
    say(`Updated to ${target}.`);
    return 0;
  } catch (error) {
    writeStatus(paths, { ...checked, state: "failed", target, message: (error as Error).message, at: Date.now() });
    return fail((error as Error).message);
  } finally {
    if (!paths.staging) rmSync(staging, { recursive: true, force: true });
  }
}

/** Linux: the package's installer, with its output in the journal. */
function runInstaller(script: string): Promise<{ ok: boolean; message: string }> {
  return new Promise((resolve) => {
    const child = execFile("/bin/sh", [script], { timeout: 20 * 60_000, maxBuffer: 16 * 1024 * 1024 }, (error, stdout, stderr) => {
      const tail = `${stderr || stdout}`.trim().split(/\r?\n/).slice(-3).join(" ");
      resolve({ ok: !error, message: error ? tail || error.message : "" });
    });
    child.stdout?.pipe(process.stdout);
    child.stderr?.pipe(process.stderr);
  });
}

/** `invid-voice update finish --target <version> --result ok|failed`: update.ps1's report. */
export function finishUpdate(options: { dataDir: string; target: string | undefined; result: string | undefined; message?: string }): number {
  if (!options.target || !STABLE.test(options.target) || (options.result !== "ok" && options.result !== "failed")) return fail("Usage: invid-voice update finish --target <version> --result ok|failed");
  const paths = updatePaths(options.dataDir);
  const previous = readStatus(paths);
  const current = currentVersion();
  const ok = options.result === "ok" && current === options.target;
  writeStatus(paths, {
    state: ok ? "done" : "failed",
    current,
    latest: previous?.latest ?? options.target,
    target: options.target,
    message: ok ? "" : options.message || `The installer did not finish; version ${current} is running. See the update log in the logs folder.`,
    checkedAt: previous?.checkedAt ?? null,
    at: Date.now(),
  });
  return ok ? 0 : 1;
}

function fail(message: string): number {
  console.error(message);
  return 1;
}

// ---------------------------------------------------------------------------
// For the panel (inside the running server, without privileges)

export interface UpdateInfo {
  current: string;
  /** Installed from a release package, so it can update itself. */
  packaged: boolean;
  auto: boolean;
  status: UpdateStatus | null;
  /** Whether the panel can start a check now, and if not, why. */
  checkNow: { available: boolean; reason: string };
}

function packaged(): boolean {
  const os = platform();
  if (os === "windows") return Boolean(installedLayout());
  return os === "linux" && existsSync("/opt/invid-voice/invid-voice") && appRoot.startsWith("/opt/invid-voice");
}

function checkNowAvailability(): UpdateInfo["checkNow"] {
  if (!packaged()) return { available: false, reason: "Updates install only on a server installed from a release package." };
  if (platform() === "windows" && process.env.INVID_VOICE_RUN !== "service") {
    return { available: false, reason: "In tray mode, use Check for updates in the tray icon's menu (Windows asks for administrator rights)." };
  }
  return { available: true, reason: "" };
}

export function updateInfo(dataDir: string, auto: boolean): UpdateInfo {
  const current = currentVersion();
  return { current, packaged: packaged(), auto, status: readStatus(updatePaths(dataDir)), checkNow: checkNowAvailability() };
}

/** Passes the setting to the privileged side. Never fatal. */
export function syncAutoUpdate(dataDir: string, auto: boolean): void {
  if (!packaged()) return;
  try {
    writeRequest(updatePaths(dataDir), { auto });
  } catch {
    // The data folder is not writable here; the privileged side then installs automatically.
  }
}

/** The panel's Check now (and Install now, which installs even with automatic updates off). */
export async function requestUpdate(dataDir: string, install: boolean): Promise<void> {
  const availability = checkNowAvailability();
  if (!availability.available) throw new HttpError(409, "invalid", availability.reason);
  const paths = updatePaths(dataDir);
  const status = readStatus(paths);
  if (status && (status.state === "checking" || status.state === "downloading" || status.state === "installing") && Date.now() - status.at < REQUEST_TTL_MS) {
    throw new HttpError(409, "invalid", "An update check is already under way.");
  }
  writeRequest(paths, install ? { install: Date.now(), check: Date.now() } : { check: Date.now() });
  // Linux: the write itself starts the update unit. Windows (service mode, so
  // this runs as SYSTEM): start the task.
  if (platform() === "windows") {
    const ran = await run(windows.schtasks("/Run", "/TN", UPDATE_TASK), 30_000);
    if (ran.code !== 0) throw new HttpError(500, "invalid", `Windows would not start the update task (${(ran.stderr || ran.stdout).trim()}).`);
  }
}

