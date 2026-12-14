// Publishes the packages in dist/ as a signed update, from this machine:
//
//   npm run package && node packaging/publish.ts [--github]
//
// Reads the release credentials from an env file (INVID_RELEASE_ENV, by
// default /root/.config/invid/release.env): R2_ACCOUNT_ID, R2_ACCESS_KEY_ID,
// R2_SECRET_ACCESS_KEY for the bucket behind updates.invid.au, and
// INVID_SERVER_UPDATE_KEY, the Ed25519 signing key (PKCS#8 PEM, base64).
//
// Each package goes to voice-server/<version>/ and is read back and checked;
// the signed feeds are written last, with legacy clients held at 1.0.0. A version that is
// not newer than the one published is refused, as is a different package
// under a version already published. Servers check the signature against the
// public key in src/updater.ts, so this refuses a key that does not match it.
// --github also creates the GitHub release v<version> with the packages and
// SHA256SUMS (with gh, not Actions); --notes <file> gives it its notes.

import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { BRIDGE, publicationTargets, compareVersions, publicKey, readFeed, signFeed, UPDATE_ORIGIN, type Manifest, type PackageKey } from "../src/updater.ts";
import { root } from "./fetch.ts";

const BUCKET = "invid-desktop-updates";
const PREFIX = "voice-server";

function loadEnv(path: string): Record<string, string> {
  if (!existsSync(path)) throw new Error(`No release env file at ${path}. Set INVID_RELEASE_ENV to its path.`);
  const mode = statSync(path).mode & 0o077;
  if (mode) throw new Error(`${path} can be read by other users; chmod 600 it first.`);
  const values: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const match = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (match && !line.trimStart().startsWith("#")) values[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
  }
  // An R2 API token's keys. The GitHub secrets' names (UPDATE_R2_*) and AWS_* work too.
  values.R2_ACCOUNT_ID ||= values.UPDATE_R2_ACCOUNT_ID ?? "";
  values.R2_ACCESS_KEY_ID ||= values.UPDATE_R2_ACCESS_KEY_ID || values.AWS_ACCESS_KEY_ID || "";
  values.R2_SECRET_ACCESS_KEY ||= values.UPDATE_R2_SECRET_ACCESS_KEY || values.AWS_SECRET_ACCESS_KEY || "";
  for (const name of ["R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "INVID_SERVER_UPDATE_KEY"]) {
    if (!values[name]) throw new Error(`${name} is empty in ${path}.`);
  }
  return values;
}

const sha256 = (file: string) => createHash("sha256").update(readFileSync(file)).digest("hex");

const env = loadEnv(process.env.INVID_RELEASE_ENV || "/root/.config/invid/release.env");
// R2 takes the S3 protocol, so uploads go through the AWS CLI pointed at R2,
// which reads the keys as AWS_*. Nothing goes to Amazon.
const awsEnv = { ...process.env, AWS_ACCESS_KEY_ID: env.R2_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: env.R2_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION: "auto", AWS_REQUEST_CHECKSUM_CALCULATION: "WHEN_REQUIRED", AWS_RESPONSE_CHECKSUM_VALIDATION: "WHEN_REQUIRED" };
const endpoint = `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
const aws = (...args: string[]) => execFileSync("aws", ["--endpoint-url", endpoint, ...args], { env: awsEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });

const privateKey = createPrivateKey(Buffer.from(env.INVID_SERVER_UPDATE_KEY, "base64").toString("utf8"));
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const files: Record<PackageKey, string> = {
  "win-x64": join(root, "dist", `invid-voice-server-${version}-win-x64.zip`),
  "linux-x64": join(root, "dist", `invid-voice-server-${version}-linux-x64.tar.gz`),
};
// Setup.exe goes with the release for people to download; servers update from the zip.
const setup = join(root, "dist", `invid-voice-server-${version}-win-x64-setup.exe`);
for (const file of Object.values(files)) if (!existsSync(file)) throw new Error(`Missing ${file}. Run npm run package first.`);
if (!existsSync(setup)) throw new Error(`Missing ${setup}. Install NSIS (apt install nsis) and run npm run package again.`);

const scratch = mkdtempSync(join(tmpdir(), "invid-voice-publish-"));
try {
  const targets = publicationTargets(version);
  function existing(name: string): Manifest | null {
    try {
      aws("s3", "cp", `s3://${BUCKET}/${PREFIX}/${name}`, join(scratch, "current.json"), "--only-show-errors");
    } catch (error) {
      const text = String((error as { stderr?: string }).stderr ?? (error as Error).message);
      if (/\(404\)|Not Found|does not exist/i.test(text)) return null;
      throw new Error(`Could not read the published feed: ${text.trim()}`);
    }
    return readFeed(readFileSync(join(scratch, "current.json"), "utf8"));
  }
  const legacy = existing("latest.json");
  const stable = existing("stable-v1.json");
  if (version !== BRIDGE && legacy?.version !== BRIDGE)
    throw new Error("The legacy feed must offer signed 1.0.0 before native publication.");
  const published = stable ?? legacy;

  const packages: Manifest["packages"] = {};
  for (const [key, file] of Object.entries(files) as [PackageKey, string][]) {
    packages[key] = { url: `${UPDATE_ORIGIN}${version}/${basename(file)}`, size: statSync(file).size, sha256: sha256(file) };
  }
  for (const published of [legacy, stable]) {
    if (!published) continue;
    const order = compareVersions(version, published.version);
    const same = order === 0 && JSON.stringify(published.packages) === JSON.stringify(packages);
    if (order < 0 || (order === 0 && !same)) throw new Error(`The feed already has ${published.version}; bump the version to publish a new build.`);
    if (same) console.log(`${version} is already the published update; checking it again.`);
  }

  for (const file of [...Object.values(files), setup]) {
    const objectKey = `${PREFIX}/${version}/${basename(file)}`;
    console.log(`Uploading ${basename(file)}…`);
    aws("s3", "cp", file, `s3://${BUCKET}/${objectKey}`, "--content-type", "application/octet-stream", "--cache-control", "public,max-age=31536000,immutable", "--only-show-errors");
    const back = join(scratch, basename(file));
    aws("s3", "cp", `s3://${BUCKET}/${objectKey}`, back, "--only-show-errors");
    if (sha256(back) !== sha256(file)) throw new Error(`${objectKey} did not read back the same.`);
    rmSync(back);
  }

  const manifest: Manifest = { version, published: new Date().toISOString(), packages };
  const feed = signFeed(published && compareVersions(version, published.version) === 0 ? { ...manifest, published: published.published } : manifest, privateKey);
  const text = `${JSON.stringify(feed, null, 2)}\n`;
  // The servers' own check: this signature, the public key they carry.
  readFeed(text, publicKey());
  writeFileSync(join(scratch, "latest.json"), text);
  if (process.argv.includes("--github")) {
    const assets = [...Object.values(files), setup];
    const sums = assets.map((file) => `${sha256(file)}  ${basename(file)}`).join("\n") + "\n";
    const sumsFile = join(root, "dist", "SHA256SUMS");
    writeFileSync(sumsFile, sums);
    const tag = `v${version}`;
    let exists = true;
    try {
      execFileSync("gh", ["release", "view", tag], { cwd: root, stdio: "ignore" });
    } catch {
      exists = false;
    }
    if (exists) execFileSync("gh", ["release", "upload", tag, ...assets, sumsFile, "--clobber"], { cwd: root, stdio: "inherit" });
    else {
      // --notes <file> gives the release its notes; otherwise GitHub writes them.
      const at = process.argv.indexOf("--notes");
      const notes = at > 0 && process.argv[at + 1] ? ["--notes-file", process.argv[at + 1]] : ["--generate-notes"];
      execFileSync("gh", ["release", "create", tag, ...assets, sumsFile, "--verify-tag", "--latest", "--title", `Invid Voice Server ${version}`, ...notes], { cwd: root, stdio: "inherit" });
    }
    console.log(`GitHub release ${tag} has the packages and SHA256SUMS.`);
  }

  for (const name of targets) {
    aws("s3", "cp", join(scratch, "latest.json"), `s3://${BUCKET}/${PREFIX}/${name}`, "--content-type", "application/json", "--cache-control", "no-store", "--only-show-errors");
    aws("s3", "cp", `s3://${BUCKET}/${PREFIX}/${name}`, join(scratch, "published.json"), "--only-show-errors");
    if (readFileSync(join(scratch, "published.json"), "utf8") !== text) throw new Error("Published manifest did not read back the same.");
    console.log(`Published Invid Voice Server ${version} to ${UPDATE_ORIGIN}${name}`);
    const response = await fetch(`${UPDATE_ORIGIN}${name}?published=${Date.now()}`, { signal: AbortSignal.timeout(20_000), redirect: "error" });
    if (!response.ok || await response.text() !== text) throw new Error(`Public readback failed for ${name}.`);
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
