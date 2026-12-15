// Promotes reviewed Release packages artifacts from the release machine.
// --fixture writes only the signed envelope to the named local file.
// --preflight checks artifacts, credentials and current feeds without publishing.
// --signed supplies the exact envelope rehearsed on the disposable guests.
import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { BRIDGE, PACKAGE_KEYS, compareVersions, publicationTargets, publicKey, readFeed, signFeed, UPDATE_ORIGIN, type Manifest } from "../src/updater.ts";
import { root } from "./fetch.ts";

const BUCKET = "invid-desktop-updates";
const PREFIX = "voice-server";
const REPOSITORY = "Nuklez16/invid-voice-server";
const LATEST = "latest.json";
const STABLE = "stable-v1.json";
const { values: args } = parseArgs({ options: {
  artifacts: { type: "string" }, fixture: { type: "string" }, preflight: { type: "boolean" },
  signed: { type: "string" }, github: { type: "boolean" }, notes: { type: "string" },
} });
if ((args.fixture && (args.signed || args.preflight || args.github)) || (args.notes && !args.github)) {
  throw new Error("Use --fixture on its own with --artifacts. Use --notes with --github.");
}
if (!args.fixture && !args.preflight && !args.signed) throw new Error("Use --signed with the rehearsed envelope to publish.");

function loadEnv(path: string): Record<string, string> {
  if (!existsSync(path)) throw new Error(`No release env file at ${path}. Set INVID_RELEASE_ENV to its path.`);
  if (statSync(path).mode & 0o077) throw new Error(`${path} can be read by other users; chmod 600 it first.`);
  const values: Record<string, string> = {};
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const match = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (match) values[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
  }
  values.R2_ACCOUNT_ID ||= values.UPDATE_R2_ACCOUNT_ID ?? "";
  values.R2_ACCESS_KEY_ID ||= values.UPDATE_R2_ACCESS_KEY_ID || values.AWS_ACCESS_KEY_ID || "";
  values.R2_SECRET_ACCESS_KEY ||= values.UPDATE_R2_SECRET_ACCESS_KEY || values.AWS_SECRET_ACCESS_KEY || "";
  const required = ["INVID_SERVER_UPDATE_KEY"];
  if (!args.fixture) required.push("R2_ACCOUNT_ID", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY");
  for (const name of required) if (!values[name]) throw new Error(`${name} is empty in ${path}.`);
  return values;
}

const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version: string };
const [target, legacyTarget] = publicationTargets(version);
if (target !== STABLE || legacyTarget) throw new Error("This publisher promotes native releases to stable-v1.json.");
const directory = resolve(args.artifacts ?? join(root, "dist"));
const notes = args.notes ? resolve(args.notes) : null;
const archive = (suffix: string) => join(directory, `invid-voice-server-${version}-${suffix}`);
const files = [archive("linux-x64.tar.gz"), archive("win-x64.zip"), archive("win-x64-setup.exe")];
const sumsFile = join(directory, "SHA256SUMS");
const commit = readFileSync(join(directory, "BUILD_COMMIT"), "utf8").trim();
if (!/^[a-f0-9]{40}$/.test(commit)) throw new Error("The package artifact is missing its build commit.");
const hashes = new Map(files.map(file => [basename(file), sha256(readFileSync(file))]));
const sums = readFileSync(sumsFile);
if (sums.toString("utf8") !== [...hashes].map(([name, digest]) => `${digest}  ${name}\n`).join("")) {
  throw new Error("The reviewed SHA256SUMS does not match the three release assets.");
}
const packages: Manifest["packages"] = {};
for (const key of PACKAGE_KEYS) {
  const file = key === "win-x64" ? files[1] : files[0];
  const name = basename(file);
  packages[key] = { url: `${UPDATE_ORIGIN}${version}/${name}`, size: statSync(file).size, sha256: hashes.get(name)! };
}

const env = loadEnv(process.env.INVID_RELEASE_ENV || "/root/.config/invid/release.env");
const privateKey = createPrivateKey(Buffer.from(env.INVID_SERVER_UPDATE_KEY, "base64").toString("utf8"));
if (!createPublicKey(privateKey).equals(publicKey())) throw new Error("The release key does not match the installed updater's public key.");
const samePackages = (manifest: Manifest) => JSON.stringify(manifest.packages) === JSON.stringify(packages);
const signed = args.signed ? readFileSync(args.signed, "utf8") : null;
if (signed !== null) {
  const manifest = readFeed(signed);
  if (manifest.version !== version || !samePackages(manifest)) throw new Error("The rehearsed envelope describes different packages.");
}

if (args.fixture) {
  const manifest: Manifest = { version, published: new Date().toISOString(), packages };
  const text = `${JSON.stringify(signFeed(manifest, privateKey), null, 2)}\n`;
  readFeed(text);
  writeFileSync(args.fixture, text, { flag: "wx", mode: 0o600 });
  console.log(`Signed ${version} package metadata for build ${commit}.`);
} else {
  await publish();
}

async function publish(): Promise<void> {
  const awsEnv = { ...process.env, AWS_ACCESS_KEY_ID: env.R2_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY: env.R2_SECRET_ACCESS_KEY,
    AWS_DEFAULT_REGION: "auto", AWS_REQUEST_CHECKSUM_CALCULATION: "WHEN_REQUIRED", AWS_RESPONSE_CHECKSUM_VALIDATION: "WHEN_REQUIRED" };
  const endpoint = `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const aws = (...command: string[]) => execFileSync("aws", ["--endpoint-url", endpoint, "--output", "json", "s3api", ...command],
    { env: awsEnv, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const gh = (...command: string[]) => execFileSync("gh", [...command, "--repo", REPOSITORY],
    { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const scratch = mkdtempSync(join(tmpdir(), "invid-voice-publish-"));
  function getObject(name: string): { bytes: Buffer; etag: string } | null {
    const local = join(scratch, "object");
    try {
      const { ETag: etag } = JSON.parse(aws("get-object", "--bucket", BUCKET, "--key", `${PREFIX}/${name}`, local)) as { ETag: string };
      if (!etag) throw new Error(`R2 returned no ETag for ${name}.`);
      return { bytes: readFileSync(local), etag };
    } catch (error) {
      if (/\((?:404|NoSuchKey|NotFound)\)/.test(String((error as { stderr?: string }).stderr))) return null;
      throw error;
    } finally {
      rmSync(local, { force: true });
    }
  }
  function putObject(name: string, local: string, type: string, cacheControl: string, condition: string, etag: string): void {
    aws("put-object", "--bucket", BUCKET, "--key", `${PREFIX}/${name}`, "--body", local, "--content-type", type,
      "--cache-control", cacheControl, condition, etag);
  }
  async function publicBytes(name: string): Promise<Buffer> {
    const response = await fetch(`${UPDATE_ORIGIN}${name}?check=${Date.now()}`, { signal: AbortSignal.timeout(120_000), redirect: "error" });
    if (!response.ok) throw new Error(`Public readback failed for ${name} (HTTP ${response.status}).`);
    return Buffer.from(await response.arrayBuffer());
  }
  const tag = `v${version}`;
  const releaseFiles = [...files, sumsFile];
  const releaseHashes = new Map(hashes).set("SHA256SUMS", sha256(sums));
  function githubRelease(): { isDraft: boolean; assets: { name: string }[] } | null {
    try {
      return JSON.parse(gh("release", "view", tag, "--json", "isDraft,assets"));
    } catch (error) {
      if (String((error as { stderr?: string }).stderr).trim() === "release not found") return null;
      throw error;
    }
  }
  function checkGitHubAssets(release: NonNullable<ReturnType<typeof githubRelease>>): string[] {
    const download = mkdtempSync(join(scratch, "github-"));
    const names = new Set<string>();
    for (const { name } of release.assets) {
      if (!releaseHashes.has(name) || names.has(name)) throw new Error(`Unexpected GitHub release asset ${name}.`);
      names.add(name);
      gh("release", "download", tag, "--pattern", name, "--dir", download);
      if (sha256(readFileSync(join(download, name))) !== releaseHashes.get(name)) throw new Error(`GitHub release asset ${name} differs from the review.`);
    }
    return releaseFiles.filter(file => !names.has(basename(file)));
  }
  try {
    // Compare the live public response with authenticated storage before preparing any writes.
    const legacy = getObject(LATEST);
    const stable = getObject(STABLE);
    if (!legacy || !stable || readFeed(legacy.bytes.toString("utf8")).version !== BRIDGE) {
      throw new Error("Expected the live signed 1.0.0 bridge and an existing stable-v1 feed.");
    }
    for (const [name, stored] of [[LATEST, legacy], [STABLE, stable]] as const) {
      if (!(await publicBytes(name)).equals(stored.bytes)) throw new Error(`Public and stored ${name} differ.`);
    }
    const current = readFeed(stable.bytes.toString("utf8"));
    const order = compareVersions(version, current.version);
    if (order < 0 || (order === 0 && (!samePackages(current) || (signed !== null && signed !== stable.bytes.toString("utf8"))))) {
      throw new Error(`Stable already serves ${current.version} with a newer version or a different envelope.`);
    }
    const absent = new Set<string>();
    for (const file of files) {
      const name = basename(file);
      const present = getObject(`${version}/${name}`);
      if (present && sha256(present.bytes) !== hashes.get(name)) throw new Error(`The immutable R2 object ${name} already has different bytes.`);
      if (!present) absent.add(name);
    }
    let release: ReturnType<typeof githubRelease> = null;
    let missing = releaseFiles;
    if (args.github) {
      const ref = `refs/tags/${tag}`;
      const refs = execFileSync("git", ["ls-remote", "--tags", `https://github.com/${REPOSITORY}.git`, ref, `${ref}^{}`],
        { cwd: root, encoding: "utf8" });
      const commits = new Map(refs.trim().split("\n").filter(Boolean).map(line => {
        const [hash, name] = line.split("\t");
        return [name, hash];
      }));
      if ((commits.get(`${ref}^{}`) ?? commits.get(ref)) !== commit) throw new Error(`${tag} must point to the reviewed build ${commit}.`);
      release = githubRelease();
      if (release) {
        missing = checkGitHubAssets(release);
        if (!release.isDraft && missing.length) throw new Error("The published GitHub release is missing reviewed assets.");
      }
      if (notes) readFileSync(notes);
    }
    console.log(`Verified ${version} artifacts from ${commit}, the signing key and public feeds (${BRIDGE}, ${current.version}).`);
    if (args.preflight) return;
    if (!signed) throw new Error("A signed envelope is required to promote.");

    for (const file of files) {
      const name = basename(file);
      const object = `${version}/${name}`;
      if (absent.has(name)) {
        const bytes = readFileSync(file);
        if (sha256(bytes) !== hashes.get(name)) throw new Error(`The local artifact ${name} changed after preflight.`);
        const verified = join(scratch, name);
        writeFileSync(verified, bytes, { flag: "wx", mode: 0o600 });
        putObject(object, verified, "application/octet-stream", "public,max-age=31536000,immutable", "--if-none-match", "*");
      }
      const digest = hashes.get(name);
      const stored = getObject(object);
      if (!stored || sha256(stored.bytes) !== digest || sha256(await publicBytes(object)) !== digest) {
        throw new Error(`Stored and public readback failed for ${object}.`);
      }
    }
    if (args.github) {
      if (!release) gh("release", "create", tag, "--verify-tag", "--draft", "--title", `Invid Voice Server ${version}`,
        ...(notes ? ["--notes-file", notes] : ["--generate-notes"]));
      if (missing.length) gh("release", "upload", tag, ...missing);
      const updated = githubRelease();
      if (!updated || checkGitHubAssets(updated).length) throw new Error(`GitHub release ${tag} assets did not verify.`);
      if (updated.isDraft) gh("release", "edit", tag, "--draft=false", "--prerelease=false", "--latest", ...(notes ? ["--notes-file", notes] : []));
      if (githubRelease()?.isDraft !== false) throw new Error(`GitHub release ${tag} is still a draft.`);
      console.log(`Verified published GitHub release ${tag}.`);
    }
    const unchanged = getObject(LATEST);
    if (!unchanged?.bytes.equals(legacy.bytes) || !(await publicBytes(LATEST)).equals(legacy.bytes)) {
      throw new Error("The legacy feed changed during promotion.");
    }
    if (order !== 0) {
      const file = join(scratch, STABLE);
      writeFileSync(file, signed);
      putObject(STABLE, file, "application/json", "no-store", "--if-match", stable.etag);
    }
    const confirmed = getObject(STABLE);
    const currentLegacy = getObject(LATEST);
    if (confirmed?.bytes.toString("utf8") !== signed || (await publicBytes(STABLE)).toString("utf8") !== signed ||
        !currentLegacy?.bytes.equals(legacy.bytes) || !(await publicBytes(LATEST)).equals(legacy.bytes)) {
      throw new Error("Public or authenticated feed readback changed unexpectedly.");
    }
    console.log(`Verified ${UPDATE_ORIGIN}${STABLE} at ${version} and ${LATEST} at ${BRIDGE}.`);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
