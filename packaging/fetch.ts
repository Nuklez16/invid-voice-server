// Downloads the third-party binaries a package bundles, each checked against
// a pinned SHA-256. `node packaging/fetch.ts livekit` puts livekit-server for
// this machine in bin/, which is all development and the tests need.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { unzip } from "./zip.ts";

export const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cache = join(root, ".cache");

const LIVEKIT = "1.14.0";
const NODE = "24.22.1";
const WINSW = "2.12.0";

/** To update a version, change it above and replace its checksums from the publisher's list. */
export const DOWNLOADS = {
  "livekit-linux-x64": {
    url: `https://github.com/livekit/livekit/releases/download/v${LIVEKIT}/livekit_${LIVEKIT}_linux_amd64.tar.gz`,
    sha256: "9e1e8fccab70d0b5c0c9a507e94d0935fa8aead7aeef9bb4140a1127a1af793b",
  },
  "livekit-win-x64": {
    url: `https://github.com/livekit/livekit/releases/download/v${LIVEKIT}/livekit_${LIVEKIT}_windows_amd64.zip`,
    sha256: "9cb9013805b0f44dc03407661a966880decc49b360c62d140357ab6b09842d1e",
  },
  "node-linux-x64": {
    url: `https://nodejs.org/dist/v${NODE}/node-v${NODE}-linux-x64.tar.xz`,
    sha256: "6c172a9ab6718f7b801fb5a7bd486af2ee5e32758086a04b84fcce2aa77095e6",
  },
  "node-win-x64": {
    url: `https://nodejs.org/dist/v${NODE}/win-x64/node.exe`,
    sha256: "d702daa815eabbff763c7d3808e235cf031cf2ca70211b56847bc72f51e240e5",
  },
  "winsw-win-x64": {
    url: `https://github.com/winsw/winsw/releases/download/v${WINSW}/WinSW-x64.exe`,
    sha256: "05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da",
  },
} as const;

export const NODE_VERSION = NODE;

/** The verified download, from the cache when it is already there. */
export async function download(name: keyof typeof DOWNLOADS): Promise<Buffer> {
  const { url, sha256 } = DOWNLOADS[name];
  const file = cachePath(name);
  const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");
  if (existsSync(file)) {
    const data = readFileSync(file);
    if (digest(data) === sha256) return data;
  }
  console.log(`Downloading ${url}`);
  const response = await fetch(url, { redirect: "follow" });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const data = Buffer.from(await response.arrayBuffer());
  if (digest(data) !== sha256) throw new Error(`${url}: checksum mismatch (got ${digest(data)})`);
  mkdirSync(cache, { recursive: true });
  writeFileSync(file, data);
  return data;
}

/** Where a verified download sits in the cache. */
export function cachePath(name: keyof typeof DOWNLOADS): string {
  const { url, sha256 } = DOWNLOADS[name];
  return join(cache, `${sha256.slice(0, 12)}-${url.split("/").pop()}`);
}

/** One file out of a .tar.gz or .tar.xz download, using the system tar. */
export async function fromTar(name: keyof typeof DOWNLOADS, member: string): Promise<Buffer> {
  await download(name);
  return execFileSync("tar", ["-xOf", cachePath(name), member], { maxBuffer: 512 * 1024 * 1024 });
}

export async function livekitBinary(platform: "linux" | "win"): Promise<Buffer> {
  if (platform === "linux") return fromTar("livekit-linux-x64", "livekit-server");
  const entry = unzip(await download("livekit-win-x64")).find((item) => item.name === "livekit-server.exe");
  if (!entry) throw new Error("livekit-server.exe is not in the Windows download");
  return entry.data;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv[2] !== "livekit") throw new Error("Usage: node packaging/fetch.ts livekit");
  if (process.arch !== "x64" || (process.platform !== "linux" && process.platform !== "win32")) {
    throw new Error("Only linux-x64 and win-x64 are fetched here. Install livekit-server yourself and set LIVEKIT_BINARY.");
  }
  const windows = process.platform === "win32";
  const target = join(root, "bin", windows ? "livekit-server.exe" : "livekit-server");
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, await livekitBinary(windows ? "win" : "linux"));
  if (!windows) chmodSync(target, 0o755);
  console.log(`livekit-server ${LIVEKIT} is in ${target}`);
}
