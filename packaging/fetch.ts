// Downloads the third-party binaries a package bundles, each checked against
// a pinned SHA-256.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cache = join(root, ".cache");

const WINSW = "2.12.0";

/** To update a version, change it above and replace its checksums from the publisher's list. */
export const DOWNLOADS = {
  "winsw-win-x64": {
    url: `https://github.com/winsw/winsw/releases/download/v${WINSW}/WinSW-x64.exe`,
    sha256: "05b82d46ad331cc16bdc00de5c6332c1ef818df8ceefcd49c726553209b3a0da",
  },
} as const;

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
