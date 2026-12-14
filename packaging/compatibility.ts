// Debian 12 has glibc 2.36. Check the actual ELF version requirements, including
// native dependencies linked into the relay, before creating a distributable.
import { execFileSync } from "node:child_process";

export function checkGlibc(report: string): void {
  const versions = [...report.matchAll(/\bName:\s+GLIBC_(\d+)\.(\d+)(?:\.\d+)?\s/g)];
  if (!versions.length) throw Error("Cannot identify the package's glibc requirements.");
  for (const [, major, minor] of versions) {
    if (Number(major) !== 2 || Number(minor) > 36)
      throw Error(`GLIBC_${major}.${minor} exceeds Debian 12's glibc 2.36. Rebuild on Debian 12 or an equivalent sysroot.`);
  }
}

export function checkLinuxBinary(path: string): void {
  checkGlibc(execFileSync("readelf", ["--wide", "--version-info", path], {
    env: { ...process.env, LC_ALL: "C" }, encoding: "utf8",
  }));
}
