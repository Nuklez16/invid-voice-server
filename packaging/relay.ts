import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { root } from "./fetch.ts";

export function relayBinary(platform: "linux" | "win"): Buffer {
  const windows = platform === "win";
  const target = windows
    ? process.platform === "win32" ? "x86_64-pc-windows-msvc" : "x86_64-pc-windows-gnu"
    : "x86_64-unknown-linux-gnu";
  const dir = join(root, "native", "target");
  execFileSync("cargo", ["build", "--release", "--locked", "--manifest-path", "native/Cargo.toml",
    "--target", target, "--target-dir", dir], { cwd: root, stdio: "inherit" });
  return readFileSync(join(dir, target, "release", windows ? "invid-relay.exe" : "invid-relay"));
}

if (import.meta.main) {
  const windows = process.platform === "win32";
  mkdirSync(join(root, "bin"), { recursive: true });
  writeFileSync(join(root, "bin", windows ? "invid-relay.exe" : "invid-relay"),
    relayBinary(windows ? "win" : "linux"), { mode: 0o755 });
}
