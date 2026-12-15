import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { root } from "./fetch.ts";

const LINUX = "x86_64-unknown-linux-gnu";
const WINDOWS_GNU = "x86_64-pc-windows-gnu";

/**
 * Builds the native workspace for release and returns the folder the programs
 * are in. With INVID_VOICE_SYSROOT naming a Debian 12 sysroot
 * (packaging/sysroot.sh), Linux programs are compiled and linked against it,
 * so they run on Debian 12 when built on something newer; the C compiler
 * needs it as well as the linker, or AWS-LC picks up newer C library calls.
 */
export function cargoRelease(target: string, ...args: string[]): string {
  const sysroot = target === LINUX ? process.env.INVID_VOICE_SYSROOT : undefined;
  // Kept apart from programs compiled against this machine's own headers.
  const dir = join(root, "native", "target", ...(sysroot ? ["debian12"] : []));
  const env: NodeJS.ProcessEnv = { ...process.env };
  // The Windows program ships without its symbols (they are most of its size).
  if (target.includes("windows")) env.CARGO_PROFILE_RELEASE_STRIP = "symbols";
  if (target === WINDOWS_GNU) {
    // The Ubuntu 22.04 MinGW headers otherwise hide Win32 APIs used by AWS-LC.
    const flags = env.CFLAGS_x86_64_pc_windows_gnu ?? env.CFLAGS ?? "";
    env.CFLAGS_x86_64_pc_windows_gnu = `${flags} -D_WIN32_WINNT=0x0A00`.trim();
  }
  if (sysroot) {
    if (!existsSync(join(sysroot, "usr", "include", "stdio.h"))) throw new Error(`${sysroot} is not a sysroot; make one with packaging/sysroot.sh.`);
    env.CFLAGS_x86_64_unknown_linux_gnu = `--sysroot=${sysroot}`;
    env.CXXFLAGS_x86_64_unknown_linux_gnu = `--sysroot=${sysroot}`;
    // The compiler searches its own folders first, which hold this machine's
    // C library; name the sysroot's so the link is against Debian 12's.
    const lib = join(sysroot, "usr", "lib", "x86_64-linux-gnu");
    const link = [`--sysroot=${sysroot}`, `-B${lib}`, `-L${lib}`, `-L${join(sysroot, "lib", "x86_64-linux-gnu")}`];
    env.CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS = link.map((arg) => `-C link-arg=${arg}`).join(" ");
  }
  execFileSync("cargo", ["build", "--release", "--locked", "--manifest-path", "native/Cargo.toml", ...args,
    "--target", target, "--target-dir", dir], { cwd: root, stdio: "inherit", env });
  return join(dir, target, "release");
}

export function relayBinary(platform: "linux" | "win"): Buffer {
  const windows = platform === "win";
  const target = windows
    ? process.platform === "win32" ? "x86_64-pc-windows-msvc" : WINDOWS_GNU
    : LINUX;
  return readFileSync(join(cargoRelease(target), windows ? "invid-relay.exe" : "invid-relay"));
}

/** The native server for Linux: native/control's invid-voice. */
export function nativeServer(): string {
  return join(cargoRelease(LINUX, "-p", "invid-control", "--bin", "invid-voice"), "invid-voice");
}

/**
 * The native server for Windows, invid-voice.exe: built with MSVC on Windows,
 * else with MinGW-w64 (Debian: apt install gcc-mingw-w64-x86-64; rustup
 * target add x86_64-pc-windows-gnu). It needs only DLLs every Windows has.
 */
export function windowsServer(): string {
  const target = process.platform === "win32" ? "x86_64-pc-windows-msvc" : WINDOWS_GNU;
  return join(cargoRelease(target, "-p", "invid-control", "--bin", "invid-voice"), "invid-voice.exe");
}

/** The version the native programs call themselves: native/control's own. */
export function nativeVersion(): string {
  const manifest = readFileSync(join(root, "native", "control", "Cargo.toml"), "utf8");
  const found = /^version\s*=\s*"([^"]+)"/m.exec(manifest);
  if (!found) throw new Error("native/control/Cargo.toml names no version.");
  return found[1];
}

if (import.meta.main) {
  const windows = process.platform === "win32";
  mkdirSync(join(root, "bin"), { recursive: true });
  writeFileSync(join(root, "bin", windows ? "invid-relay.exe" : "invid-relay"),
    relayBinary(windows ? "win" : "linux"), { mode: 0o755 });
}
