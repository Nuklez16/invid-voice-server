import { checkLinuxBinary } from "./compatibility.ts";
import { nativeServer, nativeVersion, windowsServer } from "./relay.ts";
// Builds the two release packages into dist/:
//   invid-voice-server-<version>-linux-x64.tar.gz   Debian 12/13
//   invid-voice-server-<version>-win-x64.zip        Windows 10/11, Server 2019+
//   invid-voice-server-<version>-win-x64-setup.exe  the same, as a setup wizard
// Both are the native server: one program (native/control's invid-voice,
// with the relay inside it), the built panel and the installer scripts; no
// Node runtime. The Windows package adds the service wrapper (WinSW) and the
// tray icon. The setup wizard (packaging/windows/setup/setup.nsi) runs
// install.ps1; it needs NSIS's makensis (Debian: apt install nsis) and is
// skipped, with a warning, without it. Building the Windows program off
// Windows needs MinGW-w64 (see windowsServer in relay.ts).
//
//   npm run package            both
//   npm run package -- linux   one

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { download, root } from "./fetch.ts";
import { writeTrayIcons } from "./icons.ts";
import { zip, type Entry } from "./zip.ts";

const dist = join(root, "dist");
const wanted = process.argv.slice(2).filter((name) => name === "linux" || name === "win");
const targets = wanted.length ? wanted : ["linux", "win"];

if (!existsSync(join(root, "panel", "dist", "index.html"))) throw new Error("Build the panel first: npm run build:panel");

function files(dir: string, base = dir): Entry[] {
  return readdirSync(dir).sort().flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path, base) : [{ name: relative(base, path), data: readFileSync(path) }];
  });
}

/** Setup.exe around the staged Windows package, when makensis is there. */
function buildSetup(stage: string, out: string, built: string): void {
  try {
    execFileSync("makensis", ["-VERSION"], { stdio: "ignore" });
  } catch {
    console.warn("Skipping the Windows setup wizard: makensis is not installed (Debian: apt install nsis).");
    return;
  }
  const setup = join(root, "packaging", "windows", "setup");
  execFileSync("makensis", [
    "-V2", "-INPUTCHARSET", "UTF8",
    `-DVERSION=${built}`, `-DFILEVERSION=${built.split("-")[0]}.0`, `-DPACKAGE_DIR=${stage}`, `-DSETUP_DIR=${setup}`, `-DOUTFILE=${out}`,
    join(setup, "setup.nsi"),
  ], { stdio: "inherit" });
  console.log(`dist/${relative(dist, out)}`);
}

// Other versions' packages in dist/ are left alone.
mkdirSync(dist, { recursive: true });
rmSync(join(dist, "stage"), { recursive: true, force: true });

if (targets.includes("linux")) {
  const program = nativeServer();
  checkLinuxBinary(program);
  // The package is the version the program says it is: the installer and the
  // updater both compare the two.
  const built = execFileSync(program, ["--version"], { encoding: "utf8" }).trim();
  const name = `invid-voice-server-${built}-linux-x64`;
  const stage = join(dist, "stage", name);
  mkdirSync(stage, { recursive: true });
  cpSync(program, join(stage, "invid-voice"));
  cpSync(join(root, "panel", "dist"), join(stage, "panel", "dist"), { recursive: true });
  for (const script of ["install.sh", "uninstall.sh", "invid-voice.service", "invid-voice-update.service", "invid-voice-update.timer", "invid-voice-update.path"]) {
    cpSync(join(root, "packaging", "linux", script), join(stage, script));
  }
  writeFileSync(join(stage, "VERSION"), `${built}\n`);
  // Do not carry the checkout's group-write bits or build times into the
  // installed program. Preserve executability on directories and binaries.
  execFileSync("tar", ["-czf", join(dist, `${name}.tar.gz`), "--owner=0", "--group=0",
    "--sort=name", "--mtime=@0", "--mode=u+rwX,go+rX,go-w", "-C", join(dist, "stage"), name]);
  console.log(`dist/${name}.tar.gz`);
}

if (targets.includes("win")) {
  const program = windowsServer();
  // The package is the version the program says it is: install.ps1 and the
  // updater both compare the two. Off Windows it cannot be run, so it is read
  // from where the program takes it.
  const built = process.platform === "win32"
    ? execFileSync(program, ["--version"], { encoding: "utf8" }).trim()
    : nativeVersion();
  const name = `invid-voice-server-${built}-win-x64`;
  const stage = join(dist, "stage", name);
  mkdirSync(stage, { recursive: true });
  cpSync(program, join(stage, "invid-voice.exe"));
  cpSync(join(root, "panel", "dist"), join(stage, "panel", "dist"), { recursive: true });
  writeFileSync(join(stage, "invid-voice-service.exe"), await download("winsw-win-x64"));
  for (const script of ["install.ps1", "folder.ps1", "uninstall.ps1", "update.ps1", "invid-voice.cmd", "invid-voice-service.xml"]) {
    cpSync(join(root, "packaging", "windows", script), join(stage, script));
  }
  // The tray icon: its script and its icons, drawn from the panel's logo.
  cpSync(join(root, "packaging", "windows", "tray", "tray.ps1"), join(stage, "tray", "tray.ps1"));
  writeTrayIcons(join(root, "panel", "src", "logo.svg"), join(stage, "tray"));
  writeFileSync(join(stage, "VERSION"), `${built}\r\n`);
  writeFileSync(join(dist, `${name}.zip`), zip(files(stage).map((entry) => ({ ...entry, name: `${name}/${entry.name}` }))));
  console.log(`dist/${name}.zip`);
  buildSetup(stage, join(dist, `${name}-setup.exe`), built);
}

rmSync(join(dist, "stage"), { recursive: true, force: true });
