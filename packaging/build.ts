import { checkLinuxBinary } from "./compatibility.ts";
import { nativeServer, relayBinary } from "./relay.ts";
// Builds the two release packages into dist/:
//   invid-voice-server-<version>-linux-x64.tar.gz   Debian 12/13
//   invid-voice-server-<version>-win-x64.zip        Windows 10/11, Server 2019+
//   invid-voice-server-<version>-win-x64-setup.exe  the same, as a setup wizard
// The Linux package is the native server: one program (native/control's
// invid-voice, with the relay inside it), the built panel and an installer
// script. The Windows package still holds the Node runtime, invid-relay and
// this app with its production dependencies. The setup wizard
// (packaging/windows/setup/setup.nsi) runs that script; it needs NSIS's
// makensis (Debian: apt install nsis) and is skipped, with a warning, without it.
//
//   npm run package            both
//   npm run package -- linux   one

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { download, root } from "./fetch.ts";
import { writeTrayIcons } from "./icons.ts";
import { zip, type Entry } from "./zip.ts";

const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const dist = join(root, "dist");
const wanted = process.argv.slice(2).filter((name) => name === "linux" || name === "win");
const targets = wanted.length ? wanted : ["linux", "win"];

if (!existsSync(join(root, "panel", "dist", "index.html"))) throw new Error("Build the panel first: npm run build:panel");

/** The app as it is installed: sources, built panel, production dependencies. */
function stageApp(to: string): void {
  mkdirSync(to, { recursive: true });
  for (const name of ["package.json", "package-lock.json", "src", "keys"]) cpSync(join(root, name), join(to, name), { recursive: true });
  cpSync(join(root, "panel", "dist"), join(to, "panel", "dist"), { recursive: true });
  execFileSync("npm", ["ci", "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund"], { cwd: to, stdio: "inherit", shell: process.platform === "win32" });
  stubOptionalPackages(join(to, "node_modules"));
}

/**
 * Packages that shipped dependencies try to load but that are not bundled:
 * ws (bufferutil, utf-8-validate) and debug (supports-color), each in a
 * try/catch. Without a copy here Node keeps looking in every parent folder up
 * to C:\node_modules, which any user on Windows can create, and would run what
 * it finds there in the server (as SYSTEM). These stubs end the search. Found by
 * scanning the staged tree for requires of packages it does not contain; the
 * rest were tests, benchmarks and lint configs, which nothing loads.
 */
const OPTIONAL_STUBS = ["bufferutil", "utf-8-validate", "supports-color"];

function stubOptionalPackages(modules: string): void {
  for (const name of OPTIONAL_STUBS) {
    const dir = join(modules, name);
    if (existsSync(dir)) continue; // really bundled
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), `${JSON.stringify({ name, version: "0.0.0-not-bundled", private: true, main: "index.js" }, null, 2)}\n`);
    writeFileSync(join(dir, "index.js"), `// Not bundled with Invid Voice Server; see packaging/build.ts.\nthrow new Error("${name} is not bundled");\n`);
  }
}

function files(dir: string, base = dir): Entry[] {
  return readdirSync(dir).sort().flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path, base) : [{ name: relative(base, path), data: readFileSync(path) }];
  });
}

/** Setup.exe around the staged Windows package, when makensis is there. */
function buildSetup(stage: string, out: string): void {
  try {
    execFileSync("makensis", ["-VERSION"], { stdio: "ignore" });
  } catch {
    console.warn("Skipping the Windows setup wizard: makensis is not installed (Debian: apt install nsis).");
    return;
  }
  const setup = join(root, "packaging", "windows", "setup");
  execFileSync("makensis", [
    "-V2", "-INPUTCHARSET", "UTF8",
    `-DVERSION=${version}`, `-DPACKAGE_DIR=${stage}`, `-DSETUP_DIR=${setup}`, `-DOUTFILE=${out}`,
    join(setup, "setup.nsi"),
  ], { stdio: "inherit" });
  console.log(`dist/${relative(dist, out)}`);
}

// Other versions' packages in dist/ are left alone.
mkdirSync(dist, { recursive: true });
rmSync(join(dist, "stage"), { recursive: true, force: true });
const app = join(dist, "stage", "app");
if (targets.includes("win")) stageApp(app);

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
  const name = `invid-voice-server-${version}-win-x64`;
  const stage = join(dist, "stage", name);
  cpSync(app, join(stage, "app"), { recursive: true });
  mkdirSync(join(stage, "app", "bin"), { recursive: true });
  writeFileSync(join(stage, "app", "bin", "invid-relay.exe"), relayBinary("win"));
  writeFileSync(join(stage, "node.exe"), await download("node-win-x64"));
  writeFileSync(join(stage, "invid-voice-service.exe"), await download("winsw-win-x64"));
  for (const script of ["install.ps1", "folder.ps1", "uninstall.ps1", "update.ps1", "invid-voice.cmd", "invid-voice-service.xml"]) {
    cpSync(join(root, "packaging", "windows", script), join(stage, script));
  }
  // The tray icon: its script and its icons, drawn from the panel's logo.
  cpSync(join(root, "packaging", "windows", "tray", "tray.ps1"), join(stage, "tray", "tray.ps1"));
  writeTrayIcons(join(root, "panel", "src", "logo.svg"), join(stage, "tray"));
  writeFileSync(join(stage, "VERSION"), `${version}\r\n`);
  writeFileSync(join(dist, `${name}.zip`), zip(files(stage).map((entry) => ({ ...entry, name: `${name}/${entry.name}` }))));
  console.log(`dist/${name}.zip`);
  buildSetup(stage, join(dist, `${name}-setup.exe`));
}

rmSync(join(dist, "stage"), { recursive: true, force: true });
