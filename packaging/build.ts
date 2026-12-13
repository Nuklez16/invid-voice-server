// Builds the two release packages into dist/:
//   invid-voice-server-<version>-linux-x64.tar.gz   Debian 12/13
//   invid-voice-server-<version>-win-x64.zip        Windows 10/11, Server 2019+
// Each holds the Node runtime, livekit-server, this app with its production
// dependencies and the built panel, and an installer script.
//
//   npm run package            both
//   npm run package -- linux   one

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { download, fromTar, livekitBinary, NODE_VERSION, root } from "./fetch.ts";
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
}

function files(dir: string, base = dir): Entry[] {
  return readdirSync(dir).sort().flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path, base) : [{ name: relative(base, path), data: readFileSync(path) }];
  });
}

rmSync(dist, { recursive: true, force: true });
const app = join(dist, "stage", "app");
stageApp(app);

if (targets.includes("linux")) {
  const name = `invid-voice-server-${version}-linux-x64`;
  const stage = join(dist, "stage", name);
  cpSync(app, join(stage, "app"), { recursive: true });
  mkdirSync(join(stage, "app", "bin"), { recursive: true });
  writeFileSync(join(stage, "app", "bin", "livekit-server"), await livekitBinary("linux"), { mode: 0o755 });
  mkdirSync(join(stage, "node", "bin"), { recursive: true });
  writeFileSync(join(stage, "node", "bin", "node"), await fromTar("node-linux-x64", `node-v${NODE_VERSION}-linux-x64/bin/node`), { mode: 0o755 });
  for (const script of ["install.sh", "uninstall.sh", "invid-voice", "invid-voice.service"]) {
    cpSync(join(root, "packaging", "linux", script), join(stage, script));
  }
  writeFileSync(join(stage, "VERSION"), `${version}\n`);
  execFileSync("tar", ["-czf", join(dist, `${name}.tar.gz`), "--owner=0", "--group=0", "-C", join(dist, "stage"), name]);
  console.log(`dist/${name}.tar.gz`);
}

if (targets.includes("win")) {
  const name = `invid-voice-server-${version}-win-x64`;
  const stage = join(dist, "stage", name);
  cpSync(app, join(stage, "app"), { recursive: true });
  mkdirSync(join(stage, "app", "bin"), { recursive: true });
  writeFileSync(join(stage, "app", "bin", "livekit-server.exe"), await livekitBinary("win"));
  writeFileSync(join(stage, "node.exe"), await download("node-win-x64"));
  writeFileSync(join(stage, "invid-voice-service.exe"), await download("winsw-win-x64"));
  for (const script of ["install.ps1", "uninstall.ps1", "invid-voice.cmd", "invid-voice-service.xml"]) {
    cpSync(join(root, "packaging", "windows", script), join(stage, script));
  }
  // The tray icon: its script and its icons, drawn from the panel's logo.
  cpSync(join(root, "packaging", "windows", "tray", "tray.ps1"), join(stage, "tray", "tray.ps1"));
  writeTrayIcons(join(root, "panel", "src", "logo.svg"), join(stage, "tray"));
  writeFileSync(join(stage, "VERSION"), `${version}\r\n`);
  writeFileSync(join(dist, `${name}.zip`), zip(files(stage).map((entry) => ({ ...entry, name: `${name}/${entry.name}` }))));
  console.log(`dist/${name}.zip`);
}

rmSync(join(dist, "stage"), { recursive: true, force: true });
