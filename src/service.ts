// How the server is kept running, and switching that.
//
// Windows has two modes, chosen at install and switchable later:
//   service  a Windows service (InvidVoiceServer, run by WinSW as LocalSystem,
//            as in 0.3.0); the tray icon only watches and controls it
//   tray     the tray icon runs the server itself, hidden, as the signed-in
//            user, for as long as they are signed in
// Linux has a systemd unit (invid-voice). Anything else is "manual": started by
// hand, as in development.
//
// Every outside program is called with an argument list, never a shell string,
// by full path under System32 on Windows. The pure helpers here (parsing,
// command and file construction) are what the tests cover.
//
// Files (Windows, in the program folder, so only administrators can change them):
//   run-mode.json      the chosen mode and the account it is for
//   state\switch.json  a switch the panel asked for, and how it went; the
//                      helper still takes nothing from it but the target's
//                      name, a fresh timestamp and a port number

import { execFile } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { release, tmpdir } from "node:os";
import { dirname, join, win32 } from "node:path";
import { fileURLToPath } from "node:url";
import { HttpError } from "./http.ts";

export const SERVICE_ID = "InvidVoiceServer";
export const UNIT = "invid-voice";
export const TASK_FOLDER = "\\Invid Voice Server\\";
export const SWITCH_TASK = `${TASK_FOLDER}Switch mode`;
/** Checks for and installs updates (src/updater.ts) as SYSTEM, every 6 hours and after boot. */
export const UPDATE_TASK = `${TASK_FOLDER}Update`;
/** Start, stop and query the service; nothing that changes its configuration. */
export const SERVICE_CONTROL_RIGHTS = "CCLCSWRPWPLORC";
const SYSTEM_SID = "S-1-5-18";
const ADMINISTRATORS_SID = "S-1-5-32-544";
/** How long a switch request stays valid for the helper. */
const REQUEST_TTL_MS = 5 * 60_000;

export type RunMode = "service" | "tray";
export type Running = RunMode | "manual";
export type Platform = "windows" | "linux" | "other";

export interface ServiceState {
  installed: boolean;
  state: "running" | "starting" | "stopping" | "stopped" | "failed" | "paused" | "unknown";
  /** Starts with the machine; null when unknown. */
  startAtBoot: boolean | null;
}

export interface ModeFile {
  mode: RunMode;
  /** The Windows account the tray runs or controls the server for. */
  userSid: string | null;
  userName: string | null;
}

export interface SwitchResult {
  state: "requested" | "working" | "done" | "failed";
  target: RunMode;
  message: string;
  at: number;
  /** The app port to watch, from the server that asked, so the SYSTEM helper never opens the database. */
  clientPort?: number;
}

export interface ServiceInfo {
  platform: Platform;
  /** How this server process was started. */
  running: Running;
  /** Installed from a package, with its service files beside the app. */
  packaged: boolean;
  /** Windows: the mode chosen at install or by the last switch. */
  mode: RunMode | null;
  /** Windows: the account whose tray runs or controls the server. */
  user: string | null;
  service: ServiceState;
  /** Moving to the other mode: whether the panel can do it, else the command to run. */
  switchTo: { mode: RunMode; available: boolean; reason: string; command: string } | null;
  /** Linux: starting at boot. */
  boot: { canChange: boolean; enableCommand: string; disableCommand: string } | null;
  lastSwitch: SwitchResult | null;
}

export interface Command {
  file: string;
  args: string[];
  env?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// Where things are

export const platform = (): Platform => (process.platform === "win32" ? "windows" : process.platform === "linux" ? "linux" : "other");

/** How this process was started: the service definitions and the tray set INVID_VOICE_RUN. */
export function currentRun(env: NodeJS.ProcessEnv = process.env): Running {
  const value = env.INVID_VOICE_RUN;
  return value === "service" || value === "tray" ? value : "manual";
}

/** The app folder (holding src/ and package.json). */
export const appRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

export interface WindowsLayout {
  prefix: string;
  node: string;
  main: string;
  cli: string;
  wrapper: string;
  modeFile: string;
  stateDir: string;
  switchFile: string;
  trayScript: string;
  updateScript: string;
}

export function windowsLayout(prefix: string): WindowsLayout {
  const at = (...parts: string[]) => win32.join(prefix, ...parts);
  return {
    prefix,
    node: at("node.exe"),
    main: at("app", "src", "main.ts"),
    cli: at("invid-voice.cmd"),
    wrapper: at("invid-voice-service.exe"),
    modeFile: at("run-mode.json"),
    stateDir: at("state"),
    switchFile: at("state", "switch.json"),
    trayScript: at("tray", "tray.ps1"),
    updateScript: at("update.ps1"),
  };
}

/** The installed program folder on Windows, or null when not installed from the package. */
export function installedLayout(root = appRoot): WindowsLayout | null {
  if (platform() !== "windows") return null;
  const layout = windowsLayout(dirname(root));
  return existsSync(layout.wrapper) && existsSync(layout.trayScript) ? layout : null;
}

export function system32(name: string, env: NodeJS.ProcessEnv = process.env): string {
  return win32.join(env.SystemRoot || "C:\\Windows", "System32", name);
}

export function systemctl(): string {
  return existsSync("/usr/bin/systemctl") ? "/usr/bin/systemctl" : "/bin/systemctl";
}

// ---------------------------------------------------------------------------
// Pure helpers

export const isSid = (value: unknown): value is string => typeof value === "string" && /^S-1-\d+(-\d+){1,14}$/.test(value);

export function parseModeFile(text: string): ModeFile | null {
  try {
    const data = JSON.parse(text);
    if (data?.mode !== "service" && data?.mode !== "tray") return null;
    return {
      mode: data.mode,
      userSid: isSid(data.userSid) ? data.userSid : null,
      userName: typeof data.userName === "string" && data.userName.length <= 256 ? data.userName : null,
    };
  } catch {
    return null;
  }
}

export function formatModeFile(mode: ModeFile): string {
  return `${JSON.stringify({ mode: mode.mode, userSid: mode.userSid, userName: mode.userName }, null, 2)}\r\n`;
}

export function parseSwitch(text: string): SwitchResult | null {
  try {
    const data = JSON.parse(text);
    if (!["requested", "working", "done", "failed"].includes(data?.state)) return null;
    if (data.target !== "service" && data.target !== "tray") return null;
    if (typeof data.at !== "number" || !Number.isFinite(data.at)) return null;
    const port = Number.isInteger(data.clientPort) && data.clientPort >= 1 && data.clientPort <= 65535 ? data.clientPort : undefined;
    return { state: data.state, target: data.target, message: typeof data.message === "string" ? data.message.slice(0, 1000) : "", at: data.at, ...(port ? { clientPort: port } : {}) };
  } catch {
    return null;
  }
}

/** A request the helper should act on: asked for recently and not yet taken up. */
export function pendingRequest(result: SwitchResult | null, now = Date.now()): RunMode | null {
  if (!result || result.state !== "requested") return null;
  return now - result.at >= -60_000 && now - result.at <= REQUEST_TTL_MS ? result.target : null;
}

const SC_STATES: Record<string, ServiceState["state"]> = { 1: "stopped", 2: "starting", 3: "stopping", 4: "running", 5: "starting", 6: "stopping", 7: "paused" };

/** `sc.exe query` (the numbers are the same in every language). 1060: no such service. */
export function parseScQuery(output: string, code: number): Pick<ServiceState, "installed" | "state"> {
  if (code === 1060 || /\b1060\b/.test(output)) return { installed: false, state: "stopped" };
  const state = /STATE\s*:\s*(\d+)/.exec(output)?.[1];
  if (!state) return { installed: code === 0, state: "unknown" };
  return { installed: true, state: SC_STATES[state] ?? "unknown" };
}

/** `sc.exe qc`: START_TYPE 2 is automatic, 3 on demand, 4 disabled. */
export function parseScStartType(output: string): boolean | null {
  const type = /START_TYPE\s*:\s*(\d+)/.exec(output)?.[1];
  return type === undefined ? null : type === "2" || type === "0" || type === "1";
}

/** `systemctl show -p LoadState,ActiveState,UnitFileState`. */
export function parseSystemctlShow(output: string): ServiceState {
  const values = Object.fromEntries(output.split(/\r?\n/).map((line) => line.split("=", 2) as [string, string]).filter(([key]) => key));
  if (!values.LoadState || values.LoadState === "not-found") return { installed: false, state: "stopped", startAtBoot: null };
  const active: Record<string, ServiceState["state"]> = { active: "running", reloading: "running", activating: "starting", deactivating: "stopping", inactive: "stopped", failed: "failed" };
  const file = values.UnitFileState;
  return {
    installed: true,
    state: active[values.ActiveState] ?? "unknown",
    startAtBoot: file === "enabled" || file === "enabled-runtime" ? true : file === "disabled" || file === "masked" ? false : null,
  };
}

/** The process runs with an administrator's (high) or SYSTEM integrity level: `whoami /groups /fo csv /nh`. */
export function elevatedFromWhoami(output: string): boolean {
  return /"S-1-16-(12288|16384)"/.test(output);
}

/**
 * The service's DACL (only the D: part, so `sc sdset` never touches the
 * SACL, owner or group) with an allow entry for the account added once.
 */
export function grantServiceControl(sddl: string, sid: string): string {
  if (!isSid(sid)) throw new Error(`Not a SID: ${sid}`);
  const text = sddl.trim();
  const start = text.indexOf("D:");
  if (start < 0) throw new Error("The service's security descriptor has no DACL.");
  const sacl = text.indexOf("S:", start);
  const dacl = text.slice(start, sacl < 0 ? text.length : sacl);
  const ace = `(A;;${SERVICE_CONTROL_RIGHTS};;;${sid})`;
  return dacl.includes(ace) ? dacl : dacl + ace;
}

/**
 * Junctions, symbolic links and other reparse points under a folder (Node's
 * lstat reports junctions and symlinks as links). `icacls /setowner /T` and
 * `/reset /T` would follow them out of the folder, so their presence stops the
 * permission repair before it starts.
 */
export function findLinks(dir: string, limit = 20): string[] {
  const found: string[] = [];
  const walk = (at: string) => {
    for (const name of readdirSync(at)) {
      if (found.length >= limit) return;
      const path = join(at, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink()) found.push(path);
      else if (stat.isDirectory()) walk(path);
    }
  };
  if (lstatSync(dir).isSymbolicLink()) return [dir];
  walk(dir);
  return found;
}

/** The task names in `schtasks /query /fo csv /nh` that are in our folder. */
export function ourTasks(csv: string): string[] {
  const names = csv.split(/\r?\n/).map((line) => /^"([^"]*)"/.exec(line)?.[1]).filter((name): name is string => Boolean(name));
  return [...new Set(names.filter((name) => name.startsWith(TASK_FOLDER)))];
}

const xml = (text: string) => text.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

export interface TaskDefinition {
  description: string;
  /** SYSTEM, or the account whose desktop it runs on (only while they are signed in). */
  runAs: { system: true } | { sid: string };
  command: string;
  arguments: string;
  workingDirectory: string;
  /** ISO 8601 duration; PT0S is no limit. */
  timeLimit: string;
  /** Also run on a schedule: after boot, then every few hours. Without it, only when asked. */
  schedule?: { bootDelay: string; every: string; randomDelay: string };
}

/** A Task Scheduler definition (written as UTF-16 for `schtasks /create /xml`). Without a schedule, no triggers: it runs when asked. */
export function taskXml(task: TaskDefinition): string {
  if ("sid" in task.runAs && !isSid(task.runAs.sid)) throw new Error(`Not a SID: ${task.runAs.sid}`);
  // Only SYSTEM (the service, in service mode) and administrators may see, change or run it.
  const sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
  const principal = "system" in task.runAs
    ? `<UserId>${SYSTEM_SID}</UserId><RunLevel>HighestAvailable</RunLevel>`
    : `<UserId>${task.runAs.sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>`;
  return [
    `<?xml version="1.0" encoding="UTF-16"?>`,
    `<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">`,
    `  <RegistrationInfo><Description>${xml(task.description)}</Description><SecurityDescriptor>${sddl}</SecurityDescriptor></RegistrationInfo>`,
    ...(task.schedule ? [
      `  <Triggers>`,
      `    <BootTrigger><Delay>${task.schedule.bootDelay}</Delay></BootTrigger>`,
      `    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>${task.schedule.every}</Interval></Repetition><RandomDelay>${task.schedule.randomDelay}</RandomDelay></TimeTrigger>`,
      `  </Triggers>`,
    ] : []),
    `  <Principals><Principal id="Author">${principal}</Principal></Principals>`,
    `  <Settings>`,
    `    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
    `    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
    `    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
    `    <AllowStartOnDemand>true</AllowStartOnDemand>`,
    ...(task.schedule ? [`    <StartWhenAvailable>true</StartWhenAvailable>`, `    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>`] : []),
    `    <AllowHardTerminate>true</AllowHardTerminate>`,
    `    <Enabled>true</Enabled>`,
    `    <ExecutionTimeLimit>${task.timeLimit}</ExecutionTimeLimit>`,
    `    <Priority>4</Priority>`,
    `  </Settings>`,
    `  <Actions Context="Author"><Exec><Command>${xml(task.command)}</Command><Arguments>${xml(task.arguments)}</Arguments><WorkingDirectory>${xml(task.workingDirectory)}</WorkingDirectory></Exec></Actions>`,
    `</Task>`,
    ``,
  ].join("\r\n");
}

export const utf16 = (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);

/** Windows' build number (17763 is Windows 10 1809 and Server 2019). */
export function windowsBuild(): number {
  return Number(release().split(".")[2]) || 0;
}

/**
 * The hidden tray launch. From build 17763 a headless console, so nothing
 * flashes on screen; before that conhost has no --headless, so PowerShell
 * hides its own window (it may flash briefly). install.ps1 does the same.
 */
export function trayLaunch(layout: WindowsLayout, env: NodeJS.ProcessEnv = process.env, build = windowsBuild()): { command: string; arguments: string } {
  const powershell = win32.join(env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = `-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File "${layout.trayScript}"`;
  if (build < 17763) return { command: powershell, arguments: script };
  return { command: system32("conhost.exe", env), arguments: `--headless "${powershell}" ${script}` };
}

export const trayTaskName = (sid: string) => `${TASK_FOLDER}Tray ${sid}`;

export function switchTask(layout: WindowsLayout): TaskDefinition {
  return {
    description: "Switches Invid Voice Server between service and tray mode when the web panel asks. Runs nothing else.",
    runAs: { system: true },
    command: layout.node,
    arguments: `"${layout.main}" service run-switch`,
    workingDirectory: layout.prefix,
    timeLimit: "PT15M",
  };
}

/**
 * Runs update.ps1 from outside the program folder's processes: the installer
 * it starts stops everything running from there. Working in System32, so the
 * program folder is free to be moved aside.
 */
export function updateTask(layout: WindowsLayout, env: NodeJS.ProcessEnv = process.env): TaskDefinition {
  return {
    description: "Checks for Invid Voice Server updates and installs them. Runs every 6 hours, after boot, and when the panel or tray asks.",
    runAs: { system: true },
    command: win32.join(env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    arguments: `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${layout.updateScript}"`,
    workingDirectory: win32.join(env.SystemRoot || "C:\\Windows", "System32"),
    timeLimit: "PT1H",
    schedule: { bootDelay: "PT15M", every: "PT6H", randomDelay: "PT1H" },
  };
}

export function trayTask(layout: WindowsLayout, sid: string, build = windowsBuild()): TaskDefinition {
  return { description: "Starts the Invid Voice Server tray icon on this account's desktop.", runAs: { sid }, ...trayLaunch(layout, process.env, build), workingDirectory: layout.prefix, timeLimit: "PT0S" };
}

/** Windows commands, as argument lists. */
export const windows = {
  sc: (...args: string[]): Command => ({ file: system32("sc.exe"), args }),
  query: () => windows.sc("query", SERVICE_ID),
  queryConfig: () => windows.sc("qc", SERVICE_ID),
  start: () => windows.sc("start", SERVICE_ID),
  stop: () => windows.sc("stop", SERVICE_ID),
  startAtBoot: (on: boolean) => windows.sc("config", SERVICE_ID, "start=", on ? "delayed-auto" : "demand"),
  showSecurity: () => windows.sc("sdshow", SERVICE_ID),
  setSecurity: (sddl: string) => windows.sc("sdset", SERVICE_ID, sddl),
  wrapper: (layout: WindowsLayout, verb: "install" | "uninstall"): Command => ({ file: layout.wrapper, args: [verb] }),
  /** Only SYSTEM and administrators, not inherited from ProgramData (where every user may read). */
  lockData: (dir: string): Command => ({ file: system32("icacls.exe"), args: [dir, "/inheritance:r", "/grant:r", `*${SYSTEM_SID}:(OI)(CI)F`, `*${ADMINISTRATORS_SID}:(OI)(CI)F`, "/Q"] }),
  ownData: (dir: string): Command => ({ file: system32("icacls.exe"), args: [dir, "/setowner", `*${ADMINISTRATORS_SID}`, "/T", "/C", "/Q"] }),
  /** Everything inside goes back to what it inherits, dropping entries anyone added. */
  resetInside: (dir: string): Command => ({ file: system32("icacls.exe"), args: [win32.join(dir, "*"), "/reset", "/T", "/C", "/Q"] }),
  grant: (dir: string, sid: string): Command => ({ file: system32("icacls.exe"), args: [dir, "/grant", `*${sid}:(OI)(CI)M`, "/Q"] }),
  revoke: (dir: string, sid: string): Command => ({ file: system32("icacls.exe"), args: [dir, "/remove:g", `*${sid}`, "/Q"] }),
  schtasks: (...args: string[]): Command => ({ file: system32("schtasks.exe"), args }),
  whoami: (): Command => ({ file: system32("whoami.exe"), args: ["/groups", "/fo", "csv", "/nh"] }),
  /** A fixed script; the only input comes in an environment variable, never in the command line. */
  powershell: (script: string, input: string): Command => ({
    file: win32.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")],
    env: { INVID_VOICE_INPUT: input },
  }),
};

export const linux = {
  show: (): Command => ({ file: systemctl(), args: ["show", UNIT, "--property=LoadState,ActiveState,UnitFileState"] }),
  act: (verb: "start" | "stop" | "restart" | "enable" | "disable"): Command => ({ file: systemctl(), args: [verb, UNIT] }),
};

const RESOLVE_ACCOUNT = [
  "$v = $env:INVID_VOICE_INPUT",
  "if ($v -match '^S-1-[0-9-]+$') { $s = New-Object System.Security.Principal.SecurityIdentifier($v) }",
  "else { $s = (New-Object System.Security.Principal.NTAccount($v)).Translate([System.Security.Principal.SecurityIdentifier]) }",
  "$s.Value",
  "try { $s.Translate([System.Security.Principal.NTAccount]).Value } catch { $v }",
].join("\n");

const SIGNED_IN = [
  "$sid = $env:INVID_VOICE_INPUT",
  "$found = $false",
  "foreach ($p in @(Get-CimInstance Win32_Process -Filter \"Name='explorer.exe'\")) {",
  "  $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid",
  "  if ($owner.Sid -eq $sid) { $found = $true }",
  "}",
  "if ($found) { 'yes' } else { 'no' }",
].join("\n");

/** How to run the CLI from an elevated PowerShell. */
export function elevatedCommand(layout: WindowsLayout | null, args: string): string {
  return layout ? `& "${layout.cli}" ${args}` : `invid-voice ${args}`;
}

// ---------------------------------------------------------------------------
// Running things

export interface Ran {
  code: number;
  stdout: string;
  stderr: string;
}

export function run(command: Command, timeoutMs = 60_000): Promise<Ran> {
  return new Promise((resolve) => {
    execFile(command.file, command.args, {
      windowsHide: true,
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      env: command.env ? { ...process.env, ...command.env } : process.env,
    }, (error, stdout, stderr) => {
      const code = error ? (typeof error.code === "number" ? error.code : -1) : 0;
      resolve({ code, stdout: String(stdout), stderr: String(stderr || (error && typeof error.code !== "number" ? error.message : "")) });
    });
  });
}

async function must(command: Command, what: string, timeoutMs?: number): Promise<Ran> {
  const ran = await run(command, timeoutMs);
  if (ran.code !== 0) throw new Error(`${what} failed (${ran.code}): ${(ran.stderr || ran.stdout).trim().split(/\r?\n/).slice(-3).join(" ")}`);
  return ran;
}

const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

export function portOpen(port: number, host = "127.0.0.1", timeoutMs = 1000): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ port, host });
    const finish = (open: boolean) => {
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

async function waitFor(check: () => Promise<boolean>, timeoutMs: number, everyMs = 1000): Promise<boolean> {
  const until = Date.now() + timeoutMs;
  while (true) {
    if (await check()) return true;
    if (Date.now() >= until) return false;
    await sleep(everyMs);
  }
}

export async function windowsServiceState(): Promise<ServiceState> {
  const query = await run(windows.query(), 15_000);
  const parsed = parseScQuery(query.stdout + query.stderr, query.code);
  if (!parsed.installed) return { ...parsed, startAtBoot: null };
  const config = await run(windows.queryConfig(), 15_000);
  return { ...parsed, startAtBoot: parseScStartType(config.stdout) };
}

export async function linuxServiceState(): Promise<ServiceState> {
  const shown = await run(linux.show(), 15_000);
  if (shown.code !== 0 && !shown.stdout) return { installed: false, state: "unknown", startAtBoot: null };
  return parseSystemctlShow(shown.stdout);
}

export async function isElevated(): Promise<boolean> {
  if (platform() !== "windows") return process.getuid?.() === 0;
  return elevatedFromWhoami((await run(windows.whoami(), 15_000)).stdout);
}

export async function resolveAccount(input: string): Promise<{ sid: string; name: string }> {
  const ran = await run(windows.powershell(RESOLVE_ACCOUNT, input), 30_000);
  const [sid, name] = ran.stdout.trim().split(/\r?\n/).map((line) => line.trim());
  if (ran.code !== 0 || !isSid(sid)) throw new Error(`Windows does not know the account "${input}".`);
  return { sid, name: name || input };
}

export async function isSignedIn(sid: string): Promise<boolean> {
  return (await run(windows.powershell(SIGNED_IN, sid), 30_000)).stdout.trim() === "yes";
}

export function readModeFile(layout: WindowsLayout): ModeFile | null {
  try {
    return parseModeFile(readFileSync(layout.modeFile, "utf8"));
  } catch {
    return null;
  }
}

export function readSwitch(layout: WindowsLayout): SwitchResult | null {
  try {
    return parseSwitch(readFileSync(layout.switchFile, "utf8"));
  } catch {
    return null;
  }
}

function writeSwitch(layout: WindowsLayout, result: SwitchResult): void {
  mkdirSync(layout.stateDir, { recursive: true });
  writeFileSync(layout.switchFile, `${JSON.stringify(result)}\r\n`);
}

// ---------------------------------------------------------------------------
// Windows: putting a mode in place (elevated: the installer, an administrator's
// command line, or the switch helper running as SYSTEM)

export interface Context {
  layout: WindowsLayout;
  dataDir: string;
  /** The app's TLS port: open means a server is up. */
  clientPort: number;
  say: (line: string) => void;
}

async function serverUp(context: Context, timeoutMs: number): Promise<boolean> {
  return waitFor(() => portOpen(context.clientPort), timeoutMs, 1500);
}

async function serverDown(context: Context, timeoutMs: number): Promise<boolean> {
  return waitFor(async () => !(await portOpen(context.clientPort)), timeoutMs, 1000);
}

async function stopService(): Promise<void> {
  const state = await windowsServiceState();
  if (!state.installed || state.state === "stopped") return;
  await run(windows.stop(), 30_000);
  const stopped = await waitFor(async () => (await windowsServiceState()).state === "stopped", 45_000);
  if (!stopped) throw new Error("The service did not stop within 45 seconds.");
}

/** Starts the service; already running is fine (sc.exe 1056). */
async function startService(): Promise<void> {
  const ran = await run(windows.start(), 30_000);
  if (ran.code !== 0 && ran.code !== 1056) throw new Error(`Starting the service failed (${ran.code}): ${(ran.stdout || ran.stderr).trim().split(/\r?\n/).slice(-3).join(" ")}`);
}

async function createTask(name: string, definition: TaskDefinition): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "invid-voice-task-"));
  try {
    const file = join(dir, "task.xml");
    writeFileSync(file, utf16(taskXml(definition)));
    await must(windows.schtasks("/Create", "/TN", name, "/XML", file, "/F"), `Registering the task ${name}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Starts the tray on the account's desktop (they must be signed in), unelevated. */
export async function startTray(layout: WindowsLayout, sid: string): Promise<void> {
  const name = trayTaskName(sid);
  // Made once and then only run: replacing a task can end the copy that is running.
  if ((await run(windows.schtasks("/Query", "/TN", name), 30_000)).code !== 0) await createTask(name, trayTask(layout, sid));
  await must(windows.schtasks("/Run", "/TN", name), "Starting the tray");
}

/**
 * The data folder for service mode, as 0.3.0 set it: SYSTEM (the service) and
 * administrators only, nothing inherited. A tray account's access is removed,
 * and what it created is given back to administrators so it cannot re-share it.
 */
async function dataForService(context: Context, mode: ModeFile): Promise<void> {
  const { dataDir } = context;
  mkdirSync(join(dataDir, "logs"), { recursive: true });
  // Checked before anything changes: the recursive steps below must not follow a link out of the folder.
  const links = findLinks(dataDir);
  if (links.length) throw new Error(`The data folder holds links or junctions, so its permissions were left as they are. Remove these and try again: ${links.join(", ")}`);
  await must(windows.lockData(dataDir), "Locking the data folder");
  if (mode.userSid) await run(windows.revoke(dataDir, mode.userSid));
  await run(windows.ownData(dataDir), 120_000);
  await run(windows.resetInside(dataDir), 120_000);
}

/** Uninstalling without -Purge: the data stays, the tray account's access does not. */
export async function revokeTrayAccess(dataDir: string, mode: ModeFile | null): Promise<void> {
  if (mode?.userSid && existsSync(dataDir)) await run(windows.revoke(dataDir, mode.userSid));
}

async function dataForTray(context: Context, sid: string): Promise<void> {
  mkdirSync(join(context.dataDir, "logs"), { recursive: true });
  await must(windows.lockData(context.dataDir), "Locking the data folder");
  await must(windows.grant(context.dataDir, sid), "Letting the tray's account use the data folder");
}

/** The service as WinSW registers it: LocalSystem, as in 0.3.0. */
async function registerPlainService(context: Context): Promise<void> {
  if (!(await windowsServiceState()).installed) await must(windows.wrapper(context.layout, "install"), "Registering the service");
}

/** For the tray, and never fatal: the tray account's start/stop rights and the panel's switch helper. */
async function serviceExtras(context: Context, mode: ModeFile): Promise<void> {
  const { layout, say } = context;
  if (mode.userSid) {
    try {
      const shown = await must(windows.showSecurity(), "Reading the service's permissions");
      await must(windows.setSecurity(grantServiceControl(shown.stdout, mode.userSid)), "Letting the tray's account start and stop the service");
    } catch (error) {
      say(`Warning: ${(error as Error).message}. The tray can show the service's state but its Start and Stop will need administrator rights.`);
    }
  }
  try {
    mkdirSync(layout.stateDir, { recursive: true });
    await createTask(SWITCH_TASK, switchTask(layout));
  } catch (error) {
    say(`Warning: ${(error as Error).message}. Switching to tray mode from the panel will not work; use the command line.`);
  }
}

async function unregisterService(context: Context): Promise<void> {
  if (!(await windowsServiceState()).installed) return;
  await stopService();
  await must(windows.wrapper(context.layout, "uninstall"), "Removing the service");
}

/**
 * Service mode. From tray mode the tray is told first (it stops its server
 * when run-mode.json changes); on failure everything goes back to tray mode.
 */
export async function applyService(context: Context, mode: ModeFile, previous: RunMode | null): Promise<void> {
  const { layout, say } = context;
  const next = { ...mode, mode: "service" as const };
  writeFileSync(layout.modeFile, formatModeFile(next));
  try {
    if (previous === "tray") {
      say("Waiting for the tray to stop its server…");
      if (!(await serverDown(context, 40_000))) throw new Error("The tray's server is still running after 40 seconds.");
    }
    say("Registering the service…");
    await registerPlainService(context);
    await serviceExtras(context, next);
    await dataForService(context, next);
    say("Starting the service…");
    await startService();
    if (!(await serverUp(context, 90_000))) throw new Error(`The service started but the server is not answering on port ${context.clientPort}. See ${win32.join(context.dataDir, "logs")}.`);
  } catch (error) {
    if (previous !== "tray" || !mode.userSid) {
      // A new install or an upgrade: leave at least a plain service running.
      say("That failed; making sure the service is registered and started.");
      await registerPlainService(context).catch(() => undefined);
      await startService().catch(() => undefined);
      throw error;
    }
    say("That failed; going back to tray mode.");
    await unregisterService(context).catch(() => undefined);
    await dataForTray(context, mode.userSid).catch(() => undefined);
    writeFileSync(layout.modeFile, formatModeFile({ ...mode, mode: "tray" }));
    throw new Error(`${(error as Error).message} The server is back in tray mode.`);
  }
  say("The server runs as a Windows service.");
}

/**
 * Tray mode. The service is stopped, the tray takes over, and only once its
 * server answers is the service removed; on failure the service starts again.
 */
export async function applyTray(context: Context, mode: ModeFile, previous: RunMode | null, requireSignedIn: boolean): Promise<void> {
  const { layout, say } = context;
  const sid = mode.userSid;
  if (!sid) throw new Error("Tray mode needs the Windows account to run for: add --user <account>.");
  const who = mode.userName ?? sid;
  const signedIn = await isSignedIn(sid);
  if (requireSignedIn && !signedIn) throw new Error(`${who} is not signed in to Windows, and tray mode runs the server on their desktop. Sign in as ${who} and try again.`);
  const service = await windowsServiceState();
  const wasRunning = service.installed && (service.state === "running" || service.state === "starting");
  try {
    await dataForTray(context, sid);
    if (service.installed) {
      say("Stopping the service…");
      await stopService();
      await serverDown(context, 15_000);
    }
    writeFileSync(layout.modeFile, formatModeFile({ ...mode, mode: "tray" }));
    if (signedIn) {
      say(`Starting the tray for ${who}…`);
      await startTray(layout, sid);
      if (!(await serverUp(context, 90_000))) throw new Error(`The tray started but the server is not answering on port ${context.clientPort}. See ${win32.join(context.dataDir, "logs", "server.log")}.`);
    }
    await unregisterService(context);
  } catch (error) {
    if (previous !== "service" || !service.installed) throw error;
    say("That failed; going back to service mode.");
    writeFileSync(layout.modeFile, formatModeFile({ ...mode, mode: "service" }));
    await serverDown(context, 30_000);
    await dataForService(context, mode).catch(() => undefined);
    if (wasRunning) await startService().catch(() => undefined);
    throw new Error(`${(error as Error).message} The server is back to running as a service.`);
  }
  say(signedIn ? `The server runs from ${who}'s tray.` : `The server will start from the tray when ${who} signs in.`);
}

/** Removes the service and the tasks; the installer's uninstall.ps1 does the rest. */
export async function removeAll(context: Context): Promise<void> {
  await unregisterService(context);
  const listed = await run(windows.schtasks("/Query", "/FO", "CSV", "/NH"), 60_000);
  for (const name of ourTasks(listed.stdout)) await run(windows.schtasks("/Delete", "/TN", name, "/F"));
}

// ---------------------------------------------------------------------------
// For the panel (inside the running server)

const LINUX_COMMANDS = { enableCommand: `sudo systemctl enable ${UNIT}`, disableCommand: `sudo systemctl disable ${UNIT}` };

export async function serviceInfo(): Promise<ServiceInfo> {
  const running = currentRun();
  const os = platform();
  if (os === "linux") {
    const service = await linuxServiceState();
    return {
      platform: os,
      running,
      packaged: service.installed,
      mode: null,
      user: null,
      service,
      switchTo: null,
      boot: service.installed ? { canChange: process.getuid?.() === 0, ...LINUX_COMMANDS } : null,
      lastSwitch: null,
    };
  }
  const layout = installedLayout();
  if (os !== "windows" || !layout) {
    return { platform: os, running, packaged: false, mode: null, user: null, service: { installed: false, state: "unknown", startAtBoot: null }, switchTo: null, boot: null, lastSwitch: null };
  }
  const mode = readModeFile(layout);
  const service = await windowsServiceState();
  let switchTo: ServiceInfo["switchTo"] = null;
  if (running === "service") {
    switchTo = mode?.userSid
      ? { mode: "tray", available: true, reason: "", command: elevatedCommand(layout, "service mode tray") }
      : { mode: "tray", available: false, reason: "No Windows account is set up for the tray. Run this in an elevated PowerShell, with the account that signs in to this machine:", command: elevatedCommand(layout, "service mode tray --user <account>") };
  } else if (running === "tray") {
    switchTo = {
      mode: "service",
      available: false,
      reason: "Installing a Windows service needs administrator rights, which the tray does not have. Choose Run as a Windows service in the tray icon's menu, or run this in an elevated PowerShell:",
      command: elevatedCommand(layout, "service mode service"),
    };
  }
  return { platform: os, running, packaged: true, mode: mode?.mode ?? null, user: mode?.userName ?? mode?.userSid ?? null, service, switchTo, boot: null, lastSwitch: readSwitch(layout) };
}

/** Asks the elevated helper to switch to tray mode. The server keeps running until the helper stops it. */
export async function requestModeSwitch(target: unknown, clientPort: number): Promise<RunMode> {
  if (target !== "service" && target !== "tray") throw new HttpError(400, "invalid", "Unknown mode.");
  const info = await serviceInfo();
  if (!info.switchTo || info.switchTo.mode !== target) throw new HttpError(409, "invalid", target === info.mode ? `The server already runs in ${target} mode.` : "This server cannot switch to that mode from here.");
  if (!info.switchTo.available) throw new HttpError(409, "invalid", `${info.switchTo.reason} ${info.switchTo.command}`);
  const layout = installedLayout();
  if (!layout) throw new HttpError(409, "invalid", "This server was not installed from the package.");
  const last = readSwitch(layout);
  if (last && (last.state === "requested" || last.state === "working") && Date.now() - last.at < REQUEST_TTL_MS) throw new HttpError(409, "invalid", "A switch is already under way.");
  writeSwitch(layout, { state: "requested", target, message: "", at: Date.now(), clientPort });
  const ran = await run(windows.schtasks("/Run", "/TN", SWITCH_TASK), 30_000);
  if (ran.code !== 0) {
    writeSwitch(layout, { state: "failed", target, message: "Windows would not start the switch helper.", at: Date.now() });
    throw new HttpError(500, "invalid", `Windows would not start the switch helper (${(ran.stderr || ran.stdout).trim()}). The server keeps running as it is. To switch, run this in an elevated PowerShell: ${info.switchTo.command}`);
  }
  return target;
}

/** Linux: start at boot, when this process may (run as root); otherwise says which command to run. */
export async function setStartAtBoot(enabled: unknown): Promise<void> {
  if (typeof enabled !== "boolean") throw new HttpError(400, "invalid", "enabled is true or false.");
  if (platform() !== "linux") throw new HttpError(409, "invalid", "On Windows the mode decides this: a service starts with the machine, the tray when you sign in.");
  if (!(await linuxServiceState()).installed) throw new HttpError(409, "invalid", `The systemd unit ${UNIT} is not installed.`);
  if (process.getuid?.() !== 0) throw new HttpError(409, "invalid", `The server's account may not change that. Run: ${enabled ? LINUX_COMMANDS.enableCommand : LINUX_COMMANDS.disableCommand}`);
  try {
    await must(linux.act(enabled ? "enable" : "disable"), enabled ? "Enabling the service" : "Disabling the service");
  } catch (error) {
    throw new HttpError(500, "invalid", (error as Error).message);
  }
}

// ---------------------------------------------------------------------------
// The command line: invid-voice service <action>

export const SERVICE_HELP = [
  "  service status [--json]  how the server is run and whether it is running",
  "  service start|stop|restart",
  "                           the Windows service or systemd unit",
  "  service enable|disable   start with the machine, or not",
  "  service mode <service|tray> [--user <account>]",
  "                           Windows, elevated: switch how the server runs",
  "  service install --mode <service|tray> [--user <account>]",
  "                           Windows, elevated: used by install.ps1",
  "  service uninstall        Windows, elevated: used by uninstall.ps1",
];

export interface CliOptions {
  dataDir: string;
  json: boolean;
  mode?: string;
  user?: string;
  /** Reads the app port; only called on Windows when a mode is put in place. */
  clientPort: () => number;
}

function fail(message: string): number {
  console.error(message);
  return 2;
}

async function needElevation(): Promise<boolean> {
  if (await isElevated()) return true;
  console.error("This needs administrator rights. Run it in an elevated PowerShell (Run as administrator).");
  return false;
}

function describe(state: ServiceState): string {
  if (!state.installed) return "not installed";
  const boot = state.startAtBoot === null ? "" : state.startAtBoot ? ", starts with the machine" : ", does not start with the machine";
  return `${state.state}${boot}`;
}

export async function serviceCommand(args: string[], options: CliOptions): Promise<number> {
  const [action, ...rest] = args;
  const os = platform();

  if (!action || action === "status") {
    if (os === "linux") {
      const service = await linuxServiceState();
      if (options.json) console.log(JSON.stringify({ platform: os, service }, null, 2));
      else console.log(`systemd unit ${UNIT}: ${describe(service)}`);
      return 0;
    }
    const layout = installedLayout();
    if (os !== "windows" || !layout) {
      if (options.json) console.log(JSON.stringify({ platform: os, packaged: false }, null, 2));
      else console.log("Not installed from a package: there is no service; run the server by hand.");
      return 0;
    }
    const mode = readModeFile(layout);
    const service = await windowsServiceState();
    const lastSwitch = readSwitch(layout);
    if (options.json) {
      console.log(JSON.stringify({ platform: os, packaged: true, mode: mode?.mode ?? null, user: mode?.userName ?? null, userSid: mode?.userSid ?? null, service, lastSwitch }, null, 2));
    } else {
      console.log(`Mode:     ${mode?.mode ?? "service (no run-mode.json)"}`);
      if (mode?.userSid) console.log(`Account:  ${mode.userName ?? ""} ${mode.userSid}`.replace("  ", " "));
      console.log(`Service:  ${describe(service)}`);
      if (lastSwitch) console.log(`Last switch to ${lastSwitch.target}: ${lastSwitch.state}${lastSwitch.message ? ` (${lastSwitch.message})` : ""}, ${new Date(lastSwitch.at).toLocaleString()}`);
    }
    return 0;
  }

  if (os === "linux") {
    if (!["start", "stop", "restart", "enable", "disable"].includes(action)) return fail(`On Linux the installer sets up the systemd unit; "service ${action}" is for Windows.`);
    if (process.getuid?.() !== 0) return fail(`This needs root. Run: sudo systemctl ${action} ${UNIT}`);
    const ran = await run(linux.act(action as "start"), 120_000);
    process.stdout.write(ran.stdout);
    process.stderr.write(ran.stderr);
    return ran.code === 0 ? 0 : 1;
  }
  if (os !== "windows") return fail("Service management is for the Windows and Linux packages.");
  const layout = installedLayout();
  if (!layout) return fail("This copy was not installed from the Windows package, so there is no service to manage.");
  const mode = readModeFile(layout) ?? { mode: "service", userSid: null, userName: null };

  if (action === "start" || action === "stop" || action === "restart") {
    if (mode.mode === "tray") return fail("In tray mode the tray icon runs the server: use its menu (Start, Stop, Restart).");
    if (action !== "start") {
      const stop = await run(windows.stop(), 30_000);
      if (stop.code === 5) return fail("Windows refused: this account may not control the service. Run it as administrator.");
      if (stop.code !== 0 && stop.code !== 1062) return fail((stop.stdout || stop.stderr).trim());
      if (!(await waitFor(async () => (await windowsServiceState()).state === "stopped", 45_000))) return fail("The service did not stop within 45 seconds.");
      if (action === "stop") return 0;
    }
    const start = await run(windows.start(), 30_000);
    if (start.code === 5) return fail("Windows refused: this account may not control the service. Run it as administrator.");
    if (start.code !== 0 && start.code !== 1056) return fail((start.stdout || start.stderr).trim());
    return 0;
  }

  if (action === "enable" || action === "disable") {
    if (mode.mode === "tray") return fail("In tray mode the server starts when its account signs in; use \"Start when I sign in\" in the tray menu.");
    if (!(await needElevation())) return 2;
    await must(windows.startAtBoot(action === "enable"), "Changing the start type");
    return 0;
  }

  if (action === "mode" || action === "install") {
    const target = action === "mode" ? rest[0] : options.mode;
    if (target !== "service" && target !== "tray") return fail(action === "mode" ? "Usage: invid-voice service mode <service|tray> [--user <account>]" : "Usage: invid-voice service install --mode <service|tray> [--user <account>]");
    if (!(await needElevation())) return 2;
    let next: ModeFile = { ...mode };
    if (options.user) {
      const account = await resolveAccount(options.user);
      next = { ...next, userSid: account.sid, userName: account.name };
    }
    const context: Context = { layout, dataDir: options.dataDir, clientPort: options.clientPort(), say: (line) => console.log(line) };
    // Installing: the installer has already stopped whatever ran before.
    let previous: RunMode | null = null;
    if (action === "mode") previous = readModeFile(layout)?.mode ?? ((await windowsServiceState()).installed ? "service" : null);
    try {
      if (target === "service") await applyService(context, next, previous);
      else await applyTray(context, next, previous, false);
      // Updates, in every mode. Made once and then left: replacing a task ends
      // the copy that is running, and the update task runs this installer.
      if ((await run(windows.schtasks("/Query", "/TN", UPDATE_TASK), 30_000)).code !== 0) {
        await createTask(UPDATE_TASK, updateTask(layout)).catch((error) => console.log(`Warning: ${(error as Error).message}. The server will not update itself; install new versions by hand.`));
      }
      // The tray watches (service mode) or runs (tray mode) the server for its account.
      if (target === "service" && next.userSid && (await isSignedIn(next.userSid))) await startTray(layout, next.userSid).catch(() => undefined);
    } catch (error) {
      return fail((error as Error).message);
    }
    return 0;
  }

  if (action === "run-switch") {
    // The SYSTEM task the panel starts. It acts only on a fresh, well-formed request.
    const request = readSwitch(layout);
    const target = pendingRequest(request);
    if (!target) return 0;
    writeSwitch(layout, { state: "working", target, message: "", at: Date.now() });
    const lines: string[] = [];
    const context: Context = { layout, dataDir: options.dataDir, clientPort: request?.clientPort ?? 9987, say: (line) => lines.push(line) };
    try {
      if (target !== "tray") throw new Error("Only a switch to tray mode can be asked for from the panel.");
      await applyTray(context, mode, "service", true);
      writeSwitch(layout, { state: "done", target, message: lines.at(-1) ?? "", at: Date.now() });
      return 0;
    } catch (error) {
      const text = (error as Error).message;
      writeSwitch(layout, { state: "failed", target, message: /back to running as a service/.test(text) ? text : `${text} The server keeps running as a service.`, at: Date.now() });
      return 1;
    }
  }

  if (action === "uninstall") {
    if (!(await needElevation())) return 2;
    await removeAll({ layout, dataDir: options.dataDir, clientPort: 0, say: (line) => console.log(line) });
    // The data stays (uninstall.ps1 -Purge deletes it); the tray account's access to it does not.
    await revokeTrayAccess(options.dataDir, readModeFile(layout));
    console.log("The service and its scheduled tasks are removed.");
    return 0;
  }

  return fail(`Unknown service command: ${action}. Run invid-voice --help.`);
}
