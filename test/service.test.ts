import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { encodeIco, encodePng, flattenPath, readSvg, drawIcon } from "../packaging/icons.ts";
import {
  currentRun,
  findLinks,
  elevatedFromWhoami,
  formatModeFile,
  grantServiceControl,
  isSid,
  ourTasks,
  parseModeFile,
  parseScQuery,
  parseScStartType,
  parseSwitch,
  parseSystemctlShow,
  pendingRequest,
  SERVICE_CONTROL_RIGHTS,
  SERVICE_ID,
  switchTask,
  taskXml,
  trayLaunch,
  trayTask,
  utf16,
  windows,
  windowsLayout,
} from "../src/service.ts";

const USER = "S-1-5-21-1004336348-1177238915-682003330-1001";
const layout = windowsLayout("C:\\Program Files\\Invid Voice Server");
const env = { SystemRoot: "C:\\Windows" };

test("how the server was started comes from INVID_VOICE_RUN", () => {
  assert.equal(currentRun({ INVID_VOICE_RUN: "service" }), "service");
  assert.equal(currentRun({ INVID_VOICE_RUN: "tray" }), "tray");
  assert.equal(currentRun({ INVID_VOICE_RUN: "anything else" }), "manual");
  assert.equal(currentRun({}), "manual");
});

test("the Windows layout is the program folder", () => {
  assert.equal(layout.node, "C:\\Program Files\\Invid Voice Server\\node.exe");
  assert.equal(layout.main, "C:\\Program Files\\Invid Voice Server\\app\\src\\main.ts");
  assert.equal(layout.modeFile, "C:\\Program Files\\Invid Voice Server\\run-mode.json");
  assert.equal(layout.switchFile, "C:\\Program Files\\Invid Voice Server\\state\\switch.json");
  assert.equal(layout.trayScript, "C:\\Program Files\\Invid Voice Server\\tray\\tray.ps1");
});

test("the mode file round-trips and refuses anything malformed", () => {
  const mode = { mode: "tray" as const, userSid: USER, userName: "DESKTOP-1\\sam" };
  assert.deepEqual(parseModeFile(formatModeFile(mode)), mode);
  assert.deepEqual(parseModeFile('{"mode":"service"}'), { mode: "service", userSid: null, userName: null });
  assert.equal(parseModeFile('{"mode":"daemon"}'), null);
  assert.equal(parseModeFile("not json"), null);
  // A SID is checked for shape before it goes anywhere near icacls or sc.
  assert.deepEqual(parseModeFile('{"mode":"tray","userSid":"S-1-5 & calc"}'), { mode: "tray", userSid: null, userName: null });
});

test("a switch request is acted on only while fresh and well-formed", () => {
  const now = 1_800_000_000_000;
  const request = parseSwitch(JSON.stringify({ state: "requested", target: "tray", at: now - 10_000 }));
  assert.equal(pendingRequest(request, now), "tray");
  assert.equal(pendingRequest({ state: "requested", target: "tray", message: "", at: now - 6 * 60_000 }, now), null);
  assert.equal(pendingRequest({ state: "working", target: "tray", message: "", at: now }, now), null);
  assert.equal(parseSwitch(JSON.stringify({ state: "requested", target: "C:\\evil", at: now })), null);
  assert.equal(parseSwitch(JSON.stringify({ state: "requested", target: "tray", at: now, clientPort: 9000 }))?.clientPort, 9000);
  assert.equal(parseSwitch(JSON.stringify({ state: "requested", target: "tray", at: now, clientPort: "9000; calc" }))?.clientPort, undefined);
  assert.equal(parseSwitch(JSON.stringify({ state: "requested", target: "tray" })), null);
  assert.equal(parseSwitch("{"), null);
});

test("sc.exe output is read by its numbers", () => {
  const running = [
    "",
    "SERVICE_NAME: InvidVoiceServer",
    "        TYPE               : 10  WIN32_OWN_PROCESS",
    "        STATE              : 4  RUNNING",
    "                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)",
    "        WIN32_EXIT_CODE    : 0  (0x0)",
  ].join("\r\n");
  assert.deepEqual(parseScQuery(running, 0), { installed: true, state: "running" });
  assert.deepEqual(parseScQuery(running.replace("4  RUNNING", "1  STOPPED"), 0), { installed: true, state: "stopped" });
  assert.deepEqual(parseScQuery(running.replace("4  RUNNING", "2  START_PENDING"), 0), { installed: true, state: "starting" });
  // German Windows: the words change, the numbers do not.
  assert.deepEqual(parseScQuery("        STATUS             : 4  RUNNING".replace("STATUS", "STATE"), 0), { installed: true, state: "running" });
  assert.deepEqual(parseScQuery("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\r\n\r\nThe specified service does not exist as an installed service.", 1060), { installed: false, state: "stopped" });
  assert.equal(parseScStartType("        START_TYPE         : 2   AUTO_START  (DELAYED)"), true);
  assert.equal(parseScStartType("        START_TYPE         : 3   DEMAND_START"), false);
  assert.equal(parseScStartType("        START_TYPE         : 4   DISABLED"), false);
  assert.equal(parseScStartType(""), null);
});

test("systemctl show is read into a state", () => {
  assert.deepEqual(parseSystemctlShow("LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"), { installed: true, state: "running", startAtBoot: true });
  assert.deepEqual(parseSystemctlShow("LoadState=loaded\nActiveState=failed\nUnitFileState=disabled\n"), { installed: true, state: "failed", startAtBoot: false });
  assert.deepEqual(parseSystemctlShow("LoadState=loaded\nActiveState=activating\nUnitFileState=static\n"), { installed: true, state: "starting", startAtBoot: null });
  assert.deepEqual(parseSystemctlShow("LoadState=not-found\nActiveState=inactive\nUnitFileState=\n"), { installed: false, state: "stopped", startAtBoot: null });
});

test("elevation is read from the integrity level", () => {
  const medium = '"Everyone","Well-known group","S-1-1-0","Mandatory group"\r\n"Mandatory Label\\Medium Mandatory Level","Label","S-1-16-8192",""';
  assert.equal(elevatedFromWhoami(medium), false);
  assert.equal(elevatedFromWhoami(medium.replace("Medium", "High").replace("S-1-16-8192", "S-1-16-12288")), true);
  assert.equal(elevatedFromWhoami('"Mandatory Label\\System Mandatory Level","Label","S-1-16-16384",""'), true);
});

test("the tray's account is added to the service's DACL once, and only the DACL is passed to sdset", () => {
  const sddl = "\r\nO:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)\r\n";
  const granted = grantServiceControl(sddl, USER);
  assert.equal(granted, `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWRPWPLORC;;;${USER})`);
  assert.equal(grantServiceControl(granted, USER), granted);
  assert.equal(grantServiceControl("D:(A;;CCLCSWLOCRRC;;;IU)", USER), `D:(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWRPWPLORC;;;${USER})`);
  // Start, stop and query: no pause, no configuration change, no change of permissions.
  assert.deepEqual(SERVICE_CONTROL_RIGHTS.match(/../g), ["CC", "LC", "SW", "RP", "WP", "LO", "RC"]);
  assert.throws(() => grantServiceControl(sddl, "S-1-5-21)(A;;GA;;;WD"), /Not a SID/);
  assert.throws(() => grantServiceControl("O:SY", USER), /no DACL/);
});

test("links and junctions in the data folder are found before permissions are repaired", () => {
  const dir = mkdtempSync(join(tmpdir(), "invid-links-"));
  try {
    mkdirSync(join(dir, "files", "deep"), { recursive: true });
    writeFileSync(join(dir, "voice.db"), "");
    assert.deepEqual(findLinks(dir), []);
    symlinkSync(tmpdir(), join(dir, "files", "deep", "out"));
    assert.deepEqual(findLinks(dir), [join(dir, "files", "deep", "out")]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(isSid("S-1-5-18"));
});

test("commands are argument lists with full paths, never shell strings", () => {
  const sc = windows.setSecurity("D:(A;;CCLCSWLOCRRC;;;IU)");
  assert.equal(sc.file, "C:\\Windows\\System32\\sc.exe");
  assert.deepEqual(sc.args, ["sdset", SERVICE_ID, "D:(A;;CCLCSWLOCRRC;;;IU)"]);
  assert.deepEqual(windows.startAtBoot(true).args, ["config", SERVICE_ID, "start=", "delayed-auto"]);
  assert.deepEqual(windows.grant("C:\\ProgramData\\InvidVoice", USER).args, ["C:\\ProgramData\\InvidVoice", "/grant", `*${USER}:(OI)(CI)M`, "/Q"]);
  assert.deepEqual(windows.lockData("C:\\ProgramData\\InvidVoice").args, ["C:\\ProgramData\\InvidVoice", "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"]);
  assert.deepEqual(windows.wrapper(layout, "install"), { file: layout.wrapper, args: ["install"] });
  // Input to PowerShell travels in the environment; the script itself is fixed.
  const lookup = windows.powershell("$env:INVID_VOICE_INPUT", "DESKTOP-1\\sam'; Remove-Item C:\\ -Recurse; '");
  assert.equal(lookup.env?.INVID_VOICE_INPUT, "DESKTOP-1\\sam'; Remove-Item C:\\ -Recurse; '");
  assert.ok(lookup.args.every((arg) => !arg.includes("sam")));
  assert.equal(Buffer.from(lookup.args.at(-1)!, "base64").toString("utf16le"), "$env:INVID_VOICE_INPUT");
});

test("task definitions run the fixed helper and the hidden tray", () => {
  const helper = switchTask(layout);
  assert.equal(helper.command, layout.node);
  assert.equal(helper.arguments, '"C:\\Program Files\\Invid Voice Server\\app\\src\\main.ts" service run-switch');
  const text = taskXml(helper);
  assert.match(text, /<UserId>S-1-5-18<\/UserId><RunLevel>HighestAvailable<\/RunLevel>/);
  // Only SYSTEM (the service) and administrators may see, change or run it.
  assert.match(text, /<SecurityDescriptor>D:P\(A;;FA;;;SY\)\(A;;FA;;;BA\)<\/SecurityDescriptor>/);
  assert.match(text, /<Arguments>&#34;C:\\Program Files\\Invid Voice Server\\app\\src\\main.ts&#34; service run-switch<\/Arguments>/);
  assert.match(text, /<ExecutionTimeLimit>PT15M<\/ExecutionTimeLimit>/);

  const tray = taskXml(trayTask(layout, USER, 22631));
  assert.match(tray, new RegExp(`<UserId>${USER}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>`));
  assert.match(tray, /<ExecutionTimeLimit>PT0S<\/ExecutionTimeLimit>/);
  assert.match(tray, /<Command>C:\\Windows\\System32\\conhost.exe<\/Command>/);
  assert.throws(() => taskXml(trayTask(layout, "Everyone", 22631)), /Not a SID/);

  const launch = trayLaunch(layout, env, 17763);
  assert.equal(launch.arguments, '--headless "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File "C:\\Program Files\\Invid Voice Server\\tray\\tray.ps1"');
  // Before Windows 10 1809 conhost has no --headless: PowerShell hides its own window.
  assert.deepEqual(trayLaunch(layout, env, 14393), { command: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", arguments: '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File "C:\\Program Files\\Invid Voice Server\\tray\\tray.ps1"' });
  const encoded = utf16("<a/>");
  assert.deepEqual([...encoded.subarray(0, 2)], [0xff, 0xfe]);
  assert.equal(encoded.subarray(2).toString("utf16le"), "<a/>");
});

test("only our scheduled tasks are picked out for removal", () => {
  const csv = [
    '"\\Invid Voice Server\\Switch mode","N/A","Ready"',
    `"\\Invid Voice Server\\Tray ${USER}","N/A","Running"`,
    '"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag","N/A","Ready"',
    '"\\Invid Voice Server Other","N/A","Ready"',
  ].join("\r\n");
  assert.deepEqual(ourTasks(csv), ["\\Invid Voice Server\\Switch mode", `\\Invid Voice Server\\Tray ${USER}`]);
});

test("the tray icon is drawn from the brand mark into a multi-size .ico", () => {
  // Path data: implicit repeats, relative moves, shorthand curves, compact arc flags.
  const rings = flattenPath("M0 0h10v10H0zm20 0l5 5 5-5z", 4);
  assert.equal(rings.length, 2);
  assert.deepEqual(rings[0], [[0, 0], [10, 0], [10, 10], [0, 10]]);
  assert.deepEqual(rings[1], [[20, 0], [25, 5], [30, 0]]);
  assert.equal(flattenPath("M0 0a5 5 0 0110 0z", 8)[0].length, 9);

  const svg = '<svg viewBox="0 0 10 10"><path fill="#f00" d="M0 0h10v10H0z"/></svg>';
  assert.equal(readSvg(svg).shapes[0].fill.join(), "255,0,0");
  const pixels = drawIcon(svg, 16, "running");
  assert.equal(pixels.length, 16 * 16 * 4);
  assert.deepEqual([...pixels.subarray(4 * 17, 4 * 17 + 4)], [255, 0, 0, 255]); // the mark
  assert.equal(pixels[(15 * 16 + 12) * 4 + 1], 0xa5); // the green dot, bottom right

  const ico = encodeIco([{ size: 16, rgba: pixels }, { size: 256, rgba: Buffer.alloc(256 * 256 * 4) }]);
  assert.equal(ico.readUInt16LE(2), 1);
  assert.equal(ico.readUInt16LE(4), 2);
  assert.equal(ico[6], 16);
  assert.equal(ico[22], 0); // 256 is written as 0
  const bitmap = ico.subarray(ico.readUInt32LE(6 + 12));
  assert.equal(bitmap.readUInt32LE(0), 40);
  assert.equal(bitmap.readInt32LE(8), 32); // height counts the mask too
  const png = ico.subarray(ico.readUInt32LE(22 + 12));
  assert.deepEqual([...png.subarray(1, 4)], [0x50, 0x4e, 0x47]);
  assert.deepEqual(encodePng(Buffer.alloc(4), 1, 1).subarray(12, 16).toString(), "IHDR");
});
