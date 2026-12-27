// Which panel address the Windows tray opens, run from the real script with
// PowerShell where there is one (CI's Ubuntu image has it).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const pwsh = process.env.PWSH || (process.platform === "win32" ? "powershell.exe" : "pwsh");
const missing = spawnSync(pwsh, ["-NoProfile", "-Command", "exit 0"]).status !== 0;
const tray = join(import.meta.dirname, "..", "packaging", "windows", "tray", "tray.ps1");

// Only the functions and the file names are taken from the script: the rest needs a Windows desktop.
const lookup = `
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$errors = $null
$script = [System.Management.Automation.Language.Parser]::ParseFile($env:TRAY, [ref]$null, [ref]$errors)
if ($errors) { throw ($errors | Out-String) }
$prefix = $env:PREFIX; $data = $env:DATA
foreach ($part in $script.FindAll({ param($n)
  ($n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-Panel') -or
  ($n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -in '$servicePanelFile', '$trayPanelFile') }, $false)) {
  . ([scriptblock]::Create($part.Extent.Text))
}
foreach ($m in 'service', 'tray') {
  $script:mode = @{ mode = $m }
  $panel = Read-Panel
  "$m $($panel.url) $($panel.address) $($panel.port)"
}`;

test("the tray opens the panel where the server says it is", { skip: missing && "PowerShell is not installed" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "invid-tray-"));
  const [prefix, data] = [join(dir, "program"), join(dir, "data")];
  mkdirSync(join(prefix, "state"), { recursive: true });
  mkdirSync(data);
  const read = () => {
    const done = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-Command", lookup], { encoding: "utf8", env: { ...process.env, TRAY: tray, PREFIX: prefix, DATA: data } });
    assert.equal(done.status, 0, done.stderr);
    return done.stdout.trim().split(/\r?\n/);
  };
  const usual = "http://127.0.0.1:9988 127.0.0.1 9988";
  try {
    assert.deepEqual(read(), [`service ${usual}`, `tray ${usual}`]);
    // Each mode has its own file.
    writeFileSync(join(prefix, "state", "panel.json"), '{"port":9000,"url":"https://127.0.0.1:9000"}\n');
    writeFileSync(join(data, "panel.json"), '{"port":9001,"url":"http://[::1]:9001"}\n');
    assert.deepEqual(read(), ["service https://127.0.0.1:9000 127.0.0.1 9000", "tray http://[::1]:9001 ::1 9001"]);
    // A broken file, or one that names a program, is not followed.
    writeFileSync(join(prefix, "state", "panel.json"), '{"port":90');
    writeFileSync(join(data, "panel.json"), '{"port":9001,"url":"C:\\\\Windows\\\\System32\\\\calc.exe"}\n');
    assert.deepEqual(read(), [`service ${usual}`, `tray ${usual}`]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
