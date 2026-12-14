# Checks for an Invid Voice Server update and installs it (Windows PowerShell 5.1).
#
# Run as SYSTEM by the scheduled task "\Invid Voice Server\Update" every 6
# hours and after boot, and elevated by the tray's Check for updates
# (-Install: install even when the panel has automatic updates off).
#
# `invid-voice update run` reads the signed feed and, when an update is due,
# downloads it, checks it against the feed's signature and unpacks it into
# "<program folder>.update" beside the program folder. This script then runs
# that package's install.ps1. It runs here, in a PowerShell outside the
# program folder, because the installer stops everything running from there
# before it swaps the folders, and puts the old version back if the new one
# does not start. The outcome is reported with `invid-voice update finish`.
param([switch]$Install)
$ErrorActionPreference = 'Stop'

$prefix = $PSScriptRoot
# Keep no handle on the program folder: the installer moves it aside.
Set-Location -LiteralPath (Join-Path $env:SystemRoot 'System32')
$data = Join-Path $env:ProgramData 'InvidVoice'
$logs = Join-Path $data 'logs'
if (-not (Test-Path -LiteralPath $logs)) { New-Item -ItemType Directory -Path $logs -Force | Out-Null }
$log = Join-Path $logs 'update.log'
if ((Test-Path -LiteralPath $log) -and ((Get-Item -LiteralPath $log).Length -gt 5MB)) { Move-Item -LiteralPath $log -Destination (Join-Path $logs 'update.1.log') -Force }
$env:INVID_VOICE_DATA = $data

function Write-Log([string]$text) {
  Add-Content -LiteralPath $log -Value ("{0:u}  {1}" -f (Get-Date), $text) -Encoding UTF8
}

function Invoke-Cli([string[]]$arguments) {
  # (In Windows PowerShell 5.1 a native program's redirected stderr is an error record.)
  $node = Join-Path $prefix 'node.exe'
  $main = Join-Path $prefix 'app\src\main.ts'
  $ErrorActionPreference = 'Continue'
  $lines = @(& $node $main @arguments 2>&1 | ForEach-Object { "$_" })
  $code = $LASTEXITCODE
  foreach ($line in $lines) { Write-Log $line }
  return @{ lines = $lines; code = $code }
}

$runArguments = @('update', 'run')
if ($Install) { $runArguments += '--install' }
$checked = Invoke-Cli $runArguments
$folder = ($checked.lines | Where-Object { $_ -like 'ready *' } | Select-Object -First 1)
$target = ($checked.lines | Where-Object { $_ -like 'target *' } | Select-Object -First 1)
if (-not $folder -or -not $target) { exit $checked.code }
$folder = $folder.Substring(6)
$target = $target.Substring(7)
# Beside the program folder, as updater.ts makes it: in Program Files, or in
# the administrators-only folder an install elsewhere sits in (folder.ps1).
$staging = "$prefix.update"
# The folder update run made: under the admin-only staging folder, nowhere else.
if (-not $folder.StartsWith($staging + '\', [StringComparison]::OrdinalIgnoreCase)) { Write-Log "Refusing a package outside $staging."; exit 1 }

Write-Log "Installing $target from $folder"
$result = 'failed'
try {
  $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $ErrorActionPreference = 'Continue'
  & $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $folder 'install.ps1') *>> $log
  if ($LASTEXITCODE -eq 0) { $result = 'ok' }
} catch {
  Write-Log "The installer did not run: $($_.Exception.Message)"
}
$ErrorActionPreference = 'Stop'
# Whichever version is installed now reports: the new one, or the old one put back.
$finished = Invoke-Cli @('update', 'finish', '--target', $target, '--result', $result)
try { Remove-Item -LiteralPath $staging -Recurse -Force } catch { Write-Log "Could not remove ${staging}: $($_.Exception.Message)" }
exit $finished.code
