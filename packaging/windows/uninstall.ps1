# Removes Invid Voice Server: the service or tray, its scheduled tasks, the
# sign-in entry and Start menu shortcut, the firewall rules (port and program)
# and the program files. Channels, text history and settings in
# %ProgramData%\InvidVoice are kept unless you pass -Purge; the tray account's
# access to them is removed either way.
#
# Installed apps runs it with -Pause, unelevated: it asks Windows for
# administrator rights, and its window stays open until Enter.
param([switch]$Purge, [switch]$Pause)
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($Purge) { $arguments += '-Purge' }
  if ($Pause) { $arguments += '-Pause' }
  try {
    Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs
  } catch {
    Write-Warning 'Removing Invid Voice Server needs administrator rights.'
    if ($Pause) { Read-Host 'Press Enter to close' | Out-Null }
    exit 1
  }
  exit 0
}

# Says what went wrong, and with -Pause keeps the window open to read it.
trap {
  Write-Warning "Removing Invid Voice Server failed: $($_.Exception.Message)"
  if ($Pause) { Read-Host 'Press Enter to close' | Out-Null }
  exit 1
}

# Where it is: this script's own folder, else where the registry says.
$here = $PSScriptRoot
$helpers = Join-Path $here 'folder.ps1'
if (Test-Path -LiteralPath $helpers) {
  . $helpers
  # Where the registry or the service says, not this script's folder: run from
  # an unpacked zip, that would be the zip.
  $prefix = Get-InstalledPrefix
  if (-not $prefix) { $prefix = $DefaultPrefix }
  $container = Get-ContainerOf $prefix
} else {
  # A copy of uninstall.ps1 from before the folder could be chosen.
  $prefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
  $container = $null
}
$data = Join-Path $env:ProgramData 'InvidVoice'
$wrapper = Join-Path $prefix 'invid-voice-service.exe'
$program = Join-Path $prefix 'invid-voice.exe'
$node = Join-Path $prefix 'node.exe'

# The service, the scheduled tasks and the tray account's access to the data.
$env:INVID_VOICE_DATA = $data
if (Test-Path -LiteralPath $program) {
  & $program service uninstall
} elseif (Test-Path -LiteralPath $node) {
  # 1.0.0, on its Node runtime.
  & $node (Join-Path $prefix 'app\src\main.ts') service uninstall
}
if (Get-Service -Name 'InvidVoiceServer' -ErrorAction SilentlyContinue) {
  Stop-Service -Name 'InvidVoiceServer' -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $wrapper) { & $wrapper uninstall | Out-Null }
}

# Every tray (each one's server stops when its tray goes), then anything left running from here.
$tray = Join-Path $prefix 'tray\tray.ps1'
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($tray) } | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}
$left = @()
$deadline = (Get-Date).AddSeconds(20)
do {
  $left = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($prefix + '\', [StringComparison]::OrdinalIgnoreCase) })
  if ($left.Count -eq 0) { break }
  Start-Sleep -Seconds 1
} while ((Get-Date) -lt $deadline)
foreach ($process in $left) { Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue }

Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'InvidVoiceServerTray' -ErrorAction SilentlyContinue
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Invid Voice Server.lnk'
if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut -Force }
# This account's tray preference. Other accounts' stay in their own registry, unused.
Remove-Item -LiteralPath 'HKCU:\Software\Invid\Voice Server' -Recurse -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName 'Invid Voice Server (*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

# This script lives in the folder it removes, so step out of it first.
Set-Location -LiteralPath $env:TEMP
foreach ($folder in $prefix, "$prefix.new", "$prefix.old", "$prefix.update") {
  if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}
# The container a chosen folder became, once nothing is left in it.
if ($container -and (Test-Path -LiteralPath $container) -and @(Get-ChildItem -LiteralPath $container -Force).Count -eq 0) {
  Remove-Item -LiteralPath $container -Force -ErrorAction SilentlyContinue
}
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\InvidVoiceServer' -Recurse -ErrorAction SilentlyContinue
Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Invid\Voice Server' -Recurse -ErrorAction SilentlyContinue

if ($Purge) {
  if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force }
  Write-Host 'Invid Voice Server and its data are removed.'
} else {
  Write-Host "Invid Voice Server is removed. Its data is still in $data (remove with -Purge)."
}
if ($Pause) { Read-Host 'Press Enter to close' | Out-Null }
