# Removes Invid Voice Server: the service or tray, its scheduled tasks, the
# sign-in entry and Start menu shortcut, the firewall rules (port and program)
# and the program files. Channels, text history and settings in
# %ProgramData%\InvidVoice are kept unless you pass -Purge; the tray account's
# access to them is removed either way.
#Requires -RunAsAdministrator
param([switch]$Purge)
$ErrorActionPreference = 'Stop'

$prefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$wrapper = Join-Path $prefix 'invid-voice-service.exe'
$node = Join-Path $prefix 'node.exe'

# The service, the scheduled tasks and the tray account's access to the data.
if (Test-Path -LiteralPath $node) {
  $env:INVID_VOICE_DATA = $data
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

if ($Purge) {
  if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force }
  Write-Host 'Invid Voice Server and its data are removed.'
} else {
  Write-Host "Invid Voice Server is removed. Its data is still in $data (remove with -Purge)."
}
