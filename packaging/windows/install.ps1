# Installs or updates Invid Voice Server on Windows Server 2019 or later (x64).
# Run from the unpacked package in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$prefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$service = 'InvidVoiceServer'
$here = $PSScriptRoot
$wrapper = Join-Path $prefix 'invid-voice-service.exe'

if (-not [Environment]::Is64BitOperatingSystem) { throw 'This package is for 64-bit Windows.' }

$updating = [bool](Get-Service -Name $service -ErrorAction SilentlyContinue)
if ($updating) {
  Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
  & $wrapper uninstall | Out-Null
}

# The program files are replaced whole; everything worth keeping is in $data.
if (Test-Path -LiteralPath $prefix) { Remove-Item -LiteralPath $prefix -Recurse -Force }
New-Item -ItemType Directory -Path $prefix, $data, (Join-Path $data 'logs') -Force | Out-Null
foreach ($item in 'app', 'node.exe', 'invid-voice.cmd', 'invid-voice-service.exe', 'invid-voice-service.xml', 'uninstall.ps1', 'VERSION') {
  Copy-Item -LiteralPath (Join-Path $here $item) -Destination $prefix -Recurse -Force
}

# Only administrators and the service read the database, keys and certificate.
icacls $data /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null

$rules = @(
  @{ Name = 'Invid Voice Server (app, TCP 9987)'; Protocol = 'TCP'; Port = 9987 },
  @{ Name = 'Invid Voice Server (media, UDP 7882)'; Protocol = 'UDP'; Port = 7882 },
  @{ Name = 'Invid Voice Server (media fallback, TCP 7881)'; Protocol = 'TCP'; Port = 7881 }
)
foreach ($rule in $rules) {
  if (-not (Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol $rule.Protocol -LocalPort $rule.Port | Out-Null
  }
}

& $wrapper install | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Registering the service failed ($LASTEXITCODE)." }
Start-Service -Name $service

Write-Host ''
Write-Host "Invid Voice Server $((Get-Content (Join-Path $prefix 'VERSION')).Trim()) is running."
if (-not $updating) {
  Start-Sleep -Seconds 3
  $env:INVID_VOICE_DATA = $data
  $code = & (Join-Path $prefix 'node.exe') (Join-Path $prefix 'app\src\main.ts') setup-code
  Write-Host ''
  Write-Host "  Setup code:  $code"
  Write-Host '  Web panel:   http://127.0.0.1:9988  (this machine only)'
  Write-Host ''
  Write-Host 'Open the panel in a browser on this server and finish setup with the code above.'
  Write-Host 'Windows Firewall now allows 9987/tcp, 7882/udp and 7881/tcp. Open the same'
  Write-Host 'ports on your router or cloud firewall.'
}
Write-Host ''
Write-Host "Logs: $(Join-Path $data 'logs')"
