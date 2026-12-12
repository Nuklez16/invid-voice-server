# Removes Invid Voice Server. Channels, text history and settings in
# %ProgramData%\InvidVoice are kept unless you pass -Purge.
#Requires -RunAsAdministrator
param([switch]$Purge)
$ErrorActionPreference = 'Stop'

$prefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$wrapper = Join-Path $prefix 'invid-voice-service.exe'

if (Get-Service -Name 'InvidVoiceServer' -ErrorAction SilentlyContinue) {
  Stop-Service -Name 'InvidVoiceServer' -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $wrapper) { & $wrapper uninstall | Out-Null }
}
Get-NetFirewallRule -DisplayName 'Invid Voice Server (*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule

# This script lives in the folder it removes, so step out of it first.
Set-Location -LiteralPath $env:TEMP
if (Test-Path -LiteralPath $prefix) { Remove-Item -LiteralPath $prefix -Recurse -Force -ErrorAction SilentlyContinue }

if ($Purge) {
  if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force }
  Write-Host 'Invid Voice Server and its data are removed.'
} else {
  Write-Host "Invid Voice Server is removed. Its data is still in $data (remove with -Purge)."
}
