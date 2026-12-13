# Installs or updates Invid Voice Server on Windows 10/11 or Windows Server
# 2019 or later (x64). Run from the unpacked package in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# How the server runs:
#   -Mode Service   a Windows service: runs whether or not anyone is signed in (default)
#   -Mode Tray      from the tray icon, as you, only while you are signed in
# Without -Mode a new install asks, and an update keeps the mode it had.
# -User names the Windows account whose tray runs or controls the server; the
# default is the account signed in to this desktop (also when an administrator
# elevated this window for them).
#Requires -RunAsAdministrator
param(
  [ValidateSet('Service', 'Tray')][string]$Mode,
  [string]$User
)
$ErrorActionPreference = 'Stop'

$prefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$service = 'InvidVoiceServer'
$here = $PSScriptRoot
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'InvidVoiceServerTray'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Invid Voice Server.lnk'

if (-not [Environment]::Is64BitOperatingSystem) { throw 'This package is for 64-bit Windows.' }

# What was installed before, to keep its mode and account.
$previous = $null
$modeFile = Join-Path $prefix 'run-mode.json'
if (Test-Path -LiteralPath $modeFile) {
  try { $previous = (Get-Content -LiteralPath $modeFile -Raw -Encoding UTF8) | ConvertFrom-Json } catch { $previous = $null }
}
$updating = (Test-Path -LiteralPath (Join-Path $prefix 'node.exe')) -or [bool](Get-Service -Name $service -ErrorAction SilentlyContinue)

if (-not $Mode) {
  if ($previous -and $previous.mode -eq 'tray') { $Mode = 'Tray' }
  elseif ($updating) { $Mode = 'Service' }
  else {
    $Mode = 'Service'
    $interactive = [Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -contains '-NonInteractive')
    if ($interactive) {
      $choices = [System.Management.Automation.Host.ChoiceDescription[]]@(
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Service', 'A Windows service: runs whether or not anyone is signed in.'),
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Tray', 'From the tray icon, as you, only while you are signed in.')
      )
      try {
        if ($Host.UI.PromptForChoice('How should the server run?', 'You can switch later in the web panel or the tray icon.', $choices, 0) -eq 1) { $Mode = 'Tray' }
      } catch { }
    }
  }
}

# The account the tray belongs to: the one given, the one from before, or the
# owner of this desktop session's Explorer.
$sid = $null
if ($User) {
  if ($User -match '^S-1-[0-9-]+$') { $sid = $User }
  else { $sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
} elseif ($previous -and $previous.PSObject.Properties['userSid'] -and $previous.userSid) {
  $sid = [string]$previous.userSid
} else {
  try {
    $session = (Get-Process -Id $PID).SessionId
    $explorer = Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session" | Select-Object -First 1
    if ($explorer) { $sid = (Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid).Sid }
  } catch { }
  if (-not $sid) { $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
}

# Stop whatever runs now: the service, every tray (each one's server stops when
# its tray goes), and anything still running from the program folder.
function Stop-Everything {
  if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
    Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
    $wrapper = Join-Path $prefix 'invid-voice-service.exe'
    if (Test-Path -LiteralPath $wrapper) { & $wrapper uninstall | Out-Null }
  }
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
}
Stop-Everything

# The program files are replaced whole; everything worth keeping is in $data.
if (Test-Path -LiteralPath $prefix) { Remove-Item -LiteralPath $prefix -Recurse -Force }
New-Item -ItemType Directory -Path $prefix, $data, (Join-Path $data 'logs') -Force | Out-Null
foreach ($item in 'app', 'node.exe', 'tray', 'invid-voice.cmd', 'invid-voice-service.exe', 'invid-voice-service.xml', 'uninstall.ps1', 'VERSION') {
  Copy-Item -LiteralPath (Join-Path $here $item) -Destination $prefix -Recurse -Force
}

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

# The tray starts at every sign-in, hidden (a headless console, so nothing
# flashes). For other accounts it exits at once; each user can turn it off in
# its menu. A Start menu entry brings it back after Quit.
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
$trayArguments = "--headless `"$powershell`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File `"$(Join-Path $prefix 'tray\tray.ps1')`""
Set-ItemProperty -LiteralPath $runKey -Name $runValue -Value "`"$conhost`" $trayArguments -AtSignIn" -Type String
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($shortcut)
$link.TargetPath = $conhost
$link.Arguments = $trayArguments
$link.WorkingDirectory = $prefix
$link.IconLocation = (Join-Path $prefix 'tray\server-running.ico') + ',0'
$link.Description = 'Shows and controls Invid Voice Server in the notification area.'
$link.Save()

# The mode itself: the service and its rights, the data folder's permissions,
# run-mode.json, and starting the server (and the tray, if its account is signed in).
$node = Join-Path $prefix 'node.exe'
$main = Join-Path $prefix 'app\src\main.ts'
$env:INVID_VOICE_DATA = $data
$modeName = $Mode.ToLowerInvariant()
& $node $main service install --mode $modeName --user $sid
if ($LASTEXITCODE -ne 0) { throw "Setting up $modeName mode failed ($LASTEXITCODE)." }

Write-Host ''
Write-Host "Invid Voice Server $((Get-Content (Join-Path $prefix 'VERSION')).Trim()) is installed in $modeName mode."
if (-not $updating) {
  Start-Sleep -Seconds 3
  $code = & $node $main setup-code
  Write-Host ''
  Write-Host "  Setup code:  $code"
  Write-Host '  Web panel:   http://127.0.0.1:9988  (this machine only)'
  Write-Host ''
  Write-Host 'Open the panel in a browser on this machine and finish setup with the code above.'
  Write-Host 'Windows Firewall now allows 9987/tcp, 7882/udp and 7881/tcp. Open the same'
  Write-Host 'ports on your router or cloud firewall.'
}
if ($Mode -eq 'Tray') { Write-Host 'The server runs while its account is signed in; the tray icon starts and stops it.' }
Write-Host ''
Write-Host "Logs: $(Join-Path $data 'logs')"
