# Installs or updates Invid Voice Server on Windows 10/11 or Windows Server
# 2019 or later (x64). Run from the unpacked package in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# How the server runs:
#   -Mode Service   a Windows service: runs whether or not anyone is signed in (default)
#   -Mode Tray      from the tray icon, as you, only while you are signed in
# Without -Mode a new install asks (when someone is there to answer), and an
# update keeps the mode it had.
# -User names the Windows account whose tray runs or controls the server; the
# default is the account signed in to this desktop (also when an administrator
# elevated this window for them).
# -InstallDir puts a new install somewhere other than Program Files (see
# folder.ps1: the program goes in a "program" folder inside it, which only
# administrators may change). An update stays where it is; to move an
# install, uninstall it first (the data is kept).
# Setup.exe runs this script with -Mode and -InstallDir.
#
# Like install.sh, it checks everything it can before it stops the running
# server, stages the new files beside the old ones, and puts the old ones back
# with their original mode if anything after the stop fails.
#
# This is the native server (invid-voice.exe, no Node runtime). It installs on
# a machine without a server, over 1.0.0, or over a later native release;
# never over anything older, and never as a downgrade (invid-voice upgrade
# version). The data in %ProgramData%\InvidVoice is kept, checked first
# (invid-voice upgrade data) and backed up.
#Requires -RunAsAdministrator
param(
  [ValidateSet('Service', 'Tray')][string]$Mode,
  [string]$User,
  [string]$InstallDir
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
. (Join-Path $here 'folder.ps1')

# Where: the folder asked for (an install there is must already be in it),
# else the install there is, else Program Files.
$installedPrefix = Get-InstalledPrefix
if ($InstallDir) {
  $prefix = Get-PrefixFor $InstallDir
  if ($installedPrefix -and -not (Test-SameFolder $installedPrefix $prefix)) {
    throw "Invid Voice Server is already installed in $installedPrefix. To move it, uninstall it first (its data is kept), then install again. Nothing was changed."
  }
  # A new install's folder; the folder of an install there is gets New-Container's check below.
  if (-not $installedPrefix) {
    $problem = Get-FolderProblem $InstallDir
    if ($problem) { throw "$problem Nothing was changed." }
  }
} elseif ($installedPrefix) {
  $prefix = $installedPrefix
} else {
  $prefix = $DefaultPrefix
}
$container = Get-ContainerOf $prefix
if ($container -and -not $installedPrefix) {
  $problem = Get-FolderProblem $container
  if ($problem) { throw "$problem Nothing was changed." }
}
$staged = "$prefix.new"
$backup = "$prefix.old"
$data = Join-Path $env:ProgramData 'InvidVoice'
$service = 'InvidVoiceServer'
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$runValue = 'InvidVoiceServerTray'
$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Invid Voice Server.lnk'
$items = @('invid-voice.exe', 'panel', 'tray', 'invid-voice.cmd', 'invid-voice-service.exe', 'invid-voice-service.xml', 'folder.ps1', 'uninstall.ps1', 'update.ps1', 'VERSION')
$exe = 'invid-voice.exe'
# 1.0.0's program rules: removed once this install has succeeded.
$oldProgramRules = @('Invid Voice Server (program, node.exe)', 'Invid Voice Server (program, invid-relay.exe)')

# --- Checks, before anything is stopped ---------------------------------------
if (-not [Environment]::Is64BitOperatingSystem) { throw 'This package is for 64-bit Windows.' }
# 32-bit PowerShell sees "Program Files (x86)" and a redirected registry.
if (-not [Environment]::Is64BitProcess) { throw 'Run from 64-bit PowerShell, not "Windows PowerShell (x86)".' }
foreach ($item in $items) {
  if (-not (Test-Path -LiteralPath (Join-Path $here $item))) { throw "The package is incomplete: $item is missing. Unpack the whole zip again and run install.ps1 from it." }
}
# (In Windows PowerShell 5.1 a native program's stderr, redirected, is an error record, hence the try.)
try {
  $packageVersion = (& (Join-Path $here $exe) --version 2>&1 | Out-String).Trim()
  $versionExit = $LASTEXITCODE
} catch {
  $packageVersion = $_.Exception.Message
  $versionExit = 1
}
if ($versionExit -ne 0) { throw "The server program does not run on this machine, so nothing was changed: $packageVersion" }

# What was installed before, to keep its mode and account.
$previous = $null
$modeFile = Join-Path $prefix 'run-mode.json'
if (Test-Path -LiteralPath $modeFile) {
  try { $previous = (Get-Content -LiteralPath $modeFile -Raw -Encoding UTF8) | ConvertFrom-Json } catch { $previous = $null }
}
# 1.0.0 ran on the bundled Node runtime (node.exe); a native release is invid-voice.exe.
$fromNode = Test-Path -LiteralPath (Join-Path $prefix 'node.exe')
$updating = $fromNode -or (Test-Path -LiteralPath (Join-Path $prefix $exe)) -or [bool](Get-Service -Name $service -ErrorAction SilentlyContinue)

$preflight = Join-Path $here $exe
$targetVersion = (Get-Content -LiteralPath (Join-Path $here 'VERSION') -Raw).Trim()
if ($targetVersion -ne $packageVersion) { throw 'The package version does not match VERSION.' }
if ($updating) {
  $installedVersion = ''
  if (Test-Path -LiteralPath (Join-Path $prefix 'VERSION')) { $installedVersion = (Get-Content -LiteralPath (Join-Path $prefix 'VERSION') -Raw).Trim() }
  if (-not $installedVersion) { throw 'Cannot identify the installed version.' }
  & $preflight upgrade version $targetVersion $installedVersion
} else {
  & $preflight upgrade version $targetVersion
}
if ($LASTEXITCODE -ne 0) { throw 'Unsupported upgrade. Install 1.0.0 before the native release.' }
if (Test-Path -LiteralPath $backup) { throw "Resolve the previous recovery folder first: $backup" }

if (-not $Mode) {
  if ($previous -and $previous.mode -eq 'tray') { $Mode = 'Tray' }
  elseif ($updating) { $Mode = 'Service' }
  else {
    $Mode = 'Service'
    # Ask only when someone can answer: not with redirected input or -NonInteractive.
    $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() -contains '-NonInteractive')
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
$modeName = $Mode.ToLowerInvariant()

# The account the tray belongs to: the one given, the one from before, or the
# owner of this desktop session's Explorer.
$sid = $null
if ($User) {
  try {
    if ($User -match '^S-1-[0-9-]+$') { $sid = (New-Object System.Security.Principal.SecurityIdentifier($User)).Value }
    else { $sid = (New-Object System.Security.Principal.NTAccount($User)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
  } catch {
    throw "Windows does not know the account '$User'. Give it as COMPUTER\name, DOMAIN\name or a SID. Nothing was changed."
  }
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

# --- Stage the new files beside the old ones ----------------------------------
# Outside Program Files, the container (and any folder made above it) is made
# for administrators only before anything goes in; an existing one must still be.
if ($container) { New-Container $container }
if (Test-Path -LiteralPath $staged) { throw "Resolve the previous staging folder first: $staged" }
New-Item -ItemType Directory -Path $staged -Force | Out-Null
foreach ($item in $items) {
  Copy-Item -LiteralPath (Join-Path $here $item) -Destination $staged -Recurse -Force
}
# Files from a downloaded zip carry the internet zone mark; drop it.
try { Get-ChildItem -LiteralPath $staged -Recurse -File | Unblock-File } catch { Write-Warning "Could not unblock the program files: $($_.Exception.Message)" }

# Stop whatever runs now: the service, every tray (each one's server stops when
# its tray goes), and anything still running from the program folder.
function Stop-Everything([string]$folder) {
  if (Get-Service -Name $service -ErrorAction SilentlyContinue) {
    Stop-Service -Name $service -Force -ErrorAction SilentlyContinue
    $wrapper = Join-Path $folder 'invid-voice-service.exe'
    if (Test-Path -LiteralPath $wrapper) { & $wrapper uninstall | Out-Null }
  }
  $tray = Join-Path $folder 'tray\tray.ps1'
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($tray) } | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  }
  $left = @()
  $deadline = (Get-Date).AddSeconds(20)
  do {
    $left = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($folder + '\', [StringComparison]::OrdinalIgnoreCase) })
    if ($left.Count -eq 0) { break }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $deadline)
  foreach ($process in $left) { Stop-Process -Id $process.ProcessId -Force -ErrorAction SilentlyContinue }
  if (Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($folder + '\', [StringComparison]::OrdinalIgnoreCase) }) {
    throw 'The old server is still running. Cannot safely copy the database.'
  }
}

# Never fatal: the installed server works without these.
function Invoke-Optional([string]$what, [scriptblock]$work) {
  try { & $work } catch { Write-Warning "${what}: $($_.Exception.Message)" }
}

# Recorded before anything changes, so a failed new install that leaves the
# service running can be installed over or removed.
if (-not (Test-Path -LiteralPath $InstallKey)) { New-Item -Path $InstallKey -Force | Out-Null }
Set-ItemProperty -LiteralPath $InstallKey -Name InstallDir -Value $prefix -Type String

function New-PrivateFolder([string]$dir) {
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
  [System.IO.Directory]::CreateDirectory($dir, $acl) | Out-Null
}

# Keep recovered files private until service installation restores access.
# The parent of the snapshot is private to SYSTEM and administrators.
function New-DataSnapshot {
  & (Join-Path $staged $exe) upgrade data $data
  if ($LASTEXITCODE -ne 0) { throw 'Data integrity or link check failed.' }
  $dir = Join-Path $env:ProgramData ("InvidVoice-before-upgrade-" + [guid]::NewGuid().ToString('N'))
  New-PrivateFolder $dir
  $copy = Join-Path $dir 'data'
  Copy-Item -LiteralPath $data -Destination $copy -Recurse -Force
  & (Join-Path $staged $exe) upgrade data $copy
  if ($LASTEXITCODE -ne 0) { throw 'Backup validation failed.' }
  Write-Host "Pre-upgrade backup: $dir"
  return $dir
}

$snapshot = $null
$swapped = $false
$hadOld = $false
try {
  Stop-Everything $prefix

  # --- Swap: the old folder stays as .old until the new server answers ---------
  if ($updating -or (Test-Path -LiteralPath (Join-Path $data 'voice.db'))) {
    $snapshot = New-DataSnapshot
  }
  if (Test-Path -LiteralPath $prefix) {
    Move-Item -LiteralPath $prefix -Destination $backup
    $hadOld = $true
  }
  Move-Item -LiteralPath $staged -Destination $prefix
  $swapped = $true
  New-Item -ItemType Directory -Path $data, (Join-Path $data 'logs') -Force | Out-Null

  # Port rules, and program rules for the two programs that listen.
  Invoke-Optional 'Adding the firewall rules' {
    $rules = @(
      @{ Name = 'Invid Voice Server (app, TCP 9987)'; Protocol = 'TCP'; Port = 9987 },
      @{ Name = 'Invid Voice Server (app, UDP 9987)'; Protocol = 'UDP'; Port = 9987 }
    )
    foreach ($rule in $rules) {
      if (-not (Get-NetFirewallRule -DisplayName $rule.Name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $rule.Name -Direction Inbound -Action Allow -Protocol $rule.Protocol -LocalPort $rule.Port | Out-Null
      }
    }
  }
  Invoke-Optional 'Adding the firewall program rules' {
    # The one program listens on both ports (1.0.0 had node.exe and invid-relay.exe).
    $programs = @(
      @{ Name = 'Invid Voice Server (program, invid-voice.exe)'; Path = (Join-Path $prefix $exe) }
    )
    foreach ($program in $programs) {
      Get-NetFirewallRule -DisplayName $program.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
      New-NetFirewallRule -DisplayName $program.Name -Direction Inbound -Action Allow -Program $program.Path | Out-Null
    }
  }

  # The tray starts at every sign-in, hidden. From Windows 10 1809 (build
  # 17763) through a headless console, so nothing flashes; before that
  # PowerShell hides its own window. In service mode every account gets it
  # (its status; the controls only for the account set up); in tray mode other
  # accounts exit at once. Each user can turn it off in its menu. A Start menu
  # entry brings it back after Quit. update.ps1 runs this installer, so every
  # update writes the entry again.
  $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $trayScriptArguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -STA -File `"$(Join-Path $prefix 'tray\tray.ps1')`""
  if ([Environment]::OSVersion.Version.Build -ge 17763) {
    $trayProgram = Join-Path $env:SystemRoot 'System32\conhost.exe'
    $trayArguments = "--headless `"$powershell`" $trayScriptArguments"
  } else {
    $trayProgram = $powershell
    $trayArguments = $trayScriptArguments
  }
  Invoke-Optional 'Adding the tray to sign-in' {
    Set-ItemProperty -LiteralPath $runKey -Name $runValue -Value "`"$trayProgram`" $trayArguments -AtSignIn" -Type String
  }
  Invoke-Optional 'Adding the Start menu shortcut' {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut($shortcut)
    $link.TargetPath = $trayProgram
    $link.Arguments = $trayArguments
    $link.WorkingDirectory = $prefix
    $link.IconLocation = (Join-Path $prefix 'tray\server-running.ico') + ',0'
    $link.Description = 'Shows and controls Invid Voice Server in the notification area.'
    $link.Save()
  }

  # The mode itself: the service, the data folder's permissions, run-mode.json,
  # starting the server and waiting for it to answer. The tray parts (its
  # rights on the service, the panel's switch task, starting the tray) only warn.
  $program = Join-Path $prefix $exe
  $env:INVID_VOICE_DATA = $data
  & $program service install --mode $modeName --user $sid
  if ($LASTEXITCODE -ne 0) { throw "Setting up $modeName mode failed (exit code $LASTEXITCODE); see the messages above." }

  # The mode, for Setup, and an entry in Installed apps. Uninstalling from
  # there runs uninstall.ps1, which asks Windows for administrator rights itself.
  Invoke-Optional 'Recording the mode' { Set-ItemProperty -LiteralPath $InstallKey -Name Mode -Value $modeName -Type String }
  Invoke-Optional 'Adding Invid Voice Server to Installed apps' {
    $version = (Get-Content -LiteralPath (Join-Path $prefix 'VERSION')).Trim()
    $sizeKb = [int]((Get-ChildItem -LiteralPath $prefix -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1KB)
    $uninstall = "`"$powershell`" -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $prefix 'uninstall.ps1')`" -Pause"
    if (-not (Test-Path -LiteralPath $UninstallKey)) { New-Item -Path $UninstallKey -Force | Out-Null }
    $entry = @{
      DisplayName = 'Invid Voice Server'; DisplayVersion = $version; Publisher = 'Invid'
      InstallLocation = $(if ($container) { $container } else { $prefix })
      DisplayIcon = (Join-Path $prefix 'tray\server-running.ico'); UninstallString = $uninstall
      URLInfoAbout = 'https://invid.au'
    }
    foreach ($name in $entry.Keys) { Set-ItemProperty -LiteralPath $UninstallKey -Name $name -Value $entry[$name] -Type String }
    foreach ($name in 'NoModify', 'NoRepair') { Set-ItemProperty -LiteralPath $UninstallKey -Name $name -Value 1 -Type DWord }
    Set-ItemProperty -LiteralPath $UninstallKey -Name EstimatedSize -Value $sizeKb -Type DWord
  }

  # 1.0.0's update task ran this from "<program folder>.update" and reports
  # the outcome with the program it had, which this install has replaced.
  # So report it here, with the program that is now installed.
  if ($fromNode -and $here.StartsWith("$prefix.update\", [StringComparison]::OrdinalIgnoreCase)) {
    Invoke-Optional 'Reporting the update' {
      & $program update finish --target $targetVersion --result ok | Out-Null
    }
  }

  Invoke-Optional 'Removing the firewall rules for 1.0.0''s programs' {
    foreach ($old in $oldProgramRules) { Get-NetFirewallRule -DisplayName $old -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
  }

  # Last: nothing after this can fail and need the old version back.
  if ($hadOld) { Invoke-Optional 'Removing the previous version' { Remove-Item -LiteralPath $backup -Recurse -Force } }
} catch {
  $failure = $_.Exception.Message
  Write-Warning "Installing failed: $failure"
  Write-Warning 'Putting the previous state back.'
  try {
    if ($swapped) {
      Stop-Everything $prefix
      if ($snapshot) {
        # Keep writes from the failed version for explicit reconciliation.
        Move-Item -LiteralPath $data -Destination (Join-Path $snapshot 'failed-data')
        New-PrivateFolder $data
        Get-ChildItem -LiteralPath (Join-Path $snapshot 'data') -Force | ForEach-Object {
          Copy-Item -LiteralPath $_.FullName -Destination $data -Recurse -Force
        }
        Write-Warning "Review writes in $snapshot\failed-data before reconciling."
      }
      Move-Item -LiteralPath $prefix -Destination $staged
    }
    if ($hadOld) { Move-Item -LiteralPath $backup -Destination $prefix }
    if ($updating) {
      $restoreMode = if ($previous -and $previous.mode -eq 'tray') { 'tray' } else { 'service' }
      $restoreUser = if ($previous -and $previous.userSid) { $previous.userSid } else { $sid }
      $env:INVID_VOICE_DATA = $data
      # The version put back: 1.0.0 on its Node runtime, or a native release.
      if (Test-Path -LiteralPath (Join-Path $prefix 'node.exe')) {
        Get-NetFirewallRule -DisplayName 'Invid Voice Server (program, invid-voice.exe)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        & (Join-Path $prefix 'node.exe') (Join-Path $prefix 'app\src\main.ts') service install --mode $restoreMode --user $restoreUser
      } else {
        & (Join-Path $prefix $exe) service install --mode $restoreMode --user $restoreUser
      }
      if ($LASTEXITCODE -ne 0) { throw 'Could not restore the previous service or tray mode.' }
      Write-Warning "Restored the previous $restoreMode installation."
    }
  } catch {
    Write-Warning "Putting the previous state back failed too: $($_.Exception.Message)"
  }
  if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Recurse -Force -ErrorAction SilentlyContinue }
  throw "Installing Invid Voice Server failed: $failure"
}

Write-Host ''
Write-Host "Invid Voice Server $((Get-Content (Join-Path $prefix 'VERSION')).Trim()) is installed in $modeName mode."
if (-not $updating) {
  Start-Sleep -Seconds 3
  $code = & $program setup-code
  # Kept data can have the panel somewhere else than a new server does.
  $panel = & $program panel-url
  if ($LASTEXITCODE -ne 0 -or -not $panel) { $panel = 'http://127.0.0.1:9988' }
  $reach = ''
  if ($panel -like 'http://*') { $reach = '  (this machine only)' }
  Write-Host ''
  Write-Host "  Setup code:  $code"
  Write-Host "  Web panel:   $panel$reach"
  Write-Host ''
  Write-Host 'Open the panel in a browser on this machine and finish setup with the code above.'
  Write-Host 'Windows Firewall now allows 9987/tcp and 9987/udp. Open the same'
  Write-Host 'ports on your router or cloud firewall.'
}
if ($Mode -eq 'Tray') { Write-Host 'The server runs while its account is signed in; the tray icon starts and stops it.' }
Write-Host ''
Write-Host "Logs: $(Join-Path $data 'logs')"
