# Invid Voice Server tray icon (Windows PowerShell 5.1, no other runtime).
#
# Service mode: shows the Windows service's state and starts, stops and
# restarts it (the installer lets this account do that without elevation).
# Tray mode: runs the server itself as a hidden child, restarts it if it
# crashes, and stops it on Quit or sign-out. The child's stdin is a pipe from
# here; when it closes, because we stop the server or because this process
# ends in any way, the server shuts itself down.
#
# Started hidden at sign-in by the entry the installer adds:
#   conhost.exe --headless powershell.exe ... -File tray.ps1 -AtSignIn
param([switch]$AtSignIn)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$prefix = Split-Path -Parent $PSScriptRoot
$data = Join-Path $env:ProgramData 'InvidVoice'
$serviceName = 'InvidVoiceServer'
$modeFile = Join-Path $prefix 'run-mode.json'
$switchFile = Join-Path $prefix 'state\switch.json'
$updateFile = Join-Path $prefix 'state\update.json'
$servicePanelFile = Join-Path $prefix 'state\panel.json'
$trayPanelFile = Join-Path $data 'panel.json'
$updateScript = Join-Path $prefix 'update.ps1'
$prefsKey = 'HKCU:\Software\Invid\Voice Server'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

function Get-Pref([string]$name, $default) {
  try {
    $item = Get-ItemProperty -LiteralPath $prefsKey -Name $name -ErrorAction Stop
    return $item.$name
  } catch {
    return $default
  }
}

function Read-Mode {
  $result = @{ mode = 'service'; userSid = $null; userName = $null }
  try {
    $json = (Get-Content -LiteralPath $modeFile -Raw -Encoding UTF8) | ConvertFrom-Json
    if ($json.mode -eq 'tray') { $result.mode = 'tray' }
    if ($json.PSObject.Properties['userSid'] -and $json.userSid) { $result.userSid = [string]$json.userSid }
    if ($json.PSObject.Properties['userName'] -and $json.userName) { $result.userName = [string]$json.userName }
  } catch { }
  return $result
}

$mode = Read-Mode
if ($AtSignIn) {
  # Turned off in this account's menu.
  if ((Get-Pref 'StartAtSignIn' 1) -eq 0) { exit 0 }
  # Tray mode runs the server from one account's tray, so only that account
  # starts it. A service runs for everyone: every signed-in account gets the
  # icon and its status, and the account it was set up for also its controls.
  if ($mode.mode -eq 'tray' -and $mode.userSid -and $mode.userSid -ne $me) { exit 0 }
}

# One tray per signed-in user.
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\InvidVoiceServerTray', [ref]$createdNew)
if (-not $createdNew) { exit 0 }

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.ServiceProcess
[System.Windows.Forms.Application]::EnableVisualStyles()

$version = ''
try { $version = (Get-Content -LiteralPath (Join-Path $prefix 'VERSION') -TotalCount 1).Trim() } catch { }

$iconSize = [System.Windows.Forms.SystemInformation]::SmallIconSize
$icons = @{}
foreach ($name in 'running', 'starting', 'stopped') {
  $icons[$name] = New-Object System.Drawing.Icon((Join-Path $PSScriptRoot "server-$name.ico"), $iconSize)
}

# --- State ------------------------------------------------------------------
$script:mode = $mode
$script:child = $null          # the server's process (cmd.exe running invid-voice.exe), tray mode
$script:wantRunning = $true    # tray mode: the server should be running
$script:startedAt = [DateTime]::MinValue
$script:ready = $false
$script:crashes = New-Object System.Collections.ArrayList
$script:restartAt = [DateTime]::MinValue
$script:status = 'stopped'
$script:lastSwitchAt = 0
$script:lastUpdateAt = -1
$script:update = $null

function Test-Owner {
  return (-not $script:mode.userSid) -or ($script:mode.userSid -eq $me)
}

function Test-ChildRunning {
  return ($null -ne $script:child) -and (-not $script:child.HasExited)
}

# Where the panel is. The server writes it once the panel is open: to the state
# folder when it is the service, to the data folder when a tray runs it. Only
# http(s)://<ip>:<port> is taken from the file, as it is opened on a click.
# Without a file (an older server, or another account's data folder) it is the
# default.
function Read-Panel {
  $file = $servicePanelFile
  if ($script:mode.mode -eq 'tray') { $file = $trayPanelFile }
  try {
    $json = (Get-Content -LiteralPath $file -Raw -Encoding UTF8) | ConvertFrom-Json
    $url = [string]$json.url
    if ($url -match '\Ahttps?://(?:\[([0-9a-f:.]+)\]|([0-9.]+)):([0-9]{1,5})\z') {
      $address = $Matches[2]
      if ($Matches[1]) { $address = $Matches[1] }
      $port = [int]$Matches[3]
      $ip = [System.Net.IPAddress]::Parse($address)
      if ($port -ge 1 -and $port -le 65535) { return @{ url = $url; address = $ip; port = $port } }
    }
  } catch { }
  return @{ url = 'http://127.0.0.1:9988'; address = [System.Net.IPAddress]::Loopback; port = 9988 }
}

function Test-Panel {
  $panel = Read-Panel
  $client = New-Object System.Net.Sockets.TcpClient($panel.address.AddressFamily)
  try {
    $attempt = $client.BeginConnect($panel.address, $panel.port, $null, $null)
    if (-not $attempt.AsyncWaitHandle.WaitOne(250)) { return $false }
    $client.EndConnect($attempt)
    return $true
  } catch {
    return $false
  } finally {
    $client.Close()
  }
}

function Show-Balloon([string]$text, [System.Windows.Forms.ToolTipIcon]$kind) {
  $notify.BalloonTipTitle = 'Invid Voice Server'
  $notify.BalloonTipText = $text
  $notify.BalloonTipIcon = $kind
  $notify.ShowBalloonTip(5000)
}

# --- Tray mode: the server as a child ------------------------------------------
function Start-Server {
  if (Test-ChildRunning) { return }
  $logs = Join-Path $data 'logs'
  if (-not (Test-Path -LiteralPath $logs)) { New-Item -ItemType Directory -Path $logs -Force | Out-Null }
  $log = Join-Path $logs 'server.log'
  if ((Test-Path -LiteralPath $log) -and ((Get-Item -LiteralPath $log).Length -gt 10MB)) {
    Move-Item -LiteralPath $log -Destination (Join-Path $logs 'server.1.log') -Force
  }
  $program = Join-Path $prefix 'invid-voice.exe'
  # cmd.exe only appends the output to the log. The paths are the program and
  # data folders, which cannot contain a double quote.
  $start = New-Object System.Diagnostics.ProcessStartInfo
  $start.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
  $start.Arguments = '/d /s /c ""' + $program + '" >>"' + $log + '" 2>&1"'
  $start.WorkingDirectory = $prefix
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardInput = $true
  $start.EnvironmentVariables['INVID_VOICE_DATA'] = $data
  $start.EnvironmentVariables['INVID_VOICE_RUN'] = 'tray'
  try {
    $script:child = [System.Diagnostics.Process]::Start($start)
    $script:startedAt = Get-Date
    $script:ready = $false
  } catch {
    $script:child = $null
    Show-Balloon "The server could not start: $($_.Exception.Message)" ([System.Windows.Forms.ToolTipIcon]::Error)
  }
}

function Stop-Server([int]$waitMs) {
  if (-not (Test-ChildRunning)) { $script:child = $null; return }
  # Closing stdin asks the server to stop cleanly; if it has not within the
  # wait, end it and everything it started.
  try { $script:child.StandardInput.Close() } catch { }
  if (-not $script:child.WaitForExit($waitMs)) {
    try { & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /PID $script:child.Id /T /F | Out-Null } catch { }
  }
  $script:child = $null
  $script:ready = $false
}

# --- Service mode: the Windows service ----------------------------------------
function Get-ServiceStatus {
  $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
  if (-not $service) { return 'missing' }
  switch ([string]$service.Status) {
    'Running' { return 'running' }
    'StartPending' { return 'starting' }
    'ContinuePending' { return 'starting' }
    'StopPending' { return 'stopping' }
    default { return 'stopped' }
  }
}

function Invoke-Service([string]$action) {
  try {
    $service = New-Object System.ServiceProcess.ServiceController($serviceName)
    if ($action -eq 'start') {
      if ($service.Status -eq 'Stopped') { $service.Start() }
    } elseif ($action -eq 'stop') {
      if ($service.Status -ne 'Stopped') { $service.Stop() }
    } else {
      if ($service.Status -ne 'Stopped') {
        $service.Stop()
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(45))
      }
      $service.Start()
    }
  } catch {
    $why = $_.Exception.Message
    if ($_.Exception.InnerException) { $why = $_.Exception.InnerException.Message }
    Show-Balloon "Windows would not $action the service: $why. Run this in an elevated PowerShell: invid-voice.cmd service $action" ([System.Windows.Forms.ToolTipIcon]::Error)
  }
  Update-Status
}

# --- Switching mode (elevated, with a UAC prompt) --------------------------------
function Invoke-Switch([string]$target) {
  $text = 'Run the server as a Windows service? It then runs whether or not anyone is signed in. Windows asks for administrator rights.'
  if ($target -eq 'tray') { $text = 'Run the server from this tray instead of as a service? It then runs only while you are signed in. Windows asks for administrator rights.' }
  $answer = [System.Windows.Forms.MessageBox]::Show($text, 'Invid Voice Server', [System.Windows.Forms.MessageBoxButtons]::OKCancel, [System.Windows.Forms.MessageBoxIcon]::Question)
  if ($answer -ne [System.Windows.Forms.DialogResult]::OK) { return }
  $arguments = @('service', 'mode', $target, '--pause')
  if ($target -eq 'tray') { $arguments += @('--user', $me) }
  try {
    Start-Process -FilePath (Join-Path $prefix 'invid-voice.exe') -ArgumentList $arguments -Verb RunAs -WorkingDirectory $prefix | Out-Null
  } catch {
    # Cancelled at the UAC prompt.
  }
}

# --- The icon and its menu ----------------------------------------------------
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = $icons['stopped']
$notify.Text = 'Invid Voice Server'

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$statusItem = $menu.Items.Add('Invid Voice Server')
$statusItem.Enabled = $false
$modeItem = $menu.Items.Add('')
$modeItem.Enabled = $false
$menu.Items.Add('-') | Out-Null
$openItem = $menu.Items.Add('Open panel')
$openItem.Font = New-Object System.Drawing.Font($openItem.Font, [System.Drawing.FontStyle]::Bold)
$menu.Items.Add('-') | Out-Null
$startItem = $menu.Items.Add('Start')
$stopItem = $menu.Items.Add('Stop')
$restartItem = $menu.Items.Add('Restart')
$menu.Items.Add('-') | Out-Null
$updateItem = $menu.Items.Add('Check for updates...')
$updateItem.Visible = (Test-Path -LiteralPath $updateScript)
$signInItem = $menu.Items.Add('Start when I sign in')
$signInItem.CheckOnClick = $true
$signInItem.Checked = ((Get-Pref 'StartAtSignIn' 1) -ne 0)
$switchItem = $menu.Items.Add('')
$logsItem = $menu.Items.Add('Open logs folder')
$menu.Items.Add('-') | Out-Null
$quitItem = $menu.Items.Add('Quit tray')
$notify.ContextMenuStrip = $menu

$label = @{ running = 'Running'; starting = 'Starting'; stopping = 'Stopping'; stopped = 'Stopped'; missing = 'Service not installed'; elsewhere = 'Running from another account' }

function Update-Status {
  $script:mode = Read-Mode
  $owner = Test-Owner
  if ($script:mode.mode -eq 'tray') {
    if ($owner) {
      if (Test-ChildRunning) {
        if (-not $script:ready) {
          $script:ready = (Test-Panel) -or (((Get-Date) - $script:startedAt).TotalSeconds -gt 30)
        }
        if ($script:ready) { $script:status = 'running' } else { $script:status = 'starting' }
      } else {
        $script:status = 'stopped'
      }
    } else {
      if (Test-Panel) { $script:status = 'elsewhere' } else { $script:status = 'stopped' }
    }
  } else {
    $script:status = Get-ServiceStatus
  }

  $text = 'Invid Voice Server'
  if ($version) { $text = "$text $version" }
  $statusItem.Text = "${text}: $($label[$script:status])"
  if ($script:mode.mode -eq 'tray') {
    if ($owner) { $modeItem.Text = 'Runs from this tray while you are signed in' }
    else { $modeItem.Text = "Runs from the tray of $($script:mode.userName)" }
    $switchItem.Text = 'Run as a Windows service...'
  } else {
    if ($owner) { $modeItem.Text = 'Runs as a Windows service' }
    elseif ($script:mode.userName) { $modeItem.Text = "Runs as a Windows service, controlled by $($script:mode.userName)" }
    else { $modeItem.Text = 'Runs as a Windows service, controlled by another account' }
    $switchItem.Text = 'Run from the tray instead...'
  }
  $iconName = 'stopped'
  if ($script:status -eq 'running' -or $script:status -eq 'elsewhere') { $iconName = 'running' }
  elseif ($script:status -eq 'starting' -or $script:status -eq 'stopping') { $iconName = 'starting' }
  $notify.Icon = $icons[$iconName]
  # NotifyIcon.Text is limited to 63 characters.
  $tip = "Invid Voice Server: $($label[$script:status])"
  if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
  $notify.Text = $tip

  # Windows lets only the account the service was set up for start and stop
  # it without elevation (the installer grants it); others see the status.
  $controls = $owner -and ($script:mode.mode -eq 'tray' -or $script:status -ne 'missing')
  $startItem.Enabled = $controls -and ($script:status -eq 'stopped')
  $stopItem.Enabled = $controls -and ($script:status -eq 'running' -or $script:status -eq 'starting')
  $restartItem.Enabled = $controls -and ($script:status -eq 'running')
}

# --- Updates -------------------------------------------------------------------
# update.ps1 runs as SYSTEM every 6 hours (a scheduled task) and writes what it
# found or did to state\update.json; this shows it and offers to run it now.
function Read-Update {
  try { return (Get-Content -LiteralPath $updateFile -Raw -Encoding UTF8) | ConvertFrom-Json } catch { return $null }
}

function Update-UpdateItem {
  $u = $script:update
  $updateItem.Enabled = $true
  $updateItem.Text = 'Check for updates...'
  if (-not $u) { return }
  $fresh = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - [double]$u.at) -lt 3600000
  if (($u.state -eq 'downloading' -or $u.state -eq 'installing' -or $u.state -eq 'checking') -and $fresh) {
    $updateItem.Enabled = $false
    if ($u.state -eq 'checking') { $updateItem.Text = 'Checking for updates...' } else { $updateItem.Text = "Updating to $($u.target)..." }
  } elseif ($u.state -eq 'available' -and $u.latest) {
    $updateItem.Text = "Install update $($u.latest)..."
  }
}

function Invoke-UpdateTick {
  $u = Read-Update
  $script:update = $u
  Update-UpdateItem
  if (-not $u) { if ($script:lastUpdateAt -lt 0) { $script:lastUpdateAt = 0 }; return }
  $at = [double]$u.at
  $first = $script:lastUpdateAt -lt 0
  if ($at -eq $script:lastUpdateAt) { return }
  $script:lastUpdateAt = $at
  $recent = ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $at) -lt 600000
  # At start only an update that just finished: installing restarts this tray.
  if ($first -and -not ($u.state -eq 'done' -and $recent)) { return }
  if ($u.state -eq 'done') { Show-Balloon "Updated to version $($u.target)." ([System.Windows.Forms.ToolTipIcon]::Info) }
  elseif ($u.state -eq 'failed' -and $u.message) { Show-Balloon ([string]$u.message) ([System.Windows.Forms.ToolTipIcon]::Warning) }
  elseif ($u.state -eq 'available') { Show-Balloon "Version $($u.latest) is available. Install it from this menu or the web panel." ([System.Windows.Forms.ToolTipIcon]::Info) }
}

function Invoke-UpdateNow {
  $text = 'Check for updates now? If there is a newer version it installs straight away: the server restarts and everyone connected drops for a moment. Windows asks for administrator rights.'
  $answer = [System.Windows.Forms.MessageBox]::Show($text, 'Invid Voice Server', [System.Windows.Forms.MessageBoxButtons]::OKCancel, [System.Windows.Forms.MessageBoxIcon]::Question)
  if ($answer -ne [System.Windows.Forms.DialogResult]::OK) { return }
  $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $updateScript + '" -Install'
  try {
    Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -WorkingDirectory (Join-Path $env:SystemRoot 'System32') | Out-Null
    Show-Balloon 'Checking for updates. This menu shows what happens.' ([System.Windows.Forms.ToolTipIcon]::Info)
  } catch {
    # Cancelled at the UAC prompt.
  }
}

function Invoke-Action([string]$action) {
  if (-not (Test-Owner)) { return }
  if ($script:mode.mode -eq 'service') { Invoke-Service $action; return }
  if ($action -ne 'start') {
    $script:wantRunning = $false
    Stop-Server 20000
  }
  if ($action -ne 'stop') {
    $script:wantRunning = $true
    $script:crashes.Clear()
    Start-Server
  }
  Update-Status
}

# Each tick: follow run-mode.json, keep the tray's server running, report a
# switch the panel asked for.
function Invoke-Tick {
  $before = $script:mode.mode
  $script:mode = Read-Mode
  $owner = Test-Owner
  if ($script:mode.mode -eq 'tray' -and $before -ne 'tray') {
    $script:wantRunning = $true
    $script:crashes.Clear()
  }
  if ($script:mode.mode -ne 'tray' -or -not $owner) {
    # Switched to service mode: hand the ports over.
    if (Test-ChildRunning) { Stop-Server 20000 }
  } elseif ($script:wantRunning -and -not (Test-ChildRunning)) {
    if ($null -ne $script:child) {
      # It stopped without being asked.
      $script:child = $null
      $now = Get-Date
      [void]$script:crashes.Add($now)
      while ($script:crashes.Count -gt 0 -and ($now - $script:crashes[0]).TotalMinutes -gt 10) { $script:crashes.RemoveAt(0) }
      if ($script:crashes.Count -ge 5) {
        $script:wantRunning = $false
        Show-Balloon "The server stopped 5 times in 10 minutes, so it was left stopped. See $(Join-Path $data 'logs\server.log')." ([System.Windows.Forms.ToolTipIcon]::Error)
      } else {
        $script:restartAt = $now.AddSeconds([Math]::Min(60, 5 * [Math]::Pow(2, $script:crashes.Count - 1)))
      }
    }
    if ($script:wantRunning -and (Get-Date) -ge $script:restartAt) { Start-Server }
  }

  try {
    $result = (Get-Content -LiteralPath $switchFile -Raw -Encoding UTF8) | ConvertFrom-Json
    if ($result.at -gt $script:lastSwitchAt -and ($result.state -eq 'done' -or $result.state -eq 'failed')) {
      if ($script:lastSwitchAt -gt 0) {
        $kind = [System.Windows.Forms.ToolTipIcon]::Info
        if ($result.state -eq 'failed') { $kind = [System.Windows.Forms.ToolTipIcon]::Warning }
        $text = [string]$result.message
        if (-not $text) { $text = "Switched to $($result.target) mode." }
        Show-Balloon $text $kind
      }
      $script:lastSwitchAt = $result.at
    } elseif ($script:lastSwitchAt -eq 0) {
      $script:lastSwitchAt = $result.at
    }
  } catch {
    if ($script:lastSwitchAt -eq 0) { $script:lastSwitchAt = 1 }
  }
  Invoke-UpdateTick
  Update-Status
}

function Invoke-Safely([scriptblock]$work) {
  try { & $work } catch {
    try { Show-Balloon $_.Exception.Message ([System.Windows.Forms.ToolTipIcon]::Error) } catch { }
  }
}

$openItem.add_Click({ Invoke-Safely { Start-Process (Read-Panel).url } })
$notify.add_DoubleClick({ Invoke-Safely { Start-Process (Read-Panel).url } })
$startItem.add_Click({ Invoke-Safely { Invoke-Action 'start' } })
$stopItem.add_Click({
  Invoke-Safely {
    $ok = [System.Windows.Forms.MessageBox]::Show('Stop the server? Everyone connected is disconnected.', 'Invid Voice Server', [System.Windows.Forms.MessageBoxButtons]::OKCancel, [System.Windows.Forms.MessageBoxIcon]::Warning)
    if ($ok -eq [System.Windows.Forms.DialogResult]::OK) { Invoke-Action 'stop' }
  }
})
$restartItem.add_Click({ Invoke-Safely { Invoke-Action 'restart' } })
$updateItem.add_Click({ Invoke-Safely { Invoke-UpdateNow } })
$signInItem.add_Click({
  Invoke-Safely {
    if (-not (Test-Path -LiteralPath $prefsKey)) { New-Item -Path $prefsKey -Force | Out-Null }
    $value = 0
    if ($signInItem.Checked) { $value = 1 }
    Set-ItemProperty -LiteralPath $prefsKey -Name 'StartAtSignIn' -Value $value -Type DWord
  }
})
$switchItem.add_Click({
  Invoke-Safely {
    if ($script:mode.mode -eq 'tray') { Invoke-Switch 'service' } else { Invoke-Switch 'tray' }
  }
})
$logsItem.add_Click({ Invoke-Safely { Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + (Join-Path $data 'logs') + '"') } })
$quitItem.add_Click({
  Invoke-Safely {
    if ($script:mode.mode -eq 'tray' -and (Test-ChildRunning)) {
      $ok = [System.Windows.Forms.MessageBox]::Show('Quitting the tray stops the server. Everyone connected is disconnected.', 'Invid Voice Server', [System.Windows.Forms.MessageBoxButtons]::OKCancel, [System.Windows.Forms.MessageBoxIcon]::Warning)
      if ($ok -ne [System.Windows.Forms.DialogResult]::OK) { return }
    }
    $form.Close()
  }
})

# A hidden window: Windows tells it when the session ends (sign-out, shutdown),
# and closing it ends the message loop.
$form = New-Object System.Windows.Forms.Form
$form.ShowInTaskbar = $false
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
$form.Location = New-Object System.Drawing.Point(-32000, -32000)
$form.Size = New-Object System.Drawing.Size(1, 1)
$form.Opacity = 0
$form.add_Shown({ $form.Hide() })
$form.add_FormClosing({
  param($source, $closing)
  try {
    $timer.Stop()
    # Windows waits a few seconds at sign-out before it ends the session anyway.
    $wait = 20000
    if ($closing.CloseReason -eq [System.Windows.Forms.CloseReason]::WindowsShutDown) { $wait = 8000 }
    $script:wantRunning = $false
    Stop-Server $wait
    $notify.Visible = $false
    $notify.Dispose()
  } catch { }
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 3000
$timer.add_Tick({ Invoke-Safely { Invoke-Tick } })

$notify.Visible = $true
Invoke-Safely { Invoke-Tick }
$timer.Start()
[System.Windows.Forms.Application]::Run($form)
$mutex.ReleaseMutex()
