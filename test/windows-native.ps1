#Requires -Version 5.1
#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory)][string]$BridgeZip,
  [Parameter(Mandatory)][string]$CandidateZip,
  [Parameter(Mandatory)][string]$Setup,
  [string]$Feed,
  [Parameter(Mandatory)][ValidateSet('Service', 'Tray')][string]$Mode
)
$ErrorActionPreference = 'Stop'
$expectedRef = if ($Feed) { @('refs/heads/master', 'refs/heads/develop') } else { @('refs/heads/develop') }
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'Nuklez16/invid-voice-server' -or
    $env:GITHUB_REF -notin $expectedRef -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or
    -not [Environment]::Is64BitProcess) { throw 'Expected a disposable Windows guest.' }
$program = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$service = 'InvidVoiceServer'
foreach ($path in @($program, "$program.old", "$program.new", "$program.update", $data, 'HKLM:\SOFTWARE\Invid\Voice Server')) {
  if (Test-Path -LiteralPath $path) { throw 'Existing installation or staging data detected.' }
}
if ($account -eq 'S-1-5-18' -or (Get-Service -Name $service -ErrorAction SilentlyContinue) -or
    (Get-ChildItem -LiteralPath $env:ProgramData -Filter 'InvidVoice-before-upgrade-*')) { throw 'Expected a clean desktop session.' }
if ((Get-FileHash -LiteralPath $BridgeZip).Hash -ne 'ab92b387181c1d617c42abf9712877bce429e90fdf733902d9fc7b581de48d26') {
  throw 'Unexpected bridge package.'
}
$root = Join-Path $env:ProgramFiles ('InvidBridgeTest-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
$probe = Join-Path $root 'data.mjs'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'bridge-data.mjs') -Destination $probe
$bridgePackage = Join-Path $root 'invid-voice-server-1.0.0-win-x64'
$node = Join-Path $bridgePackage 'node.exe'
$cert = Join-Path $data 'tls\self-signed.crt'
$oldRules = @('Invid Voice Server (program, node.exe)', 'Invid Voice Server (program, invid-relay.exe)')
$nativeRule = 'Invid Voice Server (program, invid-voice.exe)'

function Invoke-Installer([string]$script, [string]$options, [string]$label) {
  $attempt = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" $options" -PassThru `
    -RedirectStandardError (Join-Path $root "$label.err") -RedirectStandardOutput (Join-Path $root "$label.log")
  $null = $attempt.Handle
  if (!$attempt.WaitForExit(300000)) { throw "$label installer did not exit." }
  $attempt.WaitForExit()
  return $attempt.ExitCode
}
function Get-FixtureDigest {
  $digest = & $node $probe @args
  if ($LASTEXITCODE -ne 0 -or @($digest).Count -ne 1 -or $digest -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Could not read the bridge data fixture.'
  }
  return $digest
}
function Assert-Running([string]$version, [string]$currentMode = $Mode) {
  $state = $null
  for ($i = 0; $i -lt 60; $i++) {
    try {
      $state = Invoke-RestMethod -Uri 'http://127.0.0.1:9988/api/state' -MaximumRedirection 0 -TimeoutSec 2
      if ($state.version -eq $version) { break }
    } catch { }
    Start-Sleep -Milliseconds 500
  }
  if ($state.version -ne $version -or (Get-Content -LiteralPath (Join-Path $program VERSION) -Raw).Trim() -ne $version) {
    throw "Expected the running panel and program to report $version. Panel reported $($state.version)."
  }
  $config = Get-Content -LiteralPath (Join-Path $program 'run-mode.json') -Raw | ConvertFrom-Json
  $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
  if ($config.mode -ne $currentMode -or $config.userSid -ne $account -or
      ($currentMode -eq 'Service' -and (!$svc -or $svc.Status -ne 'Running')) -or
      ($currentMode -eq 'Tray' -and $svc)) {
    throw 'Service or tray mode or its user changed.'
  }
  $name = if ($version -eq '1.0.0') { 'app\bin\invid-relay' } else { 'invid-voice' }
  if (!(Get-Process -Name (Split-Path $name -Leaf) -ErrorAction SilentlyContinue |
      Where-Object { $_.Path -eq (Join-Path $program "$name.exe") })) { throw 'Expected the actual installed binary to run.' }
}
function Assert-Data {
  if ((Get-FileHash -LiteralPath $cert).Hash -ne $fingerprint -or (Get-FixtureDigest) -cne $digest) {
    throw 'Certificate, server identity or stored records changed.'
  }
}

Expand-Archive -LiteralPath $BridgeZip -DestinationPath $root
$bridge = Join-Path $bridgePackage 'install.ps1'
$bridgeExit = Invoke-Installer $bridge "-Mode $Mode -User $account" 'bridge'
if ($null -eq $bridgeExit -or $bridgeExit -ne 0) {
  Get-Content -LiteralPath (Join-Path $root 'bridge.log'), (Join-Path $root 'bridge.err') |
    Where-Object { $_ -notmatch 'Setup code' } | Write-Output
  throw "Bridge installer failed (exit $bridgeExit)."
}
Assert-Running '1.0.0'
$digest = Get-FixtureDigest seed
$fingerprint = (Get-FileHash -LiteralPath $cert).Hash

# Arm a failure after the candidate starts, in a separate copy; the tested ZIP stays intact.
Expand-Archive -LiteralPath $CandidateZip -DestinationPath $root
$fault = Join-Path $root 'invid-voice-server-1.10.0-win-x64\install.ps1'
$source = [IO.File]::ReadAllText($fault)
$mark = '  # The mode, for Setup, and an entry in Installed apps.'
if ([regex]::Matches($source, [regex]::Escape($mark)).Count -ne 1) { throw 'Installer fault point changed.' }
$inject = @'
  Set-Content -LiteralPath (Join-Path $data 'failed-write') -Value 'quarantine' -Encoding ASCII
  throw 'Native rehearsal failure after candidate startup.'
'@
[IO.File]::WriteAllText($fault, $source.Replace($mark, "$inject`r`n$mark"), [Text.Encoding]::UTF8)
if ((Invoke-Installer $fault '' 'rollback') -eq 0 -or
    !(Select-String -Quiet -LiteralPath (Join-Path $root 'rollback.err') -SimpleMatch 'Native rehearsal failure after candidate startup.')) {
  Get-Content -LiteralPath (Join-Path $root 'rollback.err') | Write-Output
  throw 'The installer did not reach the rollback fault point.'
}
Assert-Running '1.0.0'
Assert-Data
$failed = @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter 'InvidVoice-before-upgrade-*')
if ($failed.Count -ne 1 -or (Test-Path -LiteralPath (Join-Path $data 'failed-write')) -or
    (Get-Content -LiteralPath (Join-Path $failed[0].FullName 'failed-data\failed-write') -Raw).Trim() -ne 'quarantine') {
  throw 'Rollback did not quarantine writes as expected.'
}
foreach ($rule in $oldRules) { Get-NetFirewallRule -DisplayName $rule | Out-Null }
if (Get-NetFirewallRule -DisplayName $nativeRule -ErrorAction SilentlyContinue) { throw 'Rollback retained the native firewall rule.' }
Write-Output 'Native startup failure restored the bridge and quarantined new writes.'

if ($Feed) {
  & (Join-Path $PSScriptRoot 'windows-signed-update.ps1') -Zip $CandidateZip -ProgramDir $program -Feed $Feed
} else {
  $clean = Join-Path $root 'clean'
  Expand-Archive -LiteralPath $CandidateZip -DestinationPath $clean
  $script = Join-Path $clean 'invid-voice-server-1.10.0-win-x64\install.ps1'
  if ((Invoke-Installer $script '' 'native') -ne 0) {
    Get-Content -LiteralPath (Join-Path $root 'native.err') | Write-Output
    throw 'Native installer failed.'
  }
}
Assert-Running '1.10.0'
Assert-Data
if ((Test-Path -LiteralPath (Join-Path $program 'node.exe')) -or (Test-Path -LiteralPath (Join-Path $program 'app')) -or
    (Get-NetFirewallRule -DisplayName $oldRules -ErrorAction SilentlyContinue)) { throw 'The bridge runtime or firewall rules remain installed.' }
Get-NetFirewallRule -DisplayName $nativeRule | Out-Null
foreach ($transport in @('TCP', 'UDP')) {
  $rule = Get-NetFirewallRule -DisplayName "Invid Voice Server (app, $transport 9987)"
  $ports = $rule | Get-NetFirewallPortFilter
  if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow' -or
      $ports.Protocol -ne $transport -or $ports.LocalPort -ne '9987') { throw "Invalid $transport firewall rule." }
}
$task = Get-ScheduledTask -TaskPath '\Invid Voice Server\' -TaskName 'Update'
if ($task.Principal.UserId -notin @('SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM') -or $task.State -eq 'Disabled' -or
    !$task.Actions[0].Arguments.Contains((Join-Path $program 'update.ps1'))) { throw 'The installed Update task changed.' }
$snapshots = @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter 'InvidVoice-before-upgrade-*')
if ($snapshots.Count -ne 2) { throw 'Expected the rollback and successful upgrade snapshots.' }
foreach ($snapshot in $snapshots) {
  $acl = Get-Acl -LiteralPath $snapshot.FullName
  if (!$acl.AreAccessRulesProtected) { throw 'Snapshot inherits permissions.' }
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
      throw 'Snapshot is accessible to an unexpected principal.'
    }
  }
  if ((Get-FixtureDigest backup $snapshot.FullName) -cne $digest -or
      (Get-FileHash -LiteralPath (Join-Path $snapshot.FullName 'data\tls\self-signed.crt')).Hash -ne $fingerprint) {
    throw 'Backup contents changed.'
  }
}
if ($Mode -eq 'Service') {
  Restart-Service -Name $service
  Assert-Running '1.10.0'
  Assert-Data
} else {
  foreach ($targetMode in @('service', 'tray')) {
    & (Join-Path $program 'invid-voice.exe') service mode $targetMode
    if ($LASTEXITCODE -ne 0) { throw "Switch to $targetMode failed." }
    Assert-Running '1.10.0' $targetMode
    Assert-Data
  }
}
$setupPath = (Resolve-Path -LiteralPath $Setup).Path
function Invoke-Setup {
  $attempt = Start-Process -FilePath $setupPath -ArgumentList '/S' -PassThru
  $null = $attempt.Handle
  if (!$attempt.WaitForExit(300000)) { throw 'Silent setup did not exit.' }
  return $attempt.ExitCode
}
$null = New-Item -Path "$program.new" -ItemType Directory
if ((Invoke-Setup) -ne 1) { throw 'Silent setup did not report a staging conflict.' }
Assert-Running '1.10.0'
Assert-Data
[IO.Directory]::Delete("$program.new")
if ((Invoke-Setup) -ne 0) { throw 'Silent setup could not reinstall the native package.' }
Assert-Running '1.10.0'
Assert-Data
Write-Output 'Silent setup reported the staging conflict and reinstalled the native package.'
Write-Output "Native upgrade, private snapshots and recovery passed in $Mode mode."
