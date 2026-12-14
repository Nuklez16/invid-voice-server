#Requires -Version 5.1
#Requires -RunAsAdministrator
# Use only on a disposable, clean Windows x64 guest. The guest is discarded
# after inspection. Never run against an operator's installed instance.
param(
  [Parameter(Mandatory)][string]$LegacyZip,
  [Parameter(Mandatory)][string]$CandidateZip,
  [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$CandidateSHA256,
  [Parameter(Mandatory)][ValidateSet('Service', 'Tray')][string]$Mode,
  [Parameter(Mandatory)][switch]$DisposableGuest
)
$ErrorActionPreference = 'Stop'
if (-not $DisposableGuest -or $env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitProcess) {
  throw 'An isolated 64-bit Windows guest is required.'
}
$program = Join-Path $env:ProgramFiles 'Invid Voice Server'
$data = Join-Path $env:ProgramData 'InvidVoice'
$service = 'InvidVoiceServer'
$account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($account -eq 'S-1-5-18') { throw 'Use an elevated desktop session.' }
foreach ($path in @($program, "$program.old", "$program.new", $data, 'HKLM:\SOFTWARE\Invid\Voice Server')) {
  if (Test-Path -LiteralPath $path) { throw 'Existing installation or staging data detected.' }
}
if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or
    (Get-ChildItem -LiteralPath $env:ProgramData -Filter 'InvidVoice-before-upgrade-*')) {
  throw 'Use a clean snapshot.'
}
if ((Get-FileHash -LiteralPath $LegacyZip).Hash -ne '73862c398aede7b8c4870866c254e75ba7a88ff53e59e5bc7114ac1d1e9b70a1' -or
    (Get-FileHash -LiteralPath $CandidateZip).Hash -ne $CandidateSHA256) {
  throw 'Unexpected input package.'
}
$root = Join-Path $env:ProgramFiles ('InvidBridgeTest-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
function Install-BridgeFixture([string]$zip, [string]$version) {
  Write-Output "Installing $version in $Mode mode."
  $dest = Join-Path $root $version
  Expand-Archive -LiteralPath $zip -DestinationPath $dest
  $package = Join-Path $dest "invid-voice-server-$version-win-x64"
  if ((Get-Content -LiteralPath (Join-Path $package 'VERSION') -Raw).Trim() -ne $version) { throw 'Wrong package version.' }
  $options = @()
  if ($version -eq '0.5.4') { $options = @('-Mode', $Mode, '-User', $account) }
  # Suppress setup codes. The second invocation must infer the installed mode.
  & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File (Join-Path $package 'install.ps1') @options *> $null
  if ($LASTEXITCODE -ne 0) { throw "Installation failed for $version." }
}
function Assert-BridgeState([string]$version, [string]$expectedMode = $Mode) {
  $running = $false
  for ($i = 0; $i -lt 45; $i++) {
    try {
      $state = Invoke-RestMethod -Uri 'http://127.0.0.1:9988/api/state' -TimeoutSec 2 -MaximumRedirection 0
      if ($state.version -eq $version) { $running = $true; break }
    } catch { Start-Sleep -Milliseconds 500 }
    Start-Sleep -Milliseconds 500
  }
  if (-not $running) {
    $installed = (Get-Content -LiteralPath (Join-Path $program VERSION) -Raw).Trim()
    throw "Panel version check failed. Expected $version, installed $installed, observed $($state.version)."
  }
  $config = Get-Content -LiteralPath (Join-Path $program 'run-mode.json') -Raw | ConvertFrom-Json
  if ($config.mode -ne $expectedMode -or $config.userSid -ne $account) { throw 'Installation mode or account changed.' }
  $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
  if (($expectedMode -eq 'Service') -ne ($svc -and $svc.Status -eq 'Running')) { throw 'Unexpected service state.' }
  if (-not (Get-Process -Name 'invid-relay' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $program 'app\bin\invid-relay.exe') })) {
    throw 'The installed relay did not start.'
  }
}
$probe = Join-Path $root 'data.mjs'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'bridge-data.mjs') -Destination $probe
function Get-BridgeDigest {
  $digest = & (Join-Path $program 'node.exe') $probe @args
  if ($LASTEXITCODE -ne 0 -or @($digest).Count -ne 1 -or $digest -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Unable to verify stored bridge data.'
  }
  return $digest
}
Install-BridgeFixture $LegacyZip '0.5.4'
Assert-BridgeState '0.5.4'
$expected = Get-BridgeDigest seed
$cert = Join-Path $data 'tls\self-signed.crt'
$before = (Get-FileHash -LiteralPath $cert).Hash
if ($env:CHECK_SIGNED_UPDATE -eq 'true') {
  # Before the independent signed retry, fault only a throwaway copy of
  # the installer after it starts the new program. The ZIP stays intact.
  $fault = Join-Path $root 'rollback'
  Expand-Archive -LiteralPath $CandidateZip -DestinationPath $fault
  $script = Join-Path $fault 'invid-voice-server-1.0.0-win-x64\install.ps1'
  $source = [IO.File]::ReadAllText($script)
  $mark = '  # Last: nothing after this can fail and need the old version back.'
  if ([regex]::Matches($source, [regex]::Escape($mark)).Count -ne 1) { throw 'Unknown installer commit point.' }
  $interrupt = @'
  Set-Content -LiteralPath (Join-Path $data 'failed-write') -Value 'quarantine' -Encoding ASCII
  throw 'Simulated failure before committing the upgrade.'
'@
  [IO.File]::WriteAllText($script, $source.Replace($mark, $interrupt), [Text.Encoding]::UTF8)
  # PowerShell 5.1 turns a child's expected stderr into a terminating
  # error under Stop. Capture it privately and inspect status and effects.
  $attempt = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList "-NoProfile -NonInteractive -File `"$script`"" -PassThru `
    -RedirectStandardError (Join-Path $fault 'failure.log') -RedirectStandardOutput (Join-Path $fault 'install.log')
  if (!$attempt.WaitForExit(300000)) { throw "Faulted installer did not exit." }
  if (!(Select-String -Quiet -LiteralPath (Join-Path $fault "failure.log") -SimpleMatch "Simulated failure before committing")) { throw "Installer failed before the test commit point." }
  if ($attempt.ExitCode -eq 0) { throw 'Faulted installer reported success.' }
  Assert-BridgeState '0.5.4'
  $failed = @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter 'InvidVoice-before-upgrade-*')
  if ($failed.Count -ne 1) { throw 'Expected a rollback snapshot.' }
  $quarantine = Join-Path $failed[0].FullName 'failed-data\failed-write'
  if ((Get-Content -LiteralPath $quarantine -Raw).Trim() -ne 'quarantine' -or
      (Test-Path -LiteralPath (Join-Path $data 'failed-write')) -or
      (Get-FileHash $cert).Hash -ne $before -or (Get-BridgeDigest) -cne $expected) {
    throw 'Windows recovery did not restore the original state and isolate later writes.'
  }
  Write-Output 'Pre-commit failure restored 0.5.4 and quarantined new writes.'
  & (Join-Path $PSScriptRoot 'windows-signed-update.ps1') -Zip $CandidateZip -ProgramDir $program
} elseif ($env:CHECK_SETUP -eq 'true') {
  $setup = Join-Path (Split-Path $CandidateZip) 'invid-voice-server-1.0.0-win-x64-setup.exe'
  $name = [regex]::Escape((Split-Path $setup -Leaf))
  $hash = @(Select-String -Path (Join-Path (Split-Path $setup) 'SHA256SUMS') -Pattern ("^([a-f0-9]{64})  " + $name + '$'))
  if ($hash.Count -ne 1 -or (Get-FileHash -LiteralPath $setup).Hash -ne $hash[0].Matches[0].Groups[1].Value) {
    throw 'Unexpected setup executable.'
  }
  function Invoke-SetupFixture {
    $setupRun = Start-Process -FilePath (Resolve-Path $setup).Path -ArgumentList '/S' -PassThru
    if (!$setupRun.WaitForExit(300000)) { throw 'Setup did not exit.' }
    return $setupRun.ExitCode
  }
  # Simulate an interrupted staging tree. It must not be silently replaced.
  $blocked = New-Item -ItemType Directory -Path "$program.new"
  if ((Invoke-SetupFixture) -ne 1) { throw 'Setup did not report the staging conflict.' }
  Assert-BridgeState '0.5.4'
  if ((Get-BridgeDigest) -cne $expected) { throw 'Preflight changed legacy data.' }
  [IO.Directory]::Delete($blocked.FullName)
  Write-Output 'Silent setup refused a staging conflict and retained 0.5.4.'
  # Kill a disposable installer between directory renames. At this exact
  # point no new program has run, so only the program tree needs recovery.
  $crash = Join-Path $root 'crash'
  Expand-Archive -LiteralPath $CandidateZip -DestinationPath $crash
  $script = Join-Path $crash 'invid-voice-server-1.0.0-win-x64\install.ps1'
  $source = [IO.File]::ReadAllText($script)
  $swap = '  Move-Item -LiteralPath $staged -Destination $prefix'
  if ([regex]::Matches($source, [regex]::Escape($swap)).Count -ne 1) { throw 'Unknown directory swap.' }
  [IO.File]::WriteAllText($script, $source.Replace($swap, '  [Diagnostics.Process]::GetCurrentProcess().Kill()'), [Text.Encoding]::UTF8)
  $child = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList "-NoProfile -NonInteractive -File `"$script`"" -PassThru `
    -RedirectStandardError (Join-Path $crash 'failure.log') -RedirectStandardOutput (Join-Path $crash 'install.log')
  if (!$child.WaitForExit(300000) -or $child.ExitCode -eq 0) { throw 'Installer termination failed.' }
  function Assert-InterruptedSwap {
    if ((Test-Path -LiteralPath $program) -or
        (Get-Content -LiteralPath "$program.old\VERSION" -Raw).Trim() -ne '0.5.4' -or
        (Get-Content -LiteralPath "$program.new\VERSION" -Raw).Trim() -ne '1.0.0') {
      throw 'Expected both interrupted installation trees.'
    }
  }
  Assert-InterruptedSwap
  if ((Invoke-SetupFixture) -ne 1) { throw 'Setup ignored an interrupted upgrade.' }
  Assert-InterruptedSwap
  Move-Item -LiteralPath "$program.new" -Destination (Join-Path $crash 'staged')
  Move-Item -LiteralPath "$program.old" -Destination $program
  $env:INVID_VOICE_DATA = $data
  & (Join-Path $program 'node.exe') (Join-Path $program 'app\src\main.ts') service install --mode $Mode.ToLowerInvariant() --user $account *> $null
  if ($LASTEXITCODE -ne 0) { throw 'Could not restart the original installation.' }
  Assert-BridgeState '0.5.4'
  if ((Get-BridgeDigest) -cne $expected -or (Get-FileHash $cert).Hash -ne $before) { throw 'Interrupted swap changed legacy data.' }
  Write-Output 'Terminated installer between renames. Setup refused retry and manual recovery restored 0.5.4.'
  if ((Invoke-SetupFixture) -ne 0) { throw 'Silent setup failed.' }
  Write-Output 'Setup exited. Checking installed state.'
} else {
  Install-BridgeFixture $CandidateZip '1.0.0'
}
Assert-BridgeState '1.0.0'
if ((Get-FileHash -LiteralPath $cert).Hash -ne $before) { throw 'Certificate changed.' }
if ((Get-BridgeDigest) -cne $expected) { throw 'Server identity or stored data changed during upgrade.' }
$snapshots = @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Filter 'InvidVoice-before-upgrade-*')
$expectedCount = if ($env:CHECK_SIGNED_UPDATE -eq 'true' -or $env:CHECK_SETUP -eq 'true') { 2 } else { 1 }
if ($snapshots.Count -ne $expectedCount) { throw 'Unexpected number of backups.' }
foreach ($snapshot in $snapshots) {
  $backup = $snapshot.FullName
  $acl = Get-Acl -LiteralPath $backup
  if (-not $acl.AreAccessRulesProtected) { throw 'Backup inherits permissions.' }
  foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
      throw 'Unexpected backup access.'
    }
  }
  & (Join-Path $program 'node.exe') (Join-Path $program 'app\src\upgrade.ts') data (Join-Path $backup 'data')
  if ($LASTEXITCODE -ne 0) { throw 'Backup validation failed.' }
  if ((Get-FileHash -LiteralPath (Join-Path $backup 'data\tls\self-signed.crt')).Hash -ne $before) {
    throw 'Backup certificate changed.'
  }
  if ((Get-BridgeDigest backup $backup) -cne $expected) { throw 'Stored data differs in backup.' }
}
$task = Get-ScheduledTask -TaskPath '\Invid Voice Server\' -TaskName 'Update'
if ($task.Principal.UserId -notin @('SYSTEM','S-1-5-18','NT AUTHORITY\SYSTEM') -or
    $task.State -eq 'Disabled' -or !$task.Actions[0].Arguments.Contains((Join-Path $program 'update.ps1'))) {
  throw 'Update task has the wrong account, state or script.'
}
foreach ($transport in @('TCP','UDP')) {
  $rule = Get-NetFirewallRule -DisplayName "Invid Voice Server (app, $transport 9987)"
  $ports = $rule | Get-NetFirewallPortFilter
  if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow' -or
      $ports.Protocol -ne $transport -or $ports.LocalPort -ne '9987') { throw "Invalid $transport firewall rule." }
}
Write-Output "Bridge install and backup checks passed in $Mode mode."

if ($Mode -eq 'Tray') {
  # Exercise the installed CLI in both directions, in the same user session.
  foreach ($target in @('service', 'tray')) {
    & (Join-Path $program 'invid-voice.cmd') service mode $target *> $null
    if ($LASTEXITCODE -ne 0) { throw "Switch to $target failed." }
    Assert-BridgeState '1.0.0' $target
    if ((Get-BridgeDigest) -cne $expected -or (Get-FileHash $cert).Hash -ne $before) {
      throw "State changed while switching to $target."
    }
  }
  Write-Output 'Round trip between tray and service passed.'
} else {
  Restart-Service -Name $service -ErrorAction Stop
  Assert-BridgeState '1.0.0'
  if ((Get-BridgeDigest) -cne $expected -or (Get-FileHash $cert).Hash -ne $before) {
    throw 'State changed on service restart.'
  }
  Write-Output 'Service restart passed.'
}
