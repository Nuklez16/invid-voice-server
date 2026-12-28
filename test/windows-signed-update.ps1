# Called by windows-bridge.ps1 in a disposable GitHub VM. Only Node processes
# launched here receive the extra trust anchor. Never install it on the system.
param([string]$Zip, [string]$ProgramDir, [string]$Feed)
$ErrorActionPreference = 'Stop'
$expectedRef = if ($Feed) { @('refs/heads/master', 'refs/heads/develop') } else { @('refs/heads/develop') }
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'Nuklez16/invid-voice-server' -or
    $env:GITHUB_REF -notin $expectedRef -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch') { throw 'Wrong guest' }
$zipPath = (Resolve-Path $Zip).Path
$previous = if ($Feed) { '1.0.0' } else { '0.5.4' }
$target = if ($Feed) { '1.10.0' } else { '1.0.0' }
$feedArgument = if ($Feed) { ' "' + (Resolve-Path $Feed).Path + '"' } else { '' }
$hostsFile = "$env:windir\System32\drivers\etc\hosts"
$original = [IO.File]::ReadAllBytes($hostsFile)
$priorCA = $env:NODE_EXTRA_CA_CERTS
$work = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'signed-bridge')
function Invoke-InstalledUpdate {
  # Run the installed script out of process, as the real scheduled task does.
  # The 1.0.0 wrapper tries its removed node.exe one last time after the
  # native installer reports completion. PowerShell 5.1 turns redirected
  # stderr from that wrapper into a terminating error in this test shell.
  $script = Join-Path $ProgramDir 'update.ps1'
  $stderr = Join-Path $work.FullName 'updater.stderr'
  $process = Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList "-NoProfile -NonInteractive -File `"$script`" -Install" `
    -RedirectStandardError $stderr -PassThru -NoNewWindow
  $null = $process.Handle
  if (!$process.WaitForExit(300000)) { throw 'Installed updater timed out.' }
  $process.WaitForExit()
  $diagnostics = [IO.File]::ReadAllText($stderr)
  if ($diagnostics.Trim()) {
    $legacy = Join-Path $ProgramDir 'node.exe'
    if (!$Feed -or !(Test-Path valid) -or (Test-Path $legacy) -or
        !$diagnostics.Contains("The term '$legacy' is not recognized") -or
        !$diagnostics.Contains('CommandNotFoundException')) {
      throw "Unexpected installed updater diagnostics: $diagnostics"
    }
    Write-Output 'Observed the legacy post-install Node lookup.' | Out-Host
  }
  return $process.ExitCode
}
function Read-UpdateStatus {
  Get-Content (Join-Path $ProgramDir 'state\update.json') -Raw | ConvertFrom-Json
}
function Write-UpdateDiagnostics {
  $log = Join-Path $env:ProgramData 'InvidVoice\logs\update.log'
  if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 20 | Write-Output }
}
Push-Location $work.FullName
try {
  & openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=updates.invid.au -addext 'subjectAltName=DNS:updates.invid.au' -keyout server.key -out server.pem
  if ($LASTEXITCODE) { throw 'Cannot create disposable certificate' }
  $listener = Start-Process python -ArgumentList "`"$PSScriptRoot\windows-feed.py`" `"$zipPath`"$feedArgument" `
    -WorkingDirectory $work.FullName -PassThru -NoNewWindow
  for ($i=0; $i -lt 100 -and !(Test-Path ready); $i++) { Start-Sleep -Milliseconds 100 }
  if (!(Test-Path ready) -or $listener.HasExited) { throw 'Local feed failed to start' }
  [IO.File]::AppendAllText($hostsFile, "`r`n127.0.0.1 updates.invid.au`r`n")
  Clear-DnsClientCache
  if (([Net.Dns]::GetHostAddresses('updates.invid.au').IPAddressToString -join ',') -ne '127.0.0.1') { throw 'Unexpected resolution' }
  $env:NODE_EXTRA_CA_CERTS = "$PWD\server.pem"
  $tamperExit = Invoke-InstalledUpdate
  $status = Read-UpdateStatus
  if ($tamperExit -eq 0 -or !(Test-Path requested-feed) -or !(Test-Path corrupt) -or
      $status.message -notmatch 'does not match the SHA-256' -or (Get-Content (Join-Path $ProgramDir VERSION) -Raw).Trim() -ne $previous) {
    Write-UpdateDiagnostics
    throw "Expected intact legacy version after ZIP digest failure (exit $tamperExit, $($status.state): $($status.message))."
  }
  Write-Output 'Installed updater rejected modified ZIP.'
  New-Item -Path (Join-Path $work.FullName 'retry') -ItemType File | Out-Null
  $retryExit = Invoke-InstalledUpdate
  $status = Read-UpdateStatus
  if ($Feed -and ($status.current -ne $target -or (Test-Path "$ProgramDir.update") -or
      !(Test-Path (Join-Path $ProgramDir 'invid-voice.exe')))) {
    throw 'Native status, executable or staging cleanup did not verify.'
  }
  if ($retryExit -ne 0 -or !(Test-Path valid) -or $status.state -ne 'done' -or $status.target -ne $target) {
    Write-UpdateDiagnostics
    throw "Signed retry failed (exit $retryExit, $($status.state): $($status.message))."
  }
  Write-Output 'Installed updater verified and committed signed package.'
} finally {
  [IO.File]::WriteAllBytes($hostsFile, $original)
  $env:NODE_EXTRA_CA_CERTS = $priorCA
  if ($listener -and !$listener.HasExited) { $listener.Kill() }
  Clear-DnsClientCache
  Pop-Location
}
