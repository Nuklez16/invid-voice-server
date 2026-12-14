# Called by windows-bridge.ps1 in a disposable GitHub VM. Only Node processes
# launched here receive the extra trust anchor. Never install it on the system.
param([string]$Zip, [string]$ProgramDir, [string]$DataDir)
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:GITHUB_REPOSITORY -ne 'Nuklez16/invid-voice-server' -or
    $env:GITHUB_REF -ne 'refs/heads/develop' -or $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch') { throw 'Wrong guest' }
$zipPath = (Resolve-Path $Zip).Path
$hostsFile = "$env:windir\System32\drivers\etc\hosts"
$original = [IO.File]::ReadAllBytes($hostsFile)
$priorCA = $env:NODE_EXTRA_CA_CERTS
$work = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'signed-bridge')
function Invoke-InstalledUpdate {
  & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -File (Join-Path $ProgramDir 'update.ps1') -Install *> $null
  return $LASTEXITCODE
}
Push-Location $work.FullName
try {
  & openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=updates.invid.au -addext 'subjectAltName=DNS:updates.invid.au' -keyout server.key -out server.pem
  if ($LASTEXITCODE) { throw 'Cannot create disposable certificate' }
  $listener = Start-Process python -ArgumentList "`"$PSScriptRoot\windows-feed.py`" `"$zipPath`"" -PassThru -NoNewWindow
  for ($i=0; $i -lt 100 -and !(Test-Path ready); $i++) { Start-Sleep -Milliseconds 100 }
  if (!(Test-Path ready) -or $listener.HasExited) { throw 'Local feed failed to start' }
  [IO.File]::AppendAllText($hostsFile, "`r`n127.0.0.1 updates.invid.au`r`n")
  Clear-DnsClientCache
  if (([Net.Dns]::GetHostAddresses('updates.invid.au').IPAddressToString -join ',') -ne '127.0.0.1') { throw 'Unexpected resolution' }
  $env:NODE_EXTRA_CA_CERTS = "$PWD\server.pem"
  if ((Invoke-InstalledUpdate) -eq 0) { throw 'Update accepted corrupted bytes' }
  $status = Get-Content (Join-Path $DataDir 'update-status.json') -Raw | ConvertFrom-Json
  if (!(Test-Path corrupt) -or $status.message -notmatch 'does not match the SHA-256' -or
      (Get-Content (Join-Path $ProgramDir VERSION) -Raw).Trim() -ne '0.5.4') { throw 'Expected intact legacy version after ZIP digest failure' }
  Write-Output 'Installed updater rejected modified ZIP.'
  New-Item retry -ItemType File | Out-Null
  if ((Invoke-InstalledUpdate) -ne 0 -or !(Test-Path valid)) { throw 'Signed retry failed' }
  $status = Get-Content (Join-Path $DataDir 'update-status.json') -Raw | ConvertFrom-Json
  if ($status.state -ne 'done') { throw 'Upgrade did not commit' }
  Write-Output 'Installed updater verified and committed signed package.'
} finally {
  [IO.File]::WriteAllBytes($hostsFile, $original)
  $env:NODE_EXTRA_CA_CERTS = $priorCA
  if ($listener -and !$listener.HasExited) { $listener.Kill() }
  Clear-DnsClientCache
  Pop-Location
}
