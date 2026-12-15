# Where Invid Voice Server is installed, and whether a folder is safe to
# install it in (Windows PowerShell 5.1).
#
# Dot-sourced by install.ps1 and uninstall.ps1. Setup.exe also runs it on its
# own to check the folder picked in its folder page before anything is copied:
#   powershell -File folder.ps1 -Check "D:\Invid Voice Server"
# which prints "ok", or why not, and exits 0 or 1.
#
# The program runs as SYSTEM (in service mode) and from the update task, so
# nobody but administrators may change it, or what leads to it: an account
# that could rename a parent folder could put its own program in the path.
# The default, Program Files, is safe by itself. A folder picked elsewhere
# becomes a container, readable by everyone and changed only by
# administrators, with the program in a "program" folder inside it; the
# installer's and updater's working folders (program.new, program.old,
# program.update) sit beside it and so are protected too.
param([string]$Check)

$InstallKey = 'HKLM:\SOFTWARE\Invid\Voice Server'
$UninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\InvidVoiceServer'
$DefaultPrefix = Join-Path $env:ProgramFiles 'Invid Voice Server'
$ProgramName = 'program'

# Accounts that may own or change the folders that lead to the program.
$TrustedSids = @(
  'S-1-5-18',      # SYSTEM
  'S-1-5-32-544',  # Administrators
  'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'  # TrustedInstaller
)

# Rights that let an account move, replace or re-permission a folder or what is
# in it: Delete, DeleteSubdirectoriesAndFiles, ChangePermissions,
# TakeOwnership, and GENERIC_ALL. On a drive's root, Delete cannot rename it.
$RightsDelete = 0x10000
$RightsDeleteChild = 0x40
$RightsChangePermissions = 0x40000
$RightsTakeOwnership = 0x80000
$RightsGenericAll = 0x10000000

function Get-AccountName([string]$sid) {
  try { return (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $sid }
}

function Get-FullFolder([string]$folder) {
  return [System.IO.Path]::GetFullPath($folder).TrimEnd('\')
}

function Test-SameFolder([string]$a, [string]$b) {
  return [string]::Equals((Get-FullFolder $a), (Get-FullFolder $b), [StringComparison]::OrdinalIgnoreCase)
}

function Test-Inside([string]$folder, [string]$parent) {
  $parent = Get-FullFolder $parent
  return $folder.Equals($parent, [StringComparison]::OrdinalIgnoreCase) -or $folder.StartsWith($parent + '\', [StringComparison]::OrdinalIgnoreCase)
}

# Whether a folder holds the server: the native program, or 1.0.0's Node runtime.
function Test-ServerFolder([string]$folder) {
  return (Test-Path -LiteralPath (Join-Path $folder 'invid-voice.exe')) -or (Test-Path -LiteralPath (Join-Path $folder 'node.exe'))
}

# The program folder of the installed server, or $null when none is installed.
# Installs from before the folder could be chosen are in Program Files and have
# no InstallDir.
function Get-InstalledPrefix {
  try { $value = [string](Get-ItemProperty -LiteralPath $InstallKey -Name InstallDir -ErrorAction Stop).InstallDir } catch { $value = '' }
  if ($value -and (Test-ServerFolder $value)) { return $value }
  if (Test-ServerFolder $DefaultPrefix) { return $DefaultPrefix }
  # No program anywhere: installed only if a service is left, in the recorded
  # folder, else the folder its wrapper runs from.
  if (-not (Get-Service -Name 'InvidVoiceServer' -ErrorAction SilentlyContinue)) { return $null }
  if ($value) { return $value }
  try {
    $image = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\InvidVoiceServer' -Name ImagePath -ErrorAction Stop).ImagePath
    if ($image -match '^\s*"([^"]+)"' -or $image -match '^\s*(\S+)') { return (Split-Path -Parent $Matches[1]) }
  } catch { }
  return $null
}

# The program folder for a folder picked in Setup or given as -InstallDir: the
# folder itself for the default, else "program" inside it.
function Get-PrefixFor([string]$folder) {
  if (Test-SameFolder $folder $DefaultPrefix) { return $DefaultPrefix }
  return Join-Path (Get-FullFolder $folder) $ProgramName
}

# The container a program folder sits in, or $null for the default install.
function Get-ContainerOf([string]$prefix) {
  if (Test-SameFolder $prefix $DefaultPrefix) { return $null }
  return Split-Path -Parent (Get-FullFolder $prefix)
}

# What makes a folder unsafe for an account other than SYSTEM, administrators
# or TrustedInstaller to hold, or $null. Explicit and inherited entries count;
# inherit-only entries do not apply to the folder itself.
function Get-AclProblem([string]$folder, [bool]$isRoot) {
  $item = Get-Item -LiteralPath $folder -Force
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return "$folder is a link to another folder." }
  $acl = Get-Acl -LiteralPath $folder
  $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($TrustedSids -notcontains $owner) { return "$folder belongs to $(Get-AccountName $owner)." }
  $dangerous = $RightsDeleteChild -bor $RightsChangePermissions -bor $RightsTakeOwnership -bor $RightsGenericAll
  if (-not $isRoot) { $dangerous = $dangerous -bor $RightsDelete }
  foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
    if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
    $sid = $rule.IdentityReference.Value
    if ($TrustedSids -contains $sid) { continue }
    if (([int64]$rule.FileSystemRights -band $dangerous) -ne 0) { return "$(Get-AccountName $sid) can change $folder." }
  }
  return $null
}

# Why a folder picked for the install can't hold it, or $null when it can.
function Get-FolderProblem([string]$folder) {
  if (-not $folder -or -not $folder.Trim()) { return 'Choose a folder.' }
  if ($folder.StartsWith('\\')) { return 'Choose a folder on a drive of this computer, not a network share.' }
  if (-not [System.IO.Path]::IsPathRooted($folder) -or $folder -notmatch '^[A-Za-z]:\\') { return "$folder is not a full folder path, such as D:\Invid Voice Server." }
  try { $full = Get-FullFolder $folder } catch { return "$folder is not a folder path Windows can use." }
  if ($full.Length -le 2) { return 'Choose a folder, not a whole drive: D:\Invid Voice Server, for example.' }
  if (Test-SameFolder $full $DefaultPrefix) { return $null }

  $drive = New-Object System.IO.DriveInfo($full.Substring(0, 1))
  if (-not $drive.IsReady -or $drive.DriveType -ne [System.IO.DriveType]::Fixed) { return "Choose a folder on a fixed drive of this computer; $($drive.Name) is not one." }
  if ($drive.DriveFormat -ne 'NTFS') { return "Choose a folder on an NTFS drive. $($drive.Name) is $($drive.DriveFormat), which can't keep other accounts out of the program." }
  $ruledOut = @($env:SystemRoot, (Join-Path $env:SystemDrive 'Users'), $env:ProgramData, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
  foreach ($place in $ruledOut) {
    if (Test-Inside $full $place) { return "Choose a folder outside $place." }
  }

  # The container: one the installer makes, or an empty folder that is
  # already safe. A folder someone else made is never taken over: its maker
  # could keep a handle that outlasts any change of owner or rights.
  if (Test-Path -LiteralPath $full) {
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return "$full is a file." }
    if (@(Get-ChildItem -LiteralPath $full -Force).Count -gt 0) { return "$full already holds files. Choose a new folder, such as $(Join-Path $full 'Invid Voice Server')." }
    $problem = Get-AclProblem $full $false
    if ($problem) { return "$problem Choose a folder that doesn't exist yet, and Setup makes it for administrators only." }
  }

  # The folders above it, up to the drive's root. Missing ones are made by the
  # installer, for administrators only.
  $parent = Split-Path -Parent $full
  while ($parent) {
    $isRoot = $parent.Length -le 3
    if (Test-Path -LiteralPath $parent) {
      $problem = Get-AclProblem $parent $isRoot
      if ($problem) { return "$problem Choose a folder that only administrators can change, such as one in Program Files or a new folder on a drive's root." }
    }
    if ($isRoot) { break }
    $parent = Split-Path -Parent $parent
  }
  return $null
}

# A folder only administrators and SYSTEM change and everyone may read and run,
# not inheriting from above. Made with these rights from the start, so nothing
# can be put in it first.
function Set-AdminOnly([string]$folder) {
  $admins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
  $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
  $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
  $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
  $none = [System.Security.AccessControl.PropagationFlags]::None
  $allow = [System.Security.AccessControl.AccessControlType]::Allow
  $acl = New-Object System.Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  $acl.SetOwner($admins)
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admins, 'FullControl', $inherit, $none, $allow)))
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($system, 'FullControl', $inherit, $none, $allow)))
  $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users, 'ReadAndExecute', $inherit, $none, $allow)))
  # CreateDirectory succeeds on a folder that is already there and changes
  # nothing, so one made by someone else in the meantime is caught below.
  [System.IO.Directory]::CreateDirectory($folder, $acl) | Out-Null
  $made = Get-Acl -LiteralPath $folder
  if ($made.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or -not $made.AreAccessRulesProtected) {
    throw "$folder was made by someone else while Setup was making it. Nothing was installed there."
  }
  $problem = Get-AclProblem $folder $false
  if ($problem) { throw "Could not make $folder for administrators only: $problem" }
}

# Makes the container and any missing folders above it, each for
# administrators only. An existing container (an update, or an empty folder
# that is already safe) is only checked: never re-permissioned or adopted.
function New-Container([string]$container) {
  $container = Get-FullFolder $container
  if (Test-Path -LiteralPath $container) {
    $problem = Get-AclProblem $container $false
    if ($problem) { throw "$problem Nothing was changed." }
    return
  }
  $missing = New-Object System.Collections.Generic.List[string]
  $folder = $container
  while (-not (Test-Path -LiteralPath $folder)) {
    $missing.Insert(0, $folder)
    $folder = Split-Path -Parent $folder
  }
  foreach ($folder in $missing) { Set-AdminOnly $folder }
}

if ($Check) {
  $problem = Get-FolderProblem $Check
  if ($problem) { Write-Output $problem; exit 1 }
  Write-Output 'ok'
  exit 0
}
