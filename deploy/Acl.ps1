<#
.SYNOPSIS  Folder permission helpers shared by install.ps1 (and tested on their own by tests/unit/test_deploy.py).

.DESCRIPTION
  The core runs from the checkout with your rights and your API token. On a default Windows install a folder
  made directly under C:\ is changeable by every signed-in account ("Authenticated Users: Modify"), so on a
  machine with a second account that account could replace the code the core runs. Get-ChangeableByOthers names
  such accounts; Protect-Folder restricts a folder to you, SYSTEM and Administrators.
#>

# Principals that may change the folder without it being a problem: the owner, SYSTEM, Administrators,
# TrustedInstaller, and CREATOR OWNER / OWNER RIGHTS (placeholders that mean "whoever owns the item").
function Test-TrustedSid {
    param([Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$Sid)
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    return ($Sid -eq $me) -or $Sid.IsWellKnown([Security.Principal.WellKnownSidType]::LocalSystemSid) `
        -or $Sid.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid) `
        -or $Sid.Value -eq 'S-1-3-0' -or $Sid.Value -eq 'S-1-3-4' -or $Sid.Value.StartsWith('S-1-5-80-')
}

function Get-ChangeableByOthers {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $rights = [Security.AccessControl.FileSystemRights]
    $change = $rights::WriteData -bor $rights::AppendData -bor $rights::CreateFiles -bor $rights::Delete `
        -bor $rights::ChangePermissions -bor $rights::TakeOwnership
    $found = New-Object System.Collections.Generic.List[string]
    foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
        # 0x50000000: "generic write" and "generic all", which an entry meant for the files inside may carry unmapped
        if ($rule.AccessControlType -ne 'Allow' -or (([int]$rule.FileSystemRights -band ([int]$change -bor 0x50000000)) -eq 0)) { continue }
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { }
        if ($sid -and (Test-TrustedSid $sid)) { continue }
        if (-not $found.Contains($rule.IdentityReference.Value)) { $found.Add($rule.IdentityReference.Value) }
    }
    return , $found.ToArray()
}

function Protect-Folder {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    # A fresh ACL: inheritance off (and what was inherited dropped), every earlier grant gone, then exactly
    # three: you, SYSTEM and Administrators, each with full control of the folder and what it will contain.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $flags = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $sids = @(
        [Security.Principal.WindowsIdentity]::GetCurrent().User,
        (New-Object Security.Principal.SecurityIdentifier ([Security.Principal.WellKnownSidType]::LocalSystemSid), $null),
        (New-Object Security.Principal.SecurityIdentifier ([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid), $null)
    )
    foreach ($sid in $sids) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $sid, $full, $flags, ([Security.AccessControl.PropagationFlags]::None), $allow))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# A folder that is certainly a Lynceus install or data folder (so a typo cannot point a delete at something else).
function Test-LynceusInstall {
    param([Parameter(Mandatory)][string]$Path)
    return (Test-Path -LiteralPath (Join-Path $Path 'agent\Lynceus.Agent.exe'))
}

function Test-LynceusData {
    param([Parameter(Mandatory)][string]$Path)
    foreach ($marker in 'agent.json', 'core.token', 'pipe.secret', 'spool.jsonl', 'flagged.json', 'quarantine') {
        if (Test-Path -LiteralPath (Join-Path $Path $marker)) { return $true }
    }
    return $false
}

# How many quarantined files have not been restored (their only copy is in the quarantine folder).
function Get-UnrestoredCount {
    param([Parameter(Mandatory)][string]$DataDir)
    $quarantine = Join-Path $DataDir 'quarantine'
    if (-not (Test-Path -LiteralPath $quarantine)) { return 0 }
    $count = 0
    foreach ($record in (Get-ChildItem -LiteralPath $quarantine -Filter record.json -Recurse -Depth 1 -File -ErrorAction SilentlyContinue)) {
        try {
            $state = (Get-Content -LiteralPath $record.FullName -Raw | ConvertFrom-Json).state
            if ($state -in 'quarantined', 'moving', 'copied') { $count++ }
        } catch { $count++ }   # a record that cannot be read is treated as unrestored: never guess
    }
    return $count
}

# Make sure agent.json tells the agent how to start the engine. Keys already there are kept; only when there is
# no CoreCommand at all are the four engine settings written (the old file is kept as agent.json.bak).
# Returns 'written' or 'kept'.
function Set-AgentCoreConfig {
    param(
        [Parameter(Mandatory)][string]$ConfigPath,
        [Parameter(Mandatory)][string]$Python,
        [Parameter(Mandatory)][string]$WorkingDir,
        [int]$Port = 8765
    )
    $cfg = if (Test-Path -LiteralPath $ConfigPath) { Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    if ($null -eq $cfg) { $cfg = [pscustomobject]@{} }
    if ($cfg.PSObject.Properties['CoreCommand'] -and $cfg.CoreCommand) { return 'kept' }
    if (Test-Path -LiteralPath $ConfigPath) { Copy-Item -LiteralPath $ConfigPath "$ConfigPath.bak" -Force }
    $values = [ordered]@{
        CoreUrl        = "http://127.0.0.1:$Port"
        CoreCommand    = $Python
        CoreWorkingDir = $WorkingDir
        CoreArgs       = @('-m', 'uvicorn', 'core.api.app:create_app', '--factory', '--host', '127.0.0.1', '--port', "$Port", '--no-access-log', '--no-server-header')
    }
    foreach ($k in $values.Keys) { $cfg | Add-Member -NotePropertyName $k -NotePropertyValue $values[$k] -Force }
    New-Item -ItemType Directory -Force (Split-Path -Parent $ConfigPath) | Out-Null
    [IO.File]::WriteAllText($ConfigPath, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
    return 'written'
}

# One line that changes when any of these files does (a folder means every .py file below it), and whether
# that line is the one kept in a file. Used to tell a copy made from an older checkout from a current one.
function Get-FilesStamp {
    param([Parameter(Mandatory)][string[]]$Path)
    $files = foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) { Get-ChildItem -LiteralPath $p -Recurse -File -Filter *.py | Sort-Object FullName }
        else { Get-Item -LiteralPath $p }
    }
    return (@($files | ForEach-Object { $_.Name + ':' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }) -join ' ')
}

function Test-Stamp {
    param([Parameter(Mandatory)][string]$File, [Parameter(Mandatory)][string]$Stamp)
    return ((Test-Path -LiteralPath $File) -and ("$(Get-Content -LiteralPath $File -Raw)".Trim() -eq $Stamp))
}

# Stop the programs of an install, by name and only those that run from it.
function Stop-FromInstall {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Folder)
    $found = @(Get-Process -Name $Name -ErrorAction SilentlyContinue | Where-Object { $_.Path -and (Test-IsUnder $_.Path $Folder) })
    foreach ($p in $found) { & taskkill /PID $p.Id /T /F | Out-Null }
    return $found.Count
}

# True when $child is $parent or lies below it (a separator is required, so C:\a\bc is not under C:\a\b).
function Test-IsUnder {
    param([Parameter(Mandatory)][string]$Child, [Parameter(Mandatory)][string]$Parent)
    $c = [IO.Path]::GetFullPath($Child).TrimEnd('\') + '\'
    $p = [IO.Path]::GetFullPath($Parent).TrimEnd('\') + '\'
    return $c.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)
}
