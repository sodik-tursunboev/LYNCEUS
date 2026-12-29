<#
.SYNOPSIS
  Turn a clean checkout into a running Lynceus install for the current user (no administrator needed).

.DESCRIPTION
  Builds the agent (framework-dependent publish), the browser extension and the console, copies the agent and the
  extension to a stable folder, writes agent.json if there is none, registers start-at-logon and the browser bridge,
  starts the agent and waits until the core answers. Running it again is an upgrade: the agent is stopped, its files
  are replaced, the Python libraries and the parser sandbox are renewed if this checkout has newer ones, your data
  folder (%LOCALAPPDATA%\Lynceus, or LYNCEUS_AGENT_HOME) is never touched, and the agent is started again. The core
  itself runs from this checkout (its Python environment, the sandbox and the console), so keep the checkout where it
  is, or run this script again after moving it.

.PARAMETER InstallDir   Where the agent and the extension go. Default: %LOCALAPPDATA%\Programs\Lynceus
.PARAMETER CorePort     The core's port. Default 8765.
.PARAMETER NoRegister   Do not touch the registry (start-at-logon, browser bridge). Used by the automated test.
.PARAMETER NoStart      Do not start the agent afterwards.
.PARAMETER ResetConfig  Write agent.json even if one exists (the old one is kept as agent.json.bak).
.PARAMETER SkipMigrate  Do not run database migrations.
.PARAMETER HardenAcl    Restrict this checkout (which the core runs from) and the install folder to you, SYSTEM and
                        Administrators. Only needed when the script warns that other accounts can change one of them;
                        that folder's permissions are rewritten.
.PARAMETER Force        Install into a folder that already holds something that is not a Lynceus install.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Lynceus'),
    [int]$CorePort = 8765,
    [switch]$NoRegister,
    [switch]$NoStart,
    [switch]$ResetConfig,
    [switch]$SkipMigrate,
    [switch]$HardenAcl,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Acl.ps1')
. (Join-Path $PSScriptRoot 'RegistryView.ps1')
function Say($text) { Write-Host "[install] $text" }
# A terminal inside a packaged app writes to a private copy of the registry: start-at-logon and the browser
# bridge would look registered from here and never reach Windows (ADR-024). Refuse before changing anything.
if (-not $NoRegister -and (Test-RegistryReachesWindows) -eq $false) {
    throw ("This window writes to a private copy of the registry (it runs inside a packaged app), so what this script registers " +
        "would never reach Windows. Run it from a normal PowerShell window (Start menu), or add -NoRegister to only build and copy.")
}
function Need($name) { if (-not (Get-Command $name -ErrorAction SilentlyContinue)) { throw "$name is required and was not found on PATH." } }

Need dotnet; Need node; Need npm
$python = Join-Path $repo '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) {
    Need python
    Say 'creating the Python environment'
    python -m venv (Join-Path $repo '.venv'); if ($LASTEXITCODE) { throw 'the Python environment could not be created' }
}

# ---- is the target sensible, and who can change what the core runs? -------------------------------------
$installFull = [System.IO.Path]::GetFullPath($InstallDir)
$profileRoot = [System.IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
if ($installFull.TrimEnd('\') -eq [System.IO.Path]::GetPathRoot($installFull).TrimEnd('\') -or $installFull.TrimEnd('\') -eq $profileRoot) {
    throw "refusing to install into $installFull (a drive root or your profile folder): name a folder of its own"
}
if ((Test-Path -LiteralPath $installFull) -and (Get-ChildItem -LiteralPath $installFull -Force | Select-Object -First 1) -and -not (Test-LynceusInstall $installFull) -and -not $Force) {
    throw "$installFull is not empty and is not a Lynceus install. Choose another folder, or add -Force."
}
$sandboxMark = Join-Path $repo '.sandbox\built-from.txt'
$others = @(Get-ChangeableByOthers $repo)
if ($others.Count -and $HardenAcl) {
    Say "restricting $repo to you, SYSTEM and Administrators (it was changeable by: $($others -join ', '))"
    Protect-Folder $repo
    Remove-Item -LiteralPath $sandboxMark -Force -ErrorAction SilentlyContinue   # the sandbox lost its read permission: build it again below
} elseif ($others.Count) {
    Write-Warning ("Other accounts on this computer can change $repo ($($others -join ', ')). The core runs from this folder with YOUR rights and your API token, " +
        "so anyone who can edit it can run code as you. On a computer only you use this does not matter; otherwise run this script again with -HardenAcl.")
}

# ---- build ----------------------------------------------------------------------------------------------
$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("lynceus-publish-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
Say 'building the agent'
dotnet publish (Join-Path $repo 'agent\Lynceus.Agent\Lynceus.Agent.csproj') -c Release -o (Join-Path $stage 'agent') --nologo -v quiet
if ($LASTEXITCODE) { throw 'dotnet publish failed' }
foreach ($exe in 'Lynceus.Agent.exe', 'Lynceus.NativeHost.exe') {
    if (-not (Test-Path (Join-Path $stage "agent\$exe"))) { throw "the publish did not produce $exe" }
}
foreach ($app in 'extension', 'console') {
    Say "building the $app"
    Push-Location (Join-Path $repo $app)
    try {
        if (-not (Test-Path 'node_modules')) { npm ci --ignore-scripts --no-audit --no-fund | Out-Null; if ($LASTEXITCODE) { throw "npm ci failed in $app" } }
        node build.mjs | Out-Null; if ($LASTEXITCODE) { throw "build failed in $app" }
    } finally { Pop-Location }
}

# ---- stop what is running from the install folder (an upgrade) ----------------------------------------
# Only now: a build that fails, or takes minutes, must not leave you without protection.
$agentExe = Join-Path $installFull 'agent\Lynceus.Agent.exe'
$wasRunning = (Stop-FromInstall 'Lynceus.Agent' $installFull) -gt 0
if ($wasRunning) { Say 'stopped the running agent'; Start-Sleep -Seconds 2 }

# ---- the core's libraries and the parser sandbox, as this checkout has them --------------------------------
# Both are copies. An upgrade that kept the ones it found would go on running the old parser code and libraries.
$locks = (Join-Path $repo 'pylock.toml'), (Join-Path $repo 'requirements-sandbox.txt')
$depsMark = Join-Path $repo '.venv\installed-from.txt'
$depsStamp = Get-FilesStamp $locks
$sandboxStamp = Get-FilesStamp (Join-Path $repo 'core\sandbox\guest'), $locks[1]
Push-Location $repo
try {
    if (-not (Test-Stamp $depsMark $depsStamp)) {
        Say 'installing the hash-pinned Python libraries (this takes a minute)'
        & $python tasks.py deps; if ($LASTEXITCODE) { throw 'tasks.py deps failed' }
        [System.IO.File]::WriteAllText($depsMark, $depsStamp)
    }
    if (-not (Test-Stamp $sandboxMark $sandboxStamp)) {
        Say 'building the parser sandbox'
        & $python tasks.py sandbox; if ($LASTEXITCODE) { throw 'tasks.py sandbox failed' }
        [System.IO.File]::WriteAllText($sandboxMark, $sandboxStamp)
    }
} catch {
    if ($wasRunning) { Say 'starting the agent that was running again'; Start-Process -FilePath $agentExe -WindowStyle Hidden }
    throw
} finally { Pop-Location }

# ---- copy ------------------------------------------------------------------------------------------------
Say "installing to $installFull"
New-Item -ItemType Directory -Force (Join-Path $installFull 'agent'), (Join-Path $installFull 'extension') | Out-Null
$others = @(Get-ChangeableByOthers $installFull)
if ($others.Count -and $HardenAcl) {
    Say "restricting $installFull to you, SYSTEM and Administrators (it was changeable by: $($others -join ', '))"
    Protect-Folder $installFull
} elseif ($others.Count) {
    Write-Warning ("Other accounts on this computer can change $installFull ($($others -join ', ')). The agent starts from there at every logon with YOUR rights, " +
        "so anyone who can change it can run code as you. Use the default folder, or run this script again with -HardenAcl.")
}
if (Stop-FromInstall 'Lynceus.NativeHost' $installFull) { Start-Sleep -Milliseconds 500 }   # the browser's helper keeps its file in use; the browser starts it again
Copy-Item (Join-Path $stage 'agent\*') (Join-Path $installFull 'agent') -Recurse -Force
Remove-Item (Join-Path $installFull 'extension\*') -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $repo 'extension\dist\*') (Join-Path $installFull 'extension') -Recurse -Force
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue

# ---- configuration (never overwrites yours unless asked) ---------------------------------------------------
$agentHome = if ($env:LYNCEUS_AGENT_HOME) { $env:LYNCEUS_AGENT_HOME } else { $env:MIRAGE_AGENT_HOME }   # the old name still works
$home_ = if ($agentHome) { $agentHome } else { Join-Path $env:LOCALAPPDATA 'Lynceus' }
# The product used to be called MIRAGE: bring its data folder (config, token, quarantine, logs) along, once.
# (Creating the new folder first would hide the old one.)
$legacyHome = Join-Path $env:LOCALAPPDATA 'Mirage'
if ((-not $agentHome) -and (-not (Test-Path $home_)) -and (Test-Path $legacyHome)) {
    try { Move-Item -LiteralPath $legacyHome -Destination $home_ -ErrorAction Stop; Say "moved your data from $legacyHome to $home_" }
    catch { $home_ = $legacyHome; Say "could not move $legacyHome ($($_.Exception.GetType().Name)); the old folder stays in use" }
}
New-Item -ItemType Directory -Force $home_ | Out-Null
$config = Join-Path $home_ 'agent.json'
if ((-not (Test-Path $config)) -or $ResetConfig) {
    if (Test-Path $config) { Copy-Item $config "$config.bak" -Force }
    $settings = [ordered]@{
        CoreUrl        = "http://127.0.0.1:$CorePort"
        CoreCommand    = $python
        CoreWorkingDir = $repo
        CoreArgs       = @('-m', 'uvicorn', 'core.api.app:create_app', '--factory', '--host', '127.0.0.1', '--port', "$CorePort", '--no-access-log', '--no-server-header')
    }
    [System.IO.File]::WriteAllText($config, ($settings | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
    Say "wrote $config"
} else { Say "kept your $config" }

# ---- database ------------------------------------------------------------------------------------------------
if (-not $SkipMigrate) {
    $envFile = Join-Path $repo '.env'
    $url = $null
    if (Test-Path $envFile) { $m = Select-String -Path $envFile -Pattern '^(?:LYNCEUS|MIRAGE)_DATABASE_URL=(.+)$' | Select-Object -First 1; if ($m) { $url = $m.Matches[0].Groups[1].Value } }
    if ($url) {
        Say 'applying database migrations'
        $env:LYNCEUS_DATABASE_URL = $url
        Push-Location $repo
        $strict = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'   # a database that does not answer writes to stderr; that must not end the install with the agent stopped
        try {
            & $python -m alembic upgrade head 2>&1 | Select-Object -Last 2 | ForEach-Object { Say $_ }
            if ($LASTEXITCODE) { Write-Warning 'The database migrations failed: start the database and run this script again (responses and the console lists need it).' }
        } finally { $ErrorActionPreference = $strict; Pop-Location; Remove-Item Env:\LYNCEUS_DATABASE_URL -ErrorAction SilentlyContinue }
    } else { Say 'no database URL (LYNCEUS_DATABASE_URL, or the old MIRAGE_ name) in .env: skipping migrations (responses and the console lists need a database)' }
}

# ---- register -----------------------------------------------------------------------------------------------
if (-not $NoRegister) {
    Say 'registering start-at-logon and the browser bridge'
    & $agentExe --install | ForEach-Object { Say $_ }   # piped: PowerShell does not wait for a program without a console otherwise
    $seen = Get-LynceusRegistration   # what Windows itself has, not what this shell reads back
    if (-not ($seen.RunLynceus -and $seen.EdgeBridge)) { throw 'Windows does not show the start-at-logon entry or the browser bridge after registering. Run deploy\go-live.ps1 from a normal PowerShell window.' }
}

# ---- start and wait -----------------------------------------------------------------------------------------
if (-not $NoStart) {
    Say 'starting the agent'
    $elsewhere = @(Get-Process -Name 'Lynceus.Agent' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and -not (Test-IsUnder $_.Path $installFull) })
    if ($elsewhere.Count) {
        throw "a Lynceus agent is already running from $($elsewhere[0].Path). Only one agent can run at a time, and it is not this install: stop it (or run its uninstaller) and run this script again."
    }
    Start-Process -FilePath $agentExe -WindowStyle Hidden
    $up = $false
    for ($i = 0; $i -lt 90 -and -not $up; $i++) {
        try { $up = (Invoke-WebRequest "http://127.0.0.1:$CorePort/health" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $up) { throw "the core did not answer on port $CorePort within 90 seconds; see $(Join-Path $home_ 'agent.log') and core.log" }
    if (-not (Get-Process -Name 'Lynceus.Agent' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and (Test-IsUnder $_.Path $installFull) })) {
        throw "the core answers on port $CorePort, but no agent is running from ${installFull}: something else is serving that port"
    }
    Say "the core answers on port $CorePort"
}
Say 'done.'
Say "Load the extension: edge://extensions, Developer mode, Load unpacked: $(Join-Path $installFull 'extension')"
Say "Open the console:   & '$agentExe' --open-console"