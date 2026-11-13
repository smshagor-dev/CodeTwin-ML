<#
.SYNOPSIS
    Build and assemble a portable (no-installer) distribution of CodeTwin ML.

.DESCRIPTION
    Produces a self-contained folder the user can copy anywhere and run with no
    installation and no admin rights. Because WiX/NSIS installers are not
    available in this environment, this portable package is the primary
    distribution format.

    The portable launcher sets CODETWIN_DATA_DIR to a `data\` folder next to the
    executable, so the application's database, downloaded models, and privacy
    consent all travel with the folder (true portability) instead of writing to
    %AppData%.

    Layout produced under dist\portable\CodeTwin-ML\:
        CodeTwin ML.exe              (main GUI binary)
        codetwin-security.exe        (sidecar)
        codetwin-browser.exe         (sidecar; with -NoBrowserRuntime still copied)
        resources\                   (datasets scripts + optional browser runtime)
        data\                        (created on first run by the launcher)
        Run CodeTwin ML.bat          (portable launcher)
        PRIVACY-POLICY.txt
        README.txt

.PARAMETER Build
    Run `cargo tauri build --no-bundle` first. Omit to package an existing
    target\release build.

.PARAMETER NoBrowserRuntime
    Skip copying the ~450MB bundled Chromium browser runtime. The package is
    much smaller but web-security browser automation will be unavailable until
    a runtime is provided.

.PARAMETER Zip
    Also produce a .zip of the portable folder under dist\.
#>
[CmdletBinding()]
param(
    [switch]$Build,
    [switch]$NoBrowserRuntime,
    [switch]$Zip
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# --- Resolve repository paths --------------------------------------------------
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$TauriDir = Join-Path $RepoRoot "apps\desktop\src-tauri"
$ReleaseDir = Join-Path $RepoRoot "target\release"
$ConfPath = Join-Path $TauriDir "tauri.conf.json"

if (-not (Test-Path $ConfPath)) {
    throw "tauri.conf.json not found at $ConfPath"
}

$conf = Get-Content $ConfPath -Raw | ConvertFrom-Json
$Version = $conf.version
$ProductName = $conf.productName
Write-Host "CodeTwin ML portable packager - product '$ProductName' v$Version" -ForegroundColor Cyan

# --- Optional build ------------------------------------------------------------
if ($Build) {
    Write-Host "Building (cargo tauri build --no-bundle)..." -ForegroundColor Yellow
    Push-Location (Join-Path $RepoRoot "apps\desktop")
    try {
        & cargo tauri build --no-bundle
        if ($LASTEXITCODE -ne 0) { throw "cargo tauri build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

# --- Verify required inputs ----------------------------------------------------
$MainExe = Join-Path $ReleaseDir "codetwin-desktop.exe"
$SecurityExe = Join-Path $ReleaseDir "codetwin-security.exe"
$BrowserExe = Join-Path $ReleaseDir "codetwin-browser.exe"

foreach ($p in @($MainExe, $SecurityExe, $BrowserExe)) {
    if (-not (Test-Path $p)) {
        throw "Required binary not found: $p`nRun with -Build first, or build the release target."
    }
}

# --- Prepare clean output tree -------------------------------------------------
$DistDir = Join-Path $RepoRoot "dist"
$PortableRoot = Join-Path $DistDir "portable"
$AppDir = Join-Path $PortableRoot "CodeTwin-ML"

if (Test-Path $AppDir) { Remove-Item $AppDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
$ResDir = Join-Path $AppDir "resources"
New-Item -ItemType Directory -Force -Path $ResDir | Out-Null

# --- Copy binaries (main exe renamed to product name) --------------------------
Copy-Item $MainExe (Join-Path $AppDir "$ProductName.exe") -Force
Copy-Item $SecurityExe (Join-Path $AppDir "codetwin-security.exe") -Force
Copy-Item $BrowserExe (Join-Path $AppDir "codetwin-browser.exe") -Force
Write-Host "Copied binaries." -ForegroundColor Green

# --- Copy resources (mirror tauri.conf.json bundle.resources) ------------------
$dsPs1 = Join-Path $TauriDir "windows\install-openmindai-datasets.ps1"
$dsPy = Join-Path $RepoRoot "scripts\install_openmindai_datasets.py"
if (Test-Path $dsPs1) { Copy-Item $dsPs1 (Join-Path $ResDir "install-openmindai-datasets.ps1") -Force }
if (Test-Path $dsPy) { Copy-Item $dsPy (Join-Path $ResDir "install_openmindai_datasets.py") -Force }

$browserSrc = Join-Path $TauriDir "browser-runtime"
if ($NoBrowserRuntime) {
    Write-Host "Skipping browser runtime (-NoBrowserRuntime)." -ForegroundColor DarkYellow
} elseif (Test-Path $browserSrc) {
    Write-Host "Copying browser runtime (~450MB, this takes a moment)..." -ForegroundColor Yellow
    Copy-Item $browserSrc (Join-Path $ResDir "browser") -Recurse -Force
    Write-Host "Copied browser runtime." -ForegroundColor Green
} else {
    Write-Host "Browser runtime source not found; skipping." -ForegroundColor DarkYellow
}

# --- Portable launcher ---------------------------------------------------------
$launcher = @"
@echo off
rem Portable launcher for CodeTwin ML. Keeps all app data in this folder.
setlocal
set "CODETWIN_DATA_DIR=%~dp0data"
if not exist "%CODETWIN_DATA_DIR%" mkdir "%CODETWIN_DATA_DIR%"
start "" "%~dp0$ProductName.exe"
"@
Set-Content -Path (Join-Path $AppDir "Run CodeTwin ML.bat") -Value $launcher -Encoding ascii

# --- Privacy policy text file --------------------------------------------------
$privacy = @"
CodeTwin ML - Privacy Policy & Terms of Use (v1.0.0)
A product of OpenMindAI Technologies Limited

1. LOCAL-FIRST BY DESIGN
   CodeTwin ML runs entirely on your computer. Your source code, scan results,
   security findings, project metadata, and AI model files are stored locally.
   We do not operate a cloud backend that receives or processes your code.

2. NO TELEMETRY
   The application does not transmit analytics, usage telemetry, crash reports,
   or the contents of your projects to OpenMindAI Technologies Limited or any
   third party. Analysis, including local AI inference, runs on your device.

3. NETWORK ACTIVITY YOU CONTROL
   Network connections occur only for actions you explicitly initiate:
   - Downloading offline AI models from the configured public model host.
   - Downloading a local inference runtime and datasets during first-time setup.
   - Contacting only the web targets you explicitly enter and authorize.

4. AUTHORIZED USE
   CodeTwin ML is intended for code you own or are authorized to analyze and for
   systems you are authorized to test. You are responsible for lawful use.

5. LOCAL AI MODELS
   Downloaded models run locally and never send your prompts or code externally.
   Each model is subject to its publisher's license.

6. DATA RETENTION & REMOVAL
   In this portable build, all data is stored in the 'data' folder beside the
   executable. Deleting that folder permanently removes your projects, findings,
   downloaded models, and consent record.

7. DISCLAIMER
   The software is provided "as is", without warranty. Security analysis is
   imperfect and may produce false positives or miss issues. OpenMindAI
   Technologies Limited is not liable for decisions made based on its output,
   to the maximum extent permitted by law.

8. CHANGES
   If this policy changes materially, the application will ask you to review and
   accept the updated version before continuing.

You will be asked to accept this policy the first time you launch the app.
"@
Set-Content -Path (Join-Path $AppDir "PRIVACY-POLICY.txt") -Value $privacy -Encoding utf8

# --- README --------------------------------------------------------------------
$readme = @"
CodeTwin ML $Version - Portable Edition
A product of OpenMindAI Technologies Limited

HOW TO RUN
  Double-click "Run CodeTwin ML.bat" (recommended), or run "$ProductName.exe".
  No installation and no administrator rights are required.

PORTABILITY
  This is a fully portable build. When launched via "Run CodeTwin ML.bat", all
  application data (database, downloaded AI models, settings, and your privacy
  consent) is stored in the "data" folder next to the executable. Copy the whole
  folder to a USB drive or another PC and it keeps working with your data.

  Running "$ProductName.exe" directly (without the .bat) stores data in your
  Windows user profile (%AppData%) instead.

FIRST RUN
  On first launch you will be asked to read and accept the Privacy Policy &
  Terms of Use (also included as PRIVACY-POLICY.txt). The app will not proceed
  until you accept.

CONTENTS
  $ProductName.exe        Main application
  codetwin-security.exe   Static security analysis engine
  codetwin-browser.exe    Browser automation engine
  resources\              Supporting datasets and browser runtime
  data\                   Your data (created on first portable run)

SUPPORT
  OpenMindAI Technologies Limited
"@
Set-Content -Path (Join-Path $AppDir "README.txt") -Value $readme -Encoding utf8

Write-Host "Portable tree assembled at: $AppDir" -ForegroundColor Green
$size = (Get-ChildItem $AppDir -Recurse | Measure-Object -Property Length -Sum).Sum
Write-Host ("Total size: {0:N1} MB" -f ($size / 1MB)) -ForegroundColor Cyan

# --- Optional zip --------------------------------------------------------------
if ($Zip) {
    $zipName = "CodeTwin-ML-portable-$Version-win-x64.zip"
    $zipPath = Join-Path $DistDir $zipName
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Write-Host "Compressing to $zipName ..." -ForegroundColor Yellow
    Compress-Archive -Path $AppDir -DestinationPath $zipPath -CompressionLevel Optimal
    $zsize = (Get-Item $zipPath).Length
    Write-Host ("Created {0} ({1:N1} MB)" -f $zipPath, ($zsize / 1MB)) -ForegroundColor Green
}

Write-Host "Done." -ForegroundColor Cyan
