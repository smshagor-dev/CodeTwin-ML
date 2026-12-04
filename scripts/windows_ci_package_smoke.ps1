# CI-only acceptance of a locally built unsigned package. Production signing is
# independently required by windows_release_smoke.ps1 and desktop-release.yml.
param(
    [Parameter(Mandatory = $true)][string]$RepositoryRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Find-Installation {
    $roots = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $found = @(foreach ($root in $roots) {
        if (Test-Path $root) {
            Get-ItemProperty "$root\*" -ErrorAction SilentlyContinue |
                Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'CodeTwin ML' }
        }
    })
    if ($found.Count -gt 1) { throw 'Multiple CodeTwin installations detected' }
    if ($found.Count -eq 1) { return $found[0] }
}

function Invoke-CheckedProcess {
    param([string]$Executable, [string]$Arguments, [int]$TimeoutMs = 180000)
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru
    try {
        if (-not $process.WaitForExit($TimeoutMs)) {
            Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
            throw "Timed out: $Executable"
        }
        if ($process.ExitCode -ne 0) { throw "$Executable exited with $($process.ExitCode)" }
    }
    finally { $process.Dispose() }
}

$repo = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$fixture = Join-Path $repo 'fixtures\typescript-basic'
$bundle = Join-Path $repo 'target\release\bundle\nsis'
$installers = @(Get-ChildItem -LiteralPath $bundle -Filter '*-setup.exe' -File)
if ($installers.Count -ne 1) { throw "Expected one NSIS package; found $($installers.Count)" }
if (-not (Test-Path -LiteralPath $fixture -PathType Container)) { throw 'Fixture missing' }
if (Find-Installation) { throw 'Runner already contains CodeTwin ML' }
$datasetState = Join-Path $env:LOCALAPPDATA 'CodeTwinML\datasets\openmindai-dataset-install-state.json'
if (Test-Path -LiteralPath $datasetState) { throw 'Runner already contains dataset state' }

$work = Join-Path ([IO.Path]::GetTempPath()) ('codetwin-ci-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$uninstaller = $null
$gui = $null
try {
    Invoke-CheckedProcess $installers[0].FullName '/S'
    $entry = $null
    for ($i = 0; $i -lt 20 -and $null -eq $entry; $i++) {
        $entry = Find-Installation
        if ($null -eq $entry) { Start-Sleep -Milliseconds 500 }
    }
    if ($null -eq $entry) { throw 'NSIS uninstall registration missing' }
    $command = [string]$entry.UninstallString
    if ($command -match '^"([^"]+)"') { $uninstaller = $Matches[1] }
    elseif ($command -match '^(.*?\.exe)(?:\s|$)') { $uninstaller = $Matches[1] }
    else { throw 'Uninstall executable path missing' }
    if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) { throw 'Uninstaller missing' }
    $root = Split-Path -Parent $uninstaller

    $app = $null
    if ($entry.PSObject.Properties['DisplayIcon']) {
        $icon = ([string]$entry.DisplayIcon -replace ',\s*-?\d+$', '').Trim('"')
        if (Test-Path -LiteralPath $icon -PathType Leaf) { $app = $icon }
    }
    if (-not $app) {
        $candidates = @(Get-ChildItem -LiteralPath $root -File -Filter '*.exe' |
            Where-Object { $_.Name -in @('codetwin-desktop.exe', 'CodeTwin ML.exe') })
        if ($candidates.Count -ne 1) { throw 'Installed application executable not uniquely resolved' }
        $app = $candidates[0].FullName
    }
    if (Test-Path -LiteralPath $datasetState) { throw 'Silent install unexpectedly accepted optional datasets' }

    $db = Join-Path $work 'smoke.sqlite3'
    Invoke-CheckedProcess $app ('--release-smoke "' + $fixture + '" "' + $db + '"')
    if (-not (Test-Path -LiteralPath $db -PathType Leaf) -or (Get-Item -LiteralPath $db).Length -le 0) {
        throw 'Installed app did not create its smoke database'
    }
    $gui = Start-Process -FilePath $app -PassThru
    Start-Sleep -Seconds 8
    if ($gui.HasExited) { throw "Installed GUI exited during startup: $($gui.ExitCode)" }
    Write-Host 'PASS unsigned NSIS install, fixture indexing, and GUI process startup'
}
finally {
    if ($gui) {
        if (-not $gui.HasExited) { Stop-Process -Id $gui.Id -Force }
        $gui.Dispose()
    }
    try {
        if ($uninstaller -and (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {
            Invoke-CheckedProcess $uninstaller '/S'
            for ($i = 0; $i -lt 20 -and (Find-Installation); $i++) { Start-Sleep -Milliseconds 500 }
        }
        if (Find-Installation) { throw 'NSIS uninstall registration remains' }
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host 'PASS unsigned NSIS uninstall'
