#Requires -Version 5.1
<#
Run from a local Windows checkout (no website traffic is sent by this script).
Must be executed with access to Rust, Node 22+, Python 3 and optional Tauri
Windows prerequisites. All results are actual subprocess exits, never mocks.

Examples:
  pwsh -File scripts/validate-web-security-local.ps1
  pwsh -File scripts/validate-web-security-local.ps1 -BuildWindowsPackage

This script is intentionally one-shot, not a scheduled background scanner.
#>
param(
    [switch]$BuildWindowsPackage
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $root
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$logDir = Join-Path $root "local-validation"
New-Item -Path $logDir -ItemType Directory -Force | Out-Null
$reportPath = Join-Path $logDir "codetwin-web-security-$timestamp.json"
$results = New-Object System.Collections.Generic.List[object]
$startedUtc = (Get-Date).ToUniversalTime().ToString("o")
$failed = $false

function Invoke-Validation {
    param(
        [string]$Name,
        [string]$Program,
        [string[]]$Arguments
    )
    $start = Get-Date
    Write-Host ("[TEST] " + $Name) -ForegroundColor Cyan
    $command = Get-Command $Program -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        $script:results.Add([pscustomobject]@{
            name = $Name; status = "blocked"; exit_code = $null
            error = "$Program unavailable"; elapsed_seconds = 0
        })
        throw "Cannot execute '$Name': $Program is not installed or is missing from PATH."
    }
    & $Program @Arguments
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 1 }
    $seconds = [math]::Round(((Get-Date) - $start).TotalSeconds, 2)
    $script:results.Add([pscustomobject]@{
        name = $Name
        status = if ($code -eq 0) { "passed" } else { "failed" }
        exit_code = $code
        elapsed_seconds = $seconds
    })
    if ($code -ne 0) { throw "$Name failed (exit code $code)." }
}

try {
    $sha = (& git rev-parse HEAD).Trim()
    $branch = (& git branch --show-current).Trim()
    $gitDirty = (& git status --porcelain)
    Write-Host "Pinned head: $sha ($branch)"
    if ($gitDirty) {
        Write-Warning "Working tree contains changes; captured SHA alone may not describe local code."
    }

    Invoke-Validation "Python shipped v83, v98-v102 migrations and queue" "python" @(
        "scripts/check_web_discovery_migrations.py"
    )
    Invoke-Validation "Python full JSONL validator tests" "python" @(
        "-m", "unittest", "scripts.test_verify_web_security_jsonl"
    )
    Invoke-Validation "Rust formatting" "cargo" @(
        "fmt", "--all", "--", "--check"
    )
    Invoke-Validation "Rust compile all targets (locked)" "cargo" @(
        "check", "--workspace", "--all-targets", "--locked"
    )
    Invoke-Validation "Rust workspace tests" "cargo" @(
        "test", "--workspace", "--locked"
    )
    Invoke-Validation "Rust clippy" "cargo" @(
        "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"
    )
    Invoke-Validation "npm dependency lock install" "npm" @("ci")
    Invoke-Validation "TypeScript typecheck" "npm" @("run", "typecheck")
    Invoke-Validation "React/Vitest tests" "npm" @("run", "test")
    Invoke-Validation "Frontend production build" "npm" @("run", "build")
    Invoke-Validation "100k-URL SQLite queue benchmark" "python" @(
        "scripts/benchmark_web_discovery_claims.py", "--rows", "100000", "--samples", "25"
    )

    if ($BuildWindowsPackage) {
        Invoke-Validation "Browser sidecar package" "npm" @("run", "build:browser-sidecar")
        Invoke-Validation "Windows Tauri package" "npm" @("run", "tauri:build")
        Write-Warning "A packaged browser/website physical smoke must still be done manually."
    }

    Write-Host "All requested local validation commands passed." -ForegroundColor Green
} catch {
    $failed = $true
    Write-Error -ErrorAction Continue $_.Exception.Message
} finally {
    $summary = [ordered]@{
        started_utc = $startedUtc
        completed_utc = (Get-Date).ToUniversalTime().ToString("o")
        branch = $branch
        head_sha = $sha
        working_tree_clean = -not [bool]$gitDirty
        result = if ($failed) { "FAILED_OR_BLOCKED" } else { "PASSED_COMMANDS_ONLY" }
        physical_browser_testing_completed = $false
        production_website_security_certified = $false
        checks = @($results)
    }
    $summary | ConvertTo-Json -Depth 6 | Out-File -FilePath $reportPath -Encoding UTF8
    Write-Host "Validation log: $reportPath"
}
if ($failed) { exit 1 }
exit 0
