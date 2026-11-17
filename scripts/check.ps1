#Requires -Version 5.1
<#
.SYNOPSIS
    Runs every check that must pass before a step is done.
.DESCRIPTION
    Rust: fmt, clippy (-D warnings), tests. UI: typecheck, lint, tests.
    Stops at the first failing command and exits with its (non-zero) code.
    Exits 0 only when everything passes. Run from anywhere; paths are
    resolved relative to the repo root.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$desktop = Join-Path $repoRoot 'apps/desktop'

# PowerShell does not stop on a failing native command by itself, so every
# step goes through here and $LASTEXITCODE is checked explicitly.
function Invoke-Step {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [string] $Directory,
        [Parameter(Mandatory)] [string] $Command,
        [string[]] $Arguments = @()
    )
    Write-Host ""
    Write-Host "==> $Name" -ForegroundColor Cyan
    Push-Location $Directory
    try {
        $global:LASTEXITCODE = 0
        & $Command @Arguments
        $code = $LASTEXITCODE
    }
    catch {
        Write-Host "FAILED: $Name ($($_.Exception.Message))" -ForegroundColor Red
        exit 1
    }
    finally {
        Pop-Location
    }
    if ($code -ne 0) {
        Write-Host "FAILED: $Name (exit code $code)" -ForegroundColor Red
        exit $code
    }
}

Invoke-Step 'cargo fmt --check' $repoRoot 'cargo' @('fmt', '--all', '--', '--check')
Invoke-Step 'cargo clippy' $repoRoot 'cargo' @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings')
Invoke-Step 'cargo test' $repoRoot 'cargo' @('test', '--workspace')

if (-not (Test-Path (Join-Path $desktop 'node_modules'))) {
    Invoke-Step 'npm ci' $desktop 'npm' @('ci')
}
Invoke-Step 'npm run typecheck' $desktop 'npm' @('run', 'typecheck')
Invoke-Step 'npm run lint' $desktop 'npm' @('run', 'lint')
Invoke-Step 'npm test' $desktop 'npm' @('test')

Write-Host ""
Write-Host "All checks passed." -ForegroundColor Green
exit 0
