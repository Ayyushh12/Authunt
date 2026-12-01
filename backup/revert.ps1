[CmdletBinding()]
param(
    [ValidateSet('status', 'files', 'all')]
    [string]$Mode = 'status',

    # Required for -Mode all because it discards the working tree.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$backupDir = $PSScriptRoot
$repoRoot = Split-Path -Parent $backupDir
$snapshotDir = Join-Path $backupDir 'pre-403-login-improvements'
$baseline = 'a6d7539'
$baselineTag = 'baseline-pre-403-login-improvements'

Set-Location $repoRoot

if (-not (Test-Path (Join-Path $repoRoot '.git'))) {
    throw "This script must live inside the Authunt git repository."
}

# live path -> snapshot file name
$fileMap = [ordered]@{
    'server/src/functions/bypass-403.ts'        = 'server__src__functions__bypass-403.ts'
    'server/src/functions/login-intruder.ts'    = 'server__src__functions__login-intruder.ts'
    'src/components/scan/BypassPanel.tsx'       = 'src__components__scan__BypassPanel.tsx'
    'src/components/scan/IntruderPanel.tsx'     = 'src__components__scan__IntruderPanel.tsx'
    'src/lib/api.ts'                            = 'src__lib__api.ts'
    'api/bypass-403.ts'                         = 'api__bypass-403.ts'
    'api/login-intruder.ts'                     = 'api__login-intruder.ts'
    'api/advanced-engine.ts'                    = 'api__advanced-engine.ts'
    'server/src/index.ts'                       = 'server__src__index.ts'
}

switch ($Mode) {
    'status' {
        Write-Host '== Repository ==' -ForegroundColor Cyan
        git status --short
        Write-Host ''
        Write-Host '== HEAD ==' -ForegroundColor Cyan
        git log --oneline -3
        Write-Host ''
        Write-Host '== Tags ==' -ForegroundColor Cyan
        git tag --list
        Write-Host ''
        Write-Host "Baseline: $baseline (tag: $baselineTag)" -ForegroundColor Yellow
        Write-Host ''
        Write-Host '== Snapshot files ==' -ForegroundColor Cyan
        foreach ($pair in $fileMap.GetEnumerator()) {
            $snap = Join-Path $snapshotDir $pair.Value
            $state = if (Test-Path $snap) { 'OK' } else { 'MISSING' }
            "{0,-8} {1}" -f $state, $pair.Value
        }
        exit 0
    }

    'files' {
        Write-Host "Restoring $($fileMap.Count) files from snapshot..." -ForegroundColor Yellow
        $restored = 0
        foreach ($pair in $fileMap.GetEnumerator()) {
            $source = Join-Path $snapshotDir $pair.Value
            $target = Join-Path $repoRoot $pair.Key
            if (-not (Test-Path $source)) {
                Write-Warning "Snapshot missing, skipping: $source"
                continue
            }
            $targetDir = Split-Path -Parent $target
            if (-not (Test-Path $targetDir)) {
                New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            }
            Copy-Item -LiteralPath $source -Destination $target -Force
            Write-Host "  restored $($pair.Key)" -ForegroundColor Green
            $restored++
        }
        Write-Host "Done. Restored $restored file(s)." -ForegroundColor Green
        Write-Host 'Run `npm run build` to verify.' -ForegroundColor Cyan
        exit 0
    }

    'all' {
        if (-not $Force) {
            throw "Mode 'all' runs `git reset --hard $baseline` and discards the working tree. Re-run with -Force if that is intended."
        }
        Write-Host "Hard resetting to $baseline ..." -ForegroundColor Red
        git reset --hard $baseline
        Write-Host 'Repository restored to the baseline commit.' -ForegroundColor Green
        exit 0
    }
}
