param(
    [string]$OutputDir = "",
    [switch]$AllowDirty
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
Push-Location $repoRoot
try {
    $dirty = git status --porcelain
    if ($dirty -and -not $AllowDirty) {
        throw "Working tree is not clean. Commit or stash changes first, or rerun with -AllowDirty."
    }

    $branch = (git rev-parse --abbrev-ref HEAD).Trim()
    $commit = (git rev-parse --short HEAD).Trim()
    if (-not $OutputDir) {
        $OutputDir = Join-Path $repoRoot "artifacts\packages"
    }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    $safeBranch = $branch -replace '[^A-Za-z0-9._-]', '-'
    $archive = Join-Path $OutputDir "netsec-agent-v2-$safeBranch-$commit.zip"
    git archive --format zip --output $archive HEAD

    Write-Host "Created package: $archive"
    Write-Host "Copy it to Kali, then run: unzip $(Split-Path -Leaf $archive) -d netsec-agent-v2"
}
finally {
    Pop-Location
}
