param(
    [string]$OutputDir = "",
    [switch]$AllowDirty,
    [switch]$SkipPythonTests,
    [switch]$SkipWebBuild,
    [switch]$SkipPackage,
    [switch]$PackageAllowDirty
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
if (-not $OutputDir) {
    $OutputDir = Join-Path $repoRoot "artifacts\packages"
}

function New-Step {
    param(
        [string]$Name,
        [string]$Status,
        [string]$Summary,
        [object]$Metadata = $null
    )
    $row = [ordered]@{
        name = $Name
        status = $Status
        summary = $Summary
    }
    if ($null -ne $Metadata) {
        $row.metadata = $Metadata
    }
    return $row
}

function Invoke-ReleaseStep {
    param(
        [string]$Name,
        [scriptblock]$Body
    )
    Write-Host "[*] $Name"
    try {
        $result = & $Body
        if ($null -eq $result) {
            $result = @{}
        }
        Write-Host "[+] $Name"
        return New-Step -Name $Name -Status "ok" -Summary "completed" -Metadata $result
    }
    catch {
        Write-Host "[!] $Name failed: $($_.Exception.Message)"
        return New-Step -Name $Name -Status "blocked" -Summary $_.Exception.Message
    }
}

function Assert-LastExitCode {
    param([string]$Message)
    if ($LASTEXITCODE -ne 0) {
        throw "$Message exited with code $LASTEXITCODE"
    }
}

function Get-GitValue {
    param([string[]]$GitArgs)
    # `$Args` is a PowerShell automatic variable and can shadow the splatted
    # argument array, causing `git` to run without its subcommand. Keep the
    # release report's branch/commit identity explicit and testable.
    return (& git @GitArgs).Trim()
}

function Test-ZipEntryJson {
    param(
        [string]$Archive,
        [string]$EntryName
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $entry = $zip.GetEntry($EntryName)
        if (-not $entry) {
            throw "zip entry missing: $EntryName"
        }
        $stream = $entry.Open()
        try {
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            try {
                return ($reader.ReadToEnd() | ConvertFrom-Json)
            }
            finally {
                $reader.Dispose()
            }
        }
        finally {
            if ($null -ne $stream) {
                $stream.Dispose()
            }
        }
    }
    finally {
        $zip.Dispose()
    }
}

$startedAt = (Get-Date).ToUniversalTime()
$steps = New-Object System.Collections.Generic.List[object]
$packageInfo = $null

Push-Location $repoRoot
try {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    $branch = Get-GitValue @("rev-parse", "--abbrev-ref", "HEAD")
    $commit = Get-GitValue @("rev-parse", "HEAD")
    $dirtyLines = @(git status --porcelain)
    $dirty = $dirtyLines.Count -gt 0
    if ($dirty -and -not $AllowDirty) {
        throw "Working tree is dirty. Commit/stash changes first, or rerun with -AllowDirty for a development preflight."
    }

    $steps.Add((New-Step -Name "git source snapshot" -Status "ok" -Summary "branch and commit resolved" -Metadata ([ordered]@{
        branch = $branch
        commit = $commit
        dirty = $dirty
        dirty_entries = $dirtyLines.Count
        package_mode = "git archive HEAD; uncommitted files are excluded"
    })))

    $steps.Add((Invoke-ReleaseStep -Name "python compileall" -Body {
        & python -m compileall -q agent services packages tests
        Assert-LastExitCode "python compileall"
        return @{ paths = @("agent", "services", "packages", "tests") }
    }))

    if ($SkipPythonTests) {
        $steps.Add((New-Step -Name "python release-focused tests" -Status "skipped" -Summary "skipped by -SkipPythonTests"))
    }
    else {
        $steps.Add((Invoke-ReleaseStep -Name "python release-focused tests" -Body {
            $pytestTargets = @(
                "tests/unit/test_deploy_assets.py",
                "tests/unit/test_runtime_v3_kernel.py",
                "tests/unit/test_runtime_v3_api.py",
                "tests/unit/test_runtime_v3_acceptance_report.py",
                "tests/unit/test_release_regression_gate.py",
                "tests/unit/test_runtime_v3_plan_contract.py",
                "tests/unit/test_runtime_v3_lifecycle.py",
                "tests/unit/test_knowledge_service_registry.py",
                "tests/unit/test_skill_catalog_snapshot.py",
                "tests/unit/test_runtime_v3_skill_registry_adapter.py",
                "tests/unit/test_web_intel_service.py"
            )
            & python -m pytest --basetemp .tmp\pytest-runtime-v3-release -q @pytestTargets
            Assert-LastExitCode "pytest release-focused tests"
            return @{ targets = $pytestTargets }
        }))
    }

    if ($SkipWebBuild) {
        $steps.Add((New-Step -Name "web typecheck and build" -Status "skipped" -Summary "skipped by -SkipWebBuild"))
    }
    else {
        $steps.Add((Invoke-ReleaseStep -Name "web typecheck and build" -Body {
            & npm.cmd --prefix apps/web run typecheck
            Assert-LastExitCode "npm typecheck"
            & npm.cmd --prefix apps/web run build
            Assert-LastExitCode "npm build"
            return @{ app = "apps/web" }
        }))
    }

    if ($SkipPackage) {
        $steps.Add((New-Step -Name "kali package dry-run" -Status "skipped" -Summary "skipped by -SkipPackage"))
    }
    else {
        $steps.Add((Invoke-ReleaseStep -Name "kali package dry-run" -Body {
            $packageScript = Join-Path $repoRoot "deploy\scripts\host\package-runtime-v3-for-kali.ps1"
            $args = @("-ExecutionPolicy", "Bypass", "-File", $packageScript, "-OutputDir", $OutputDir)
            if ($PackageAllowDirty -or $AllowDirty) {
                $args += "-AllowDirty"
            }
            & powershell @args
            Assert-LastExitCode "package-runtime-v3-for-kali.ps1"

            $archives = @(Get-ChildItem -LiteralPath $OutputDir -Filter "netsec-agent-runtime-v3-*.zip" | Sort-Object LastWriteTimeUtc -Descending)
            if ($archives.Count -eq 0) {
                throw "package script completed but no netsec-agent-runtime-v3 zip was found in $OutputDir"
            }
            $archive = $archives[0]
            $manifest = Test-ZipEntryJson -Archive $archive.FullName -EntryName "NETSEC_PACKAGE_MANIFEST.json"
            $sbom = Test-ZipEntryJson -Archive $archive.FullName -EntryName "NETSEC_SBOM.cdx.json"
            if ($manifest.schema_version -ne "netsec.kali_package_manifest/1") {
                throw "unexpected package manifest schema: $($manifest.schema_version)"
            }
            if ($sbom.bomFormat -ne "CycloneDX") {
                throw "unexpected SBOM bomFormat: $($sbom.bomFormat)"
            }
            $shaSidecar = "$($archive.FullName).sha256"
            if (-not (Test-Path -LiteralPath $shaSidecar)) {
                throw "SHA256 sidecar missing: $shaSidecar"
            }
            $script:packageInfo = [ordered]@{
                archive = $archive.FullName
                manifest = "$($archive.FullName).manifest.json"
                sbom = "$($archive.FullName).sbom.cdx.json"
                sha256 = $shaSidecar
                embedded_commit = $manifest.source.commit
                required_paths = @($manifest.required_paths).Count
                sbom_components = @($sbom.components).Count
            }
            return $script:packageInfo
        }))
    }

    $blocked = @($steps | Where-Object { $_.status -eq "blocked" })
    $status = if ($blocked.Count -gt 0) { "blocked" } else { "ok" }
    $finishedAt = (Get-Date).ToUniversalTime()
    $report = [ordered]@{
        schema_version = "netsec.runtime_v3_kali_release_preflight/1"
        status = $status
        generated_at = $finishedAt.ToString("o")
        duration_seconds = [math]::Round(($finishedAt - $startedAt).TotalSeconds, 3)
        source = [ordered]@{
            branch = $branch
            commit = $commit
            dirty = $dirty
            dirty_entries = $dirtyLines.Count
        }
        package = $packageInfo
        steps = $steps
        next_kali_commands = @(
            "unzip <package>.zip -d netsec-agent-runtime-v3",
            "cd netsec-agent-runtime-v3",
            "bash deploy/scripts/kali/verify-package.sh --strict-clean",
            "bash deploy/scripts/kali/bootstrap-kali-product.sh",
            "bash deploy/scripts/kali/check-tooling.sh --json",
            "python -m netsec_control_plane --host 127.0.0.1 --port 8000"
        )
        operator_notes = @(
            "Use -AllowDirty only for local development preflight; final migration packages should be clean HEAD packages.",
            "The package script uses git archive HEAD, so uncommitted changes are never included unless committed first.",
            "The Kali verify and tooling checks are read-only and should run before enabling real LLM or tool execution."
        )
    }

    $reportPath = Join-Path $OutputDir "NETSEC_RUNTIME_V3_WINDOWS_TO_KALI_PREFLIGHT.json"
    $handoffPath = Join-Path $OutputDir "NETSEC_RUNTIME_V3_KALI_HANDOFF.md"
    $report | ConvertTo-Json -Depth 12 | Set-Content -Path $reportPath -Encoding UTF8

    $packageLine = if ($packageInfo) { "- Package: $($packageInfo.archive)" } else { "- Package: skipped" }
    $handoff = @(
        "# NetSec Agent Runtime V3 Kali handoff",
        "",
        "- Status: $status",
        "- Branch: $branch",
        "- Commit: $commit",
        $packageLine,
        "- Preflight JSON: $reportPath",
        "",
        "## Kali first-run order",
        "",
        "```bash",
        "unzip <package>.zip -d netsec-agent-runtime-v3",
        "cd netsec-agent-runtime-v3",
        "bash deploy/scripts/kali/verify-package.sh --strict-clean",
        "bash deploy/scripts/kali/bootstrap-kali-product.sh",
        "bash deploy/scripts/kali/check-tooling.sh --json",
        "python -m netsec_control_plane --host 127.0.0.1 --port 8000",
        "```",
        "",
        "## Notes",
        "",
        "- Configure provider keys, MCP connectors and Knowledge services through Web Settings before real LLM runs.",
        "- Start with dry-run / recorded replay workers, then enable real LLM, then enable real Tool Runtime execution.",
        "- Keep scope locked to user-approved targets during Kali validation."
    )
    $handoff -join "`n" | Set-Content -Path $handoffPath -Encoding UTF8

    Write-Host "[*] Wrote preflight report: $reportPath"
    Write-Host "[*] Wrote Kali handoff: $handoffPath"
    if ($status -ne "ok") {
        throw "Windows-to-Kali release preflight blocked; inspect $reportPath"
    }
}
finally {
    Pop-Location
}
