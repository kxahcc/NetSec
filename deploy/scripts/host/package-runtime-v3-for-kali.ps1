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
    $commitFull = (git rev-parse HEAD).Trim()
    if (-not $OutputDir) {
        $OutputDir = Join-Path $repoRoot "artifacts\packages"
    }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    $safeBranch = $branch -replace '[^A-Za-z0-9._-]', '-'
    $archive = Join-Path $OutputDir "netsec-agent-runtime-v3-$safeBranch-$commit.zip"
    git archive --format zip --output $archive HEAD

    $webDist = Join-Path $repoRoot "apps\web\dist"
    if (-not (Test-Path (Join-Path $webDist "index.html"))) {
        throw "Web build artifacts are missing. Run 'npm --prefix apps/web run build' before packaging."
    }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $webZip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        Get-ChildItem -LiteralPath $webDist -File -Recurse | ForEach-Object {
            $relative = $_.FullName.Substring($webDist.Length + 1).Replace('\', '/')
            $entryName = "apps/web/dist/$relative"
            $existing = $webZip.GetEntry($entryName)
            if ($existing) { $existing.Delete() }
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $webZip,
                $_.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
    finally {
        $webZip.Dispose()
    }

    # Discover localized documentation names from the filesystem. Windows
    # PowerShell 5 reads BOM-less scripts in the active ANSI code page, so
    # embedding CJK filenames literally corrupted the package manifest on a
    # Chinese host. ASCII prefix discovery keeps the manifest byte-accurate.
    $requiredDocPaths = @(
        Get-ChildItem -LiteralPath (Join-Path $repoRoot "docs") -File -Recurse |
            Where-Object {
                $_.Name -like "Kali*.md"
            } |
            Sort-Object Name |
            ForEach-Object {
                $_.FullName.Substring($repoRoot.Length + 1) -replace '\\', '/'
            }
    )

    $requiredPaths = @(
        "README.md",
        "pyproject.toml",
        "requirements.txt",
        "configs/runtime-v3/control-plane.yaml",
        "configs/runtime-v3/defaults.yaml",
        "configs/runtime-v3/environment-profiles.yaml",
        "configs/runtime-v3/presets.yaml",
        "configs/runtime-v3/domain-agents.yaml",
        "configs/runtime-v3/adapters.yaml",
        "configs/shared/model-pricing.json",
        "configs/shared/provider-probes.yaml",
        "configs/shared/tool-registry.yaml",
        "apps/web/dist/index.html",
        "deploy/README.md",
        "deploy/scripts/host/generate_sbom.py",
        "deploy/scripts/host/prepare-runtime-v3-kali-release.ps1",
        "deploy/scripts/kali/bootstrap-control-plane.sh",
        "deploy/scripts/kali/bootstrap-kali-product.sh",
        "deploy/scripts/kali/bootstrap-knowledge-stack.sh",
        "deploy/scripts/kali/bootstrap-mcp-connectors.sh",
        "deploy/scripts/kali/run-mcp-connector.sh",
        "deploy/scripts/kali/import-cyberstrike-knowledge.sh",
        "deploy/scripts/kali/check-tooling.sh",
        "deploy/scripts/kali/verify-package.sh",
        "deploy/compose/knowledge-stack.yaml",
        "apps/web/package.json",
        "apps/web/package-lock.json",
        "services/control_plane/netsec_control_plane/app.py",
        "services/control_plane/netsec_control_plane/model_provider_types.py",
        "services/control_plane/netsec_control_plane/model_provider_catalog.py",
        "services/control_plane/netsec_control_plane/model_provider_store.py",
        "services/control_plane/netsec_control_plane/runtime_v3_project_materials.py",
        "services/control_plane/netsec_control_plane/runtime_v3_archive.py",
        "services/control_plane/netsec_control_plane/runtime_v3_capability_result_dispatch.py",
        "services/control_plane/netsec_control_plane/runtime_v3_capability_results_source.py",
        "services/control_plane/netsec_control_plane/runtime_v3_capability_results_technical.py",
        "services/execution/netsec_execution_service/profiles.py",
        "services/execution/netsec_execution_service/adapters.py",
        "services/web_intel/netsec_web_intel_service/__init__.py",
        "services/web_intel/netsec_web_intel_service/values.py",
        "services/web_intel/netsec_web_intel_service/recon_results.py",
        "services/web_intel/netsec_web_intel_service/web_results.py",
        "agent/kernel/kernel.py",
        "agent/harness/context.py",
        "agent/providers/providers.py",
        "agent/providers/llm/catalog.py",
        "agent/providers/llm/reasoning.py",
        "agent/providers/llm/token_count.py",
        "agent/tools/workspace_git.py",
        "agent/tools/adversarial_live_pack.py",
        "agent/tools/capability_output_files.py",
        "agent/tools/network_tunnel_pack.py",
        "agent/tools/reverse_depth_pack.py",
        "agent/tools/vulnerability_active_pack.py",
        "packages/contracts/netsec_runtime_v3_contracts/models.py",
        "packages/contracts/netsec_runtime_v3_contracts/capability_results.py",
        "knowledge/import-sources/cyberstrike/README.md",
        "knowledge/import-sources/cyberstrike/manifest.json",
        "skills/README.md",
        "skills/TRAILOFBITS_NOTICE.md",
        "skills/TRAILOFBITS_LICENSE",
        "skills/cyberstrike/SOURCE.md",
        "skills/cyberstrike/LICENSE",
        "skills/cyberstrike/index.json"
    )
    $requiredPaths += @($requiredDocPaths)
    $excludedRuntimePaths = @(
        "artifacts/",
        "runtime/",
        "ref/",
        "tests/",
        "netsec_agent.egg-info/",
        ".venv/",
        ".pytest_cache/",
        "apps/web/node_modules/",
        "**/__pycache__/",
        "*.pyc",
        "*.log",
        "*.sqlite",
        "*.db",
        "*.env",
        "*.local.yaml"
    )
    $manifest = [ordered]@{
        schema_version = "netsec.kali_package_manifest/1"
        generated_at = (Get-Date).ToUniversalTime().ToString("o")
        package_name = (Split-Path -Leaf $archive)
        source = [ordered]@{
            branch = $branch
            commit = $commitFull
            commit_short = $commit
            # The package is produced from ``git archive HEAD``. Uncommitted
            # working-tree changes are never inside it, so the package itself is
            # an exact commit snapshot even when the operator's checkout is dirty.
            dirty = $false
            working_tree_dirty = [bool]$dirty
            working_tree_changes_ignored = [bool]$dirty
            dirty_allowed = [bool]$AllowDirty
            archive_mode = "git archive HEAD"
            note = "Package content is exact HEAD; any working-tree changes are excluded and recorded as working_tree_dirty."
        }
        product = [ordered]@{
            name = "NetSec Agent Runtime V3"
            stage = "Windows-to-Kali product validation package"
            branch_policy = "tracked Runtime V3 product source; local ref/docs-archive material is excluded"
        }
        sbom = [ordered]@{
            entry = "NETSEC_SBOM.cdx.json"
            schema = "CycloneDX 1.5"
            generator = "deploy/scripts/host/generate_sbom.py"
            note = "Generated from requirements.txt, apps/web/package-lock.json and tracked Skill source/license metadata."
        }
        required_paths = $requiredPaths
        excluded_runtime_paths = $excludedRuntimePaths
        kali_entrypoints = @(
            "bash deploy/scripts/kali/verify-package.sh",
            "bash deploy/scripts/kali/bootstrap-control-plane.sh",
            "bash deploy/scripts/kali/bootstrap-kali-product.sh",
            "python -m netsec_control_plane --host 127.0.0.1 --port 8000"
        )
        validation_commands = @(
            "powershell -ExecutionPolicy Bypass -File deploy/scripts/host/prepare-runtime-v3-kali-release.ps1",
            "python -m pytest tests/unit/test_runtime_v3_kernel.py --basetemp .tmp/pytest-runtime-v3-kernel",
            "python -m pytest tests/unit/test_runtime_v3_api.py --basetemp .tmp/pytest-runtime-v3-api",
            "npm --prefix apps/web run typecheck"
        )
        frontend = [ordered]@{
            build_path = "apps/web/dist"
            index = "apps/web/dist/index.html"
            prebuilt = $true
        }
        operator_notes = @(
            "Configure model/API/OSINT secrets locally or through the Web UI; do not commit local secret files.",
            "Run package verification immediately after unzip, before bootstrap creates runtime artifacts.",
            "Keep real LLM/tool execution disabled until readiness is clean and the operator has confirmed scope."
        )
    }
    $manifestJson = $manifest | ConvertTo-Json -Depth 8
    $sbomTemp = Join-Path $OutputDir "NETSEC_SBOM.cdx.json.tmp"
    & python (Join-Path $repoRoot "deploy\scripts\host\generate_sbom.py") `
        --repo-root $repoRoot `
        --output $sbomTemp `
        --branch $branch `
        --commit $commitFull
    if ($LASTEXITCODE -ne 0) {
        throw "SBOM generation failed."
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
        $existing = $zip.GetEntry("NETSEC_PACKAGE_MANIFEST.json")
        if ($existing) {
            $existing.Delete()
        }
        $entry = $zip.CreateEntry("NETSEC_PACKAGE_MANIFEST.json", [System.IO.Compression.CompressionLevel]::Optimal)
        $stream = $entry.Open()
        try {
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            $writer = New-Object System.IO.StreamWriter($stream, $utf8NoBom)
            try {
                $writer.Write($manifestJson)
            }
            finally {
                $writer.Dispose()
            }
        }
        finally {
            if ($null -ne $stream) {
                $stream.Dispose()
            }
        }
        $existingSbom = $zip.GetEntry("NETSEC_SBOM.cdx.json")
        if ($existingSbom) {
            $existingSbom.Delete()
        }
        [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip,
            $sbomTemp,
            "NETSEC_SBOM.cdx.json",
            [System.IO.Compression.CompressionLevel]::Optimal
        ) | Out-Null
    }
    finally {
        $zip.Dispose()
    }

    $sha256 = (Get-FileHash -Algorithm SHA256 -Path $archive).Hash.ToLowerInvariant()
    $manifestSidecar = "$archive.manifest.json"
    $shaSidecar = "$archive.sha256"
    $sbomSidecar = "$archive.sbom.cdx.json"
    $sidecar = [ordered]@{
        schema_version = "netsec.kali_package_sidecar/1"
        archive = (Split-Path -Leaf $archive)
        archive_sha256 = $sha256
        manifest_entry = "NETSEC_PACKAGE_MANIFEST.json"
        sbom_entry = "NETSEC_SBOM.cdx.json"
        manifest = $manifest
    }
    # Windows PowerShell 5's UTF8 encoder writes a BOM. Python release gates
    # consume exact sidecars as JSON, so write BOM-less UTF-8 explicitly.
    [System.IO.File]::WriteAllText(
        $manifestSidecar,
        ($sidecar | ConvertTo-Json -Depth 10),
        (New-Object System.Text.UTF8Encoding($false))
    )
    "$sha256  $(Split-Path -Leaf $archive)" | Set-Content -Path $shaSidecar -Encoding ASCII
    Copy-Item -LiteralPath $sbomTemp -Destination $sbomSidecar -Force
    Remove-Item -LiteralPath $sbomTemp -Force

    Write-Host "Created package: $archive"
    Write-Host "Created manifest sidecar: $manifestSidecar"
    Write-Host "Created SBOM sidecar: $sbomSidecar"
    Write-Host "Created SHA256 sidecar: $shaSidecar"
    Write-Host "Copy it to Kali, then run: unzip $(Split-Path -Leaf $archive) -d netsec-agent-runtime-v3"
    Write-Host "After unzip, verify with: bash netsec-agent-runtime-v3/deploy/scripts/kali/verify-package.sh"
}
finally {
    Pop-Location
}
