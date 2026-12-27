# Runtime V3 Portable Packaging

Status: implemented.  
Authority: `docs/design/runtime-v3-authoritative-design.md`, Phase 3 blueprint P3.6 and this document.

## Artifact

`deploy/runtime-v3/build_portable_bundle.py` builds:

```text
netsec-runtime-v3-portable.tar.gz
  python/
    netsec_runtime_v3_contracts/
    agent/{kernel,harness,runtime,providers,tools,verification}/
    netsec_runtime_v3_cli/
  configs/runtime-v3/{environment-profiles,domain-agents,presets}.yaml
  entrypoint.sh
  Dockerfile
  README.md
  PORTABLE_MANIFEST.json
```

The archive excludes Web UI, control-plane service, PostgreSQL runtime, full Kali,
the Skills library and repository artifacts.

## Manifest

`PORTABLE_MANIFEST.json` records:

- schema/bundle version;
- Python requirement;
- direct dependencies pinned to `pydantic==2.12.4` and `PyYAML==6.0.3`;
- entrypoint;
- supported runtime modes;
- exclusions;
- size budget;
- size and SHA-256 for every archived source file.

The manifest itself is covered by the archive SHA returned by the build CLI.

## Determinism

Sources are sorted, tar metadata is normalized (uid/gid 0, empty owner names,
mtime 0), and gzip uses mtime 0 with fixed compression. Two independent builds
from identical sources are byte-identical.

The current compressed bundle must remain below 8 MiB.

## Runtime modes

- SQLite plus filesystem artifacts/workspace;
- Python-only calculation, HTTP and script tasks;
- native/container providers if the containing image adds those binaries;
- platform API providers;
- remote MCP tools supplied as capability/provider data;
- QuickJS-style execution where the platform supplies the runtime.
- built-in OpenAI-compatible model provider selected by challenge data, with
  API keys sourced from environment variables and no plugin required.

Missing tools remain typed capability observations. No Kali path is installed or
assumed by the portable core.

The portable model path uses the same Kernel, ToolRuntime, event store, artifact
store, domain profiles and append-only action/observation transcript as the full
control plane. It is not a scripted-only smoke runtime. A plugin provider remains
available for platform-specific transports.

For the full Web/API product, challenge files are staged as package directories
under `runtime.packages.directory`. A run declares only `task_package`; the
platform validates the resolved directory remains directly under the package
root and copies it into the run-specific workspace.

## Verification

The package gate extracts the archive into a clean directory and runs:

1. the `netsec run --task challenge.yaml` CLI with SQLite/artifacts;
2. import-path checks proving CLI and runtime load from the bundle;
3. a platform-sandbox/remote-MCP capability execution;
4. archive hash equality across two builds;
5. manifest/file hash and exclusion checks.
