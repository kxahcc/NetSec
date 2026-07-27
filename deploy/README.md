# NetSec V2 Deploy

This directory will hold local deployment assets:

| Area | Planned content |
| --- | --- |
| Compose | Control plane, PostgreSQL/pgvector, Web Asset Agent, Host Agent adapter, optional observability |
| Migrations | Versioned database migrations for assets, events, evidence refs, knowledge, skills, approvals, and runs |
| Launcher | Local launcher that binds to `127.0.0.1` by default and injects secrets from system Keyring |
| Security | Authentication defaults, non-loopback guard, secret redaction, SBOM and dependency scanning hooks |

Generated database volumes, model caches, runtime evidence, logs, and secrets are ignored by git.

Current alpha deployment path:

| File | Purpose |
| --- | --- |
| `deploy/scripts/host/package-v2-for-kali.ps1` | Create a tracked-source zip for transfer to Kali VM, embedding `NETSEC_PACKAGE_MANIFEST.json` / `NETSEC_SBOM.cdx.json` and emitting `.manifest.json` / `.sbom.cdx.json` / `.sha256` sidecars |
| `deploy/scripts/host/prepare-v2-kali-release.ps1` | Windows-side release gate: compile, focused regression, Web typecheck/build, package dry-run, embedded manifest/SBOM check, and a Kali handoff note |
| `deploy/scripts/host/generate_v2_sbom.py` | Generate a CycloneDX-style SBOM from Python requirements, Web package-lock, NOTICE, and upstream manifest metadata |
| `deploy/scripts/kali/verify-v2-package.sh` | Read-only package verification after unzip: checks manifest schema, required paths, generated-path hygiene, and shell entrypoint syntax |
| `deploy/scripts/kali/check-tooling.sh` | Read-only Kali native Tool Runtime preflight with text or JSON output, grouped by Agent stage and tool capability |
| `deploy/scripts/kali/bootstrap-v2-control-plane.sh` | Create venv, install dependencies, run V2 focused tests, and print startup command |
| `deploy/systemd/netsec-v2-worker-pool@.service` | User-level systemd template for safe Worker Pool runner processes |
| `deploy/scripts/kali/install-worker-pool-user-service.sh` | Install the worker-pool user service and per-engagement environment file on Kali |
| `deploy/scripts/kali/run-worker-pool-service.sh` | Wrapper used by systemd to run the heartbeat-enabled safe runner |
| `deploy/scripts/kali/check-worker-pool-service.sh` | Read-only preflight for service assets, control-plane reachability, policy, runner heartbeat, and user systemd status |
| `docs/v2/Kali部署与人工验证指南.md` | Operator-facing deployment and manual validation guide |

The alpha control plane can run with the default in-memory store or a SQLAlchemy database URL, for example
`sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3` for local restart-recovery validation. PostgreSQL/pgvector
compose wiring remains a later V2 work package.

Before transferring to Kali, prefer the aggregate Windows gate:

```powershell
powershell -ExecutionPolicy Bypass -File .\deploy\scripts\host\prepare-v2-kali-release.ps1
```

This writes `NETSEC_V2_WINDOWS_TO_KALI_PREFLIGHT.json` and `NETSEC_V2_KALI_HANDOFF.md` beside the package in `artifacts/packages/`. Use `-AllowDirty -PackageAllowDirty` only for a local development rehearsal; final migration packages should be clean HEAD archives.

Runtime integration settings are read from `configs/runtime.defaults.yaml` by default, or from a copied local file passed
with `python -m netsec_control_plane --runtime-config <path>`. Use that config (plus ignored local secret files or
environment variables) for Metasploit RPC, model, OSINT, and future integration defaults instead of repeated manual
`export` commands.
