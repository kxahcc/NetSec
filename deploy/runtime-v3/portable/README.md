# NetSec Runtime V3 Portable Bundle

This archive contains the headless Runtime V3 contracts, Agent kernel,
capability/provider runtime and CLI. It intentionally excludes the Web UI,
control-plane service, PostgreSQL requirement, full Kali image, development
skills library and repository artifacts.

## Run

```sh
./entrypoint.sh run --task challenge.yaml
```

The archive also contains a minimal `Dockerfile`:

```sh
docker build -t netsec-runtime-v3 .
docker run --rm -v "$PWD:/work" netsec-runtime-v3 run --task challenge.yaml
```

Runtime state is SQLite plus filesystem artifacts/workspace paths declared by
the challenge. The acceptance environment pins Python 3.13,
`pydantic==2.12.4` and `PyYAML==6.0.3`.

## Supported environment modes

- local/container process providers when those binaries exist in the image;
- platform API and QuickJS-style provider adapters supplied by the host;
- remote MCP tools supplied as challenge/provider data;
- pure Python/QuickJS tasks without Kali-only binaries.

Missing tools are capability observations, not import/startup failures.

`PORTABLE_MANIFEST.json` records the exact file hashes, dependencies, exclusions
and expected runtime modes. The build is deterministic; rebuilding identical
sources produces byte-identical archives.
