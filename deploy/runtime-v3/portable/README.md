# NetSec Runtime V3 Portable Bundle

This archive contains the headless Runtime V3 contracts, Agent kernel,
capability/provider runtime and CLI. It intentionally excludes the Web UI,
control-plane service, PostgreSQL requirement, full Kali image, development
skills library and repository artifacts.

## Run

```sh
./entrypoint.sh run --task challenge.yaml
```

The portable CLI can also create and inspect a self-contained durable home:

```sh
./entrypoint.sh init --home /var/lib/netsec
./entrypoint.sh doctor --home /var/lib/netsec --probe
./entrypoint.sh env add local local-dev --home /var/lib/netsec
./entrypoint.sh env check local-dev --home /var/lib/netsec
```

The portable archive intentionally excludes the control plane. `serve`,
`worker` and MCP connector management remain available in the full
control-plane distribution and report an actionable install message here.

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

For a hosted competition, the challenge manifest can use the built-in
OpenAI-compatible provider without adding a Python plugin:

```yaml
provider:
  type: openai_compatible
  base_url: "https://model-endpoint.example/v1"
  api_path: "/chat/completions"
  model: "your-model"
  api_key_env: "MODEL_API_KEY"
  auto_approve: true
```

The API key is read from the process environment and is never written into the
run database or result files.

`PORTABLE_MANIFEST.json` records the exact file hashes, dependencies, exclusions
and expected runtime modes. The build is deterministic; rebuilding identical
sources produces byte-identical archives.
