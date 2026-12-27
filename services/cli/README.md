# Runtime V3 CLI

`netsec_runtime_v3_cli` provides the headless, competition and portable command
line runner for Runtime V3 challenges and benchmark tasks.

It also provides the cross-platform installation and environment commands:
`netsec init`, `doctor`, `env`, `serve` and `worker`. See
[`docs/tutorials/first-local-run.md`](../../docs/tutorials/first-local-run.md) and
[`docs/reference/cli.md`](../../docs/reference/cli.md).

It loads `agent/kernel`, `agent/harness`, `agent/runtime` and capability packs
through their public package interfaces and packages them for portable use via
`deploy/runtime-v3/build_portable_bundle.py`.

Repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
