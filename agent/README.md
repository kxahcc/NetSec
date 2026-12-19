# Agent Runtime V3

`agent/` is the home of the Runtime V3 core/harness.

- `runtime/` is the single Runtime V3 implementation: kernel/action contract,
  event store, context and compaction, memory, delegation, agent instances,
  tool runtime, capability packs, evidence, outcomes, reporting and viewmodel,
  execution providers and Declarative adapters.
- `llm/` is the shared LLM provider abstraction and LiteLLM/OpenAI-compatible
  adapter layer.
- `core/`, `integrations/`, `storage/` and `reports/` contain shared legacy
  compatibility helpers still needed by V2 control-plane bridges. New Runtime
  V3 behavior must not be added there; it belongs in `agent/runtime/`.

Canonical repository rules: [docs/design/repository-architecture.md](../docs/design/repository-architecture.md).
