# NetSec Agent repository instructions

This file is the first stop for AI contributors working in this repository.

## Operating posture

- Work on branch `codex/v2-development` unless the user explicitly asks for another branch.
- Treat `docs/v2/NetSec Agent V2系统需求与设计.md` as the V2 source of truth.
- Track progress in `docs/v2/实施计划.md` and `docs/v2/实现状态.md` after material V2 changes, not after every tiny edit.
- Register new user requirements in `docs/v2/需求与决策日志.md` before changing architecture or implementation scope.
- Keep V2 a first-party NetSec product. PentAGI, Strix, and PentestAgent are references/selective sources, not the product shell.
- Treat LangGraph/LangChain integration as the mandatory V2 Agent framework direction. Do not expand hand-written agent orchestration, RAG glue, memory glue, prompt templating, tool orchestration, or complex state routing when the work belongs in `netsec_agent_framework` adapters.
- Framework migration must be capability-preserving and capability-expanding: long-running iterative agents, global state, checkpoint/resume/fork, Human-in-the-Loop, Knowledge, Skills, context compression, Tool Runtime and reporting all remain required.

## Product invariants

- V2 default flow is Web/ASM entry first, user-approved scope/assets/quotas second, Host Pentest handoff third.
- Candidate assets must not become active scan or Host Pentest targets until approved against a `ScopePolicySnapshot`.
- Web Asset Intelligence Agent performs discovery, Web/API attack-surface assessment, and non-destructive validation only.
- Host Pentest Agent handles deeper host/service validation, PoC/Metasploit, Command Primitive, L4/L5, and high-risk gates.
- Host Pentest is Stage 2 of the unified V2 system. V1 runtime code may be refactored toward the mature framework path; only `present` legacy output semantics are frozen.
- Agent-to-Agent exchange uses versioned contracts and evidence references, never unbounded raw chat context.
- Evidence standards remain strict: banner, attempted execution, lookup, callback, readback, session, Command Primitive, L4, and L5 are distinct.

## Repository boundaries

- `configs/` contains target-agnostic templates and integration defaults. Real scope, secrets, and target inventories belong in local copied configs, Web runtime state, ignored secret files, or Knowledge/Evidence records.
- `deploy/` owns deployment assets and helper scripts. Use `deploy/scripts/host/` for Windows packaging helpers and `deploy/scripts/kali/` for Kali bootstrap/check scripts.
- `knowledge/` contains reviewed built-in seed knowledge only. Runtime imports, network pages, embeddings, and indexes belong in PostgreSQL/pgvector or ignored runtime storage.
- `skills/` contains approved built-in Skills only. Generated drafts stay in ignored runtime storage until reviewed and published.
- `runtime/`, `artifacts/`, `ref/`, caches, logs, DB files, model caches, `.egg-info`, and secrets stay out of git.

## Implementation expectations

- Prefer mature agent patterns: structured state, scoped tool exposure, Knowledge/Skill retrieval with citations, failure attribution, bounded worker output, and auditable human gates.
- Do not simplify V2 into a toy harness. If a feature needs staged implementation, land a real contract/service boundary first and keep the plan/status explicit.
- Keep Metasploit, model provider, OSINT, and other integration settings config-driven so operators do not need repeated manual `export` steps.
- Use focused tests after meaningful implementation batches. Avoid noisy unrelated test churn.

