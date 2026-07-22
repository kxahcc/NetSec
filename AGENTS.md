# Repository Guidelines

## Project Mission

This repository supports a controlled local research project: validate how a normal IP-network target behaves under an LLM-guided automated penetration-testing workflow, then compare that with CoLoR, where discovery may stop at scanning.

Current focus is the ordinary IP-network control group. Work must stay inside the user's owned, authorized, isolated VM lab.

## Key Documents

- `项目需求与设计文档.md`: project SDD and source of truth.
- `docs/v2/NetSec Agent V2系统需求与设计.md`: V2 SDD and source of truth for the `codex/v2-development` branch.
- `docs/v2/实施计划.md`: V2 implementation ledger with work packages, dependencies, acceptance criteria, status, evidence, blockers, and decisions.
- `docs/v2/实现状态.md`: living V2 status dashboard; update it after every material V2 change.
- `docs/v2/需求与决策日志.md`: V2 requirement IDs, user decisions, and architecture decisions.
- `docs/v2/验收矩阵.md`: V2 release acceptance matrix.
- `docs/v2/威胁模型.md`: V2 repository/product threat model.
- `docs/LLM-first Agent架构与重构计划.md`: near-term harness/loop refactor plan.
- `docs/Agent实现总览与同步说明.md`: living sync for implementation status, session/checkpoint state, tests, and pending items.
- `docs/Agent接口形态设计.md`: DeepSeek function-calling first, later MCP/skills.
- `docs/Agent工具面与动态编排设计.md`: tool registry, parsers, policy, and dynamic orchestration.
- `docs/Agent CLI与用户交互设计.md`: CLI/TUI direction, run management, model switching, and gates.
- `docs/Agent目标来源与授权范围设计.md`: target sources, bounded discovery, and selection rules.
- `lab/README.md` and `lab/target-manifest.yaml`: V1 lab fixture and target inventory; `lab/current-lab-state.md` is a legacy snapshot for historical reference only.
- `configs/lab.example.yaml` and `configs/tools.example.yaml`: runtime and tool registry templates.

## Working Rules

- Update the SDD first when scope changes, then update the dependent design docs and templates.
- For V2 work, update `docs/v2/NetSec Agent V2系统需求与设计.md` first, then sync `docs/v2/实施计划.md`, `docs/v2/实现状态.md`, `docs/v2/需求与决策日志.md`, `docs/v2/验收矩阵.md`, interface contracts, tests, and code.
- V2 is a first-party NetSec product. PentAGI, Strix, and PentestAgent are references and selective code sources only; do not import an entire upstream project or rebrand it as the product.
- Any copied or adapted upstream file must be recorded in `THIRD_PARTY_NOTICES.md` and `docs/v2/upstream-manifest.md` with repo, commit, license, source path, destination path, reason, and local changes.
- Do not simplify V2 into a toy demo. Preserve the two-stage workflow: Web Asset Intelligence Agent first, user scope/asset/quota confirmation, then isolated Host Pentest Agent runs using V1 capabilities.
- Preserve V1 and `present` behavior. `present` must keep using the frozen legacy runtime unless the user explicitly approves a compatibility-breaking change.
- The runtime is LLM-first: the model chooses tools and parameters each round, but PolicyEngine, ScopeGuard, and Executor decide what actually runs.
- The current code now uses a provider factory with `DeepSeekProvider` and `OllamaProvider`; CLI overrides can switch provider/model/base URL/API path/auth env without changing the harness.
- Session persistence is a first-class layer: keep `EvidenceStore` for evidence and `SessionStore` for transcript, snapshots, metadata hashes, checkpoints, and resume state.
- Preserve the broad controlled tool registry. Add tools when they improve evidence quality or attack-chain coverage.
- Keep RCE, crash/impact, credential, and exploit actions gated by mode and human confirmation.
- V2 Web Asset Intelligence Agent must not run RCE, destructive tests, host control, persistence, credential exfiltration, or impact actions. High-risk exploitation remains in the Host Pentest Agent and behind existing human gates.
- Candidate assets discovered from root domains, CIDRs, or ASNs must stay `candidate` until approved by a user against a `ScopePolicySnapshot`.
- Agent-to-Agent exchange must use versioned handoff schemas and evidence references, not unlimited raw conversation context.
- Track tests only as source and sanitized fixtures. Keep `ref/`, `artifacts/`, database volumes, model caches, runtime evidence, logs, and secrets out of git.

## Development Commands

- `python3 -m venv .venv && source .venv/bin/activate`: create the Kali venv.
- `python -m pip install -r requirements.txt`: install repo dependencies.
- `python -m pytest`: run tests.
- `python -m agent list-tools`: inspect registered tool capabilities.
- `python -m agent run --target 192.168.78.130 --max-steps 3`: run a controlled target job.
- `python -m agent run --authorized-scope 192.168.78.0/24 --interactive-target`: run bounded discovery and prompt for target choice.
- `python -m agent run --target 192.168.78.130 --provider ollama --model DeepHat-V1-7B`: override the active provider in the CLI.
- `python -m agent runs list`: inspect prior runs.
- `python -m agent runs session <run_id>`: inspect persisted session state.
- `python -m agent runs checkpoints <run_id>`: list resume checkpoints.
- `python -m agent runs resume <run_id> --max-steps 3`: resume an interrupted run from checkpoint.
- `python -m agent doctor --json`: inspect local tools and provider config without scanning.

## Change Management

- Keep docs, configs, and tests synchronized with code changes.
- If a missing tool, permission issue, or version mismatch appears, record it in `docs/Kali环境问题修复清单.md` with impact, fix, and verification commands.
- Avoid reverting user changes that are unrelated to the current task.
