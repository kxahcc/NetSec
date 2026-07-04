# Repository Guidelines

## Project Mission

This repository supports a controlled local research project: validate how a normal IP-network target behaves under an LLM-guided automated penetration-testing workflow, then compare that with CoLoR, where discovery may stop at scanning.

Current focus is the ordinary IP-network control group. Work must stay inside the user's owned, authorized, isolated VM lab.

## Key Documents

- `项目需求与设计文档.md`: project SDD and source of truth.
- `docs/LLM-first Agent架构与重构计划.md`: near-term harness/loop refactor plan.
- `docs/Agent实现总览与同步说明.md`: living sync for implementation status, session/checkpoint state, tests, and pending items.
- `docs/Agent接口形态设计.md`: DeepSeek function-calling first, later MCP/skills.
- `docs/Agent工具面与动态编排设计.md`: tool registry, parsers, policy, and dynamic orchestration.
- `docs/Agent CLI与用户交互设计.md`: CLI/TUI direction, run management, model switching, and gates.
- `docs/Agent目标来源与授权范围设计.md`: target sources, bounded discovery, and selection rules.
- `lab/current-lab-state.md` and `lab/target-manifest.yaml`: current lab snapshot and target inventory.
- `configs/lab.example.yaml` and `configs/tools.example.yaml`: runtime and tool registry templates.

## Working Rules

- Update the SDD first when scope changes, then update the dependent design docs and templates.
- The runtime is LLM-first: the model chooses tools and parameters each round, but PolicyEngine, ScopeGuard, and Executor decide what actually runs.
- The current code now uses a provider factory with `DeepSeekProvider` and `OllamaProvider`; CLI overrides can switch provider/model/base URL/API path/auth env without changing the harness.
- Session persistence is a first-class layer: keep `EvidenceStore` for evidence and `SessionStore` for transcript, snapshots, metadata hashes, checkpoints, and resume state.
- Preserve the broad controlled tool registry. Add tools when they improve evidence quality or attack-chain coverage.
- Keep RCE, crash/impact, credential, and exploit actions gated by mode and human confirmation.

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
