# NetSec Agent Runtime V3 Working Invariants

These rules are cross-session product constraints, not preferences that may be
re-tuned by a local optimization. Read the `docs/design/runtime-v3-authoritative-design.md`,
`docs/runtime-v3-contracts/README.md`, `docs/design/repository-architecture.md`
and `docs/audit/runtime-v3-closure-ledger.md` before changing runtime, harness,
coverage, evidence, context or report behavior.

## Product and stack

- Product: single-administrator local/remote VM platform for authorized security
  work; projects own scope/RoE/materials/results, WorkSessions and Runs own execution.
- Runtime: Python 3.13, Pydantic contracts, SQLite event store, FastAPI control
  plane, React/TypeScript Web console, optional LiteLLM/Playwright/Knowledge stacks.
- Core paths: `agent/{kernel,harness,runtime,providers,verification}`; platform
  services: `services/*`; distributions: `packages/*`; Web: `apps/web`; gates and
  fixtures: `tests/{guard,gates,fixtures,unit}`; read-only defaults: `configs`.
- Durable operator state belongs under `runtime/{config,secrets,state}`; source,
  generated, transfer and archive ownership is defined in
  `docs/reference/repository-map.md` and `docs/how-to/maintain-repository.md`.

## Decision precedence

1. Product and safety invariants.
2. Previously measured cross-run regressions and capability baselines.
3. Current-run evidence and metrics.
4. Local heuristics, prompts and convenience tuning.

A current-run metric may not override a higher layer without explicit operator
approval and a new cross-run benchmark.

## Guard integrity

- Never change a guard or acceptance expectation merely to make a new
  implementation pass. The failing guard identifies the regression until
  independent evidence proves that the business rule itself should change.
- Guard changes require the reason, historical evidence, affected baseline and
  live/replay acceptance criteria in the same change.
- Do not delete an acceptance oracle, golden trace or capability regression test
  to avoid a failure.

## Context and cache

- The provider context window is a ceiling, not a prompt target.
- For a 900K context profile, the Host transcript watermark must not go below
  316,800 tokens. A 1M profile must not go below 320,000, and compaction target
  ratio must remain at or below 0.25.
- Reduce prompt cost through the typed workboard, ProofPacket projection, fact
  summaries and evidence pointers. Do not reduce it by repeatedly rewriting
  historical transcript.
- Preserve a stable system/scope prefix, append-only history between exceptional
  compactions and one stable compaction root.

## Agent ownership

- The model owns target exploration, mechanism selection, tool choice and claim
  scope.
- The platform owns scope, evidence identity, artifact-read requirements,
  proof completeness, coverage debt, terminal state, settlement, Judge
  authority and report provenance.
- An accepted finding/verdict must have one canonical evidence-bound finding.
- A state-changing mechanism must not disappear because the model changed focus.
- Artifact reads, rollback/cleanup and independent readback cannot be replaced by
  prose or an HTTP 200 response.
- Benchmark/oracle capability lists are regression fixtures, never Host exploration
  policy. Unknown target effects must remain representable as unclassified candidates.
- Scope checks must parse complete target values, including scheme-less
  `host:port/path` values, without widening or collapsing the authorized endpoint.
- Evidence-bound child artifacts imply their parent/directory probe surface; the
  target response, not the URL name, decides whether that surface is exposed.
- A mutation is cleaned only when baseline, compensating rollback and same-path
  post-rollback readback establish restoration. A rollback response alone is insufficient.

## Execution gates

- Do not use a live full run as the integration debugger.
- Before a live run, all affected guard, contract, golden replay and capability
  oracle regression checks must pass.
- A capability count/class/recall regression from the frozen baseline blocks a
  release even when state-invariant replay is green.
- At terminal state there must be no active task, lease or unresolved
  claim-ready work; the report chain must complete through model narrative or an
  explicit deterministic fallback.
- A budget, provider-balance or contract failure is recorded honestly; it is not
  reinterpreted as successful task completion.

## Required reflection for each fix

For every failed run, identify:

1. The violated invariant.
2. Whether the cause is domain design, implementation, model selection,
   external provider failure or a bad prior fix.
3. The common root mechanism, not only the observed URL/payload.
4. A fail-first replay or contract test.
5. Any capability, context, cache or state regression introduced by the fix.

Fixes that only special-case the current target and do not close the root
mechanism are incomplete.

## Documentation discipline

- Put current design truth only in the authoritative design, the owning `docs/design/` file or
  the owning `docs/runtime-v3-contracts/` file. Do not append dated amendments,
  commit hashes, test counts, implementation logs or chat transcripts there.
- Update `docs/design/r0-implementation-roadmap.md` as a current status table, not
  an append-only narrative. Put exact commits, gate results, Kali readbacks, live
  evidence and blocker resolutions only in
  `docs/audit/runtime-v3-closure-ledger.md` and its linked audit files.
- Every maintained design document must declare its canonical current-design
  status. `tests/unit/test_docs_layout.py` enforces the separation; do not weaken
  that guard to make a polluted edit pass.
- User and product documentation follows Diátaxis under
  `docs/{tutorials,how-to,reference,explanation}/`. Link to canonical engineering
  truth instead of duplicating it; add product versions, contributor, security and
  changelog entry points at the repository root when product behavior changes.

## Common commands

- Targeted feedback: `python -m pytest tests/unit/<file>.py -q` and
  `npm --prefix apps/web run typecheck` / `check:i18n`.
- Documentation: `python -m pytest tests/unit/test_docs_layout.py -q`.
- Distribution: `python scripts/build_runtime_v3_distributions.py --output .tmp/wheels`
  and `python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q`.
- Stage closure: `release_regression_gate.py`, `holdout_gate.py`, clean Git status,
  then sync with `scripts/sync_release_branch.py --version v3 --apply`.

## Git and sensitive data

- Never commit API keys, admin passwords, cookies, private keys, `.env*`, durable
  `runtime/` state, personal local configuration, customer data or internal host data.
- Do not move/delete release tags (`v*`), force-push stable branches, or rewrite
  shared history without explicit owner authorization.
- Preserve unrelated user changes; stage only the files owned by the change.

## Workspace hygiene

- Keep temporary test output under the single ignored `.tmp/` root using the
  repository pytest configuration. Do not create ad-hoc root directories such as
  `.pytest-tmp-*` for focused runs.
- Generated acceptance output and packages are disposable state outside source
  control. After a major stage, stop local preview processes and remove generated
  temp, package, log and audit output; preserve only durable operator state under
  `runtime/{config,secrets,state}` and intentional local archives under `ref/`.
