# Phase 3 Acceptance Record

Status: **passed** for release-candidate code
`380b3e180ff44841def96de7f54df187156011df`.

No live target run was used as a Phase 3 integration debugger and no live run is
part of this acceptance.

## Closed slices

| Slice | Tag | Result |
| --- | --- | --- |
| P3.0A Agent surface | `runtime-v3-p3-agent-surface-2` | passed |
| P3.1 Provider matrix | `runtime-v3-p3-provider-matrix` | passed |
| P3.2 Dynamic catalog | `runtime-v3-p3-dynamic-catalog` | passed |
| P3.3 Domain Agent surfaces | `runtime-v3-p3-domain-agent-surfaces` | passed |
| P3.4 ChallengeSession | `runtime-v3-p3-challenge-session` | passed |
| P3.5 Adapter/oracle | `runtime-v3-p3-adapter-oracle` | passed |
| P3.6 Portable packaging | `runtime-v3-p3-portable-packaging` | passed |
| P3.7 Competition harness | `runtime-v3-p3-competition-harness` | passed |

Every Phase 3 requirement in `docs/runtime-v3-contracts/requirement-ledger.json`
is `verified` (49/49 including this acceptance record); no blocking item remains
non-verified.

## Final gates

- release unit: 3668 passed;
- guard: 180 passed;
- deterministic replay: 87/87;
- frontend typecheck/build/bundle: passed;
- holdout: 155 passed;
- release `dirty=false`, `failures=[]`;
- architecture/requirement/competition/portable/agent/session/guard acceptance smoke:
  93 passed.

Machine-readable evidence:

- `tests/fixtures/runtime-v3/phase3-acceptance.json`;
- `runtime/tmp/r262-audit-closure-release.json`;
- `runtime/tmp/r262-audit-closure-holdout.json`.

## Portable artifact

The deterministic portable bundle was built successfully:

- path: `runtime/tmp/netsec-runtime-v3-portable.tar.gz`;
- SHA-256: `a304ce37d9e50d6c2d001c6aefb18415e28da70705d563ecc46c14868fa0759b`;
- size: 102,506 bytes;
- components: 41;
- below the 8 MiB budget.

## Exit-condition audit

- Agent surface is role/Skill/tool/context/memory data, not a workflow DSL.
- Provider selection, preflight fallback and mutation safety are typed.
- Dynamic catalog activation/deactivation and recovery are bounded by the
  installed/environment ceiling.
- Eight domain task classes share one Kernel/Judge/report path.
- ChallengeSession owns isolation, deadline, cancellation, retention and restart.
- Adapter/oracle feedback is declarative and official acceptance remains the only
  benchmark/CTF success authority.
- The portable package runs outside the repository with SQLite/artifacts and
  platform/MCP modes.
- Competition task/attachment/solution handling is declarative and benchmark-name
  independent.

Phase 3 can be marked accepted. The next development branch may expand capability
depth, but any change that requires editing Kernel/Judge/settlement/command parser
for one benchmark is an architecture regression and must stop the line.
