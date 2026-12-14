# Phase 3 Acceptance Record

Status: **passed** for release-candidate code
`fb17c9e25a96e484ed72c5d3916c1e2f696b3cb3`.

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
is `verified` (41/41 including this acceptance record); no blocking item remains
non-verified.

## Final gates

- release unit: 3660 passed;
- guard: 180 passed;
- deterministic replay: 87/87;
- frontend typecheck/build/bundle: passed;
- holdout: 154 passed;
- release `dirty=false`, `failures=[]`;
- architecture/requirement/competition/portable/guard acceptance smoke: 71 passed.

Machine-readable evidence:

- `docs/gates/runtime-v3-phase3-acceptance.json`;
- `runtime/tmp/r261-competition-harness-release.json`;
- `runtime/tmp/r261-competition-harness-holdout.json`.

## Portable artifact

The deterministic portable bundle was built successfully:

- path: `runtime/tmp/netsec-runtime-v3-portable.tar.gz`;
- SHA-256: `568af766ea40700002641b32c0f3f756d6abff07a32189926e1c7334f7f4e3c7`;
- size: 94,087 bytes;
- components: 38;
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
