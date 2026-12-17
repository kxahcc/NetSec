# Context, Memory and Trust

Context sections:

1. stable system/operator prefix;
2. stable TaskSpec/adapter contract;
3. compact run workboard;
4. append-only typed action + observation history;
5. evidence/artifact pointers;
6. evaluator or user feedback;
7. pending action/decision state.

Large raw output stays in artifacts. Every observation, including non-zero
process exits and HTTP error responses, receives the same bounded output excerpt
plus artifact/evidence pointers. The model never has to repeat an action merely
because the platform exposed only an exit status. Shell observations include the
real exit code, and truncated output can be paged through `artifact.read` using
the opaque `artifact_ref` projected in evidence pointers.

Stable task, Role/Skill and terminal semantics stay in the system prefix, along
with the deterministic professional-command catalog. Active capability schemas
and allowed control actions are exposed to the provider through native function
definitions in its standard `tools` array. The provider-rendered tool prefix and
system prefix are stable while the active pack set and execution availability
are unchanged; pack activation or deactivation changes only those definitions,
never the immutable task program. The model does not receive or construct a
custom JSON action envelope.

Run history is an append-only sequence of assistant native `tool_calls` paired
with `role=tool` observations. A bounded provider-native ordered batch is
drained in provider order before the next model call; its queued steps are not
counted as additional provider invocations or token usage, and `finish`/`ask`
ends later calls in that batch. Stored platform action JSON is translated at the
transport boundary and is never shown as a model example. Assistant history never
contains the runtime transcript wrapper (`entry_type`, `turn`, `content`) or
platform-owned fields such as `evidence_refs`. The compact current-state tail
contains only per-turn state, evaluator feedback, memory, mutation guidance and a
bounded projection of the newest evidence pointers. Every observation history
row retains its opaque `artifact_ref`, so older evidence remains reachable without
repeating the full pointer set in every prompt. The steady-state prompt-cache
floor is 90%, covering the serialized native tool definitions plus append-only
history; real provider validation is required for a release candidate.

Judge verification uses the same canonical observation payload projected to the
model for each cited evidence record: target/status, structured fields and the
bounded output excerpt, redacted and capped before the Judge prompt. A platform
summary label such as `HTTP 200` alone is never the only content available to the
Judge, and platform-only handles remain excluded.

The same stable prefix contains the current Agent profile, on-demand Skill
manifests and an `available_roles` catalog for delegation-eligible roles. Each
role summary exposes only public coordination metadata: role, profile id,
domains, task types, concise mission summary and Skill ids. The model uses this
catalog to decide whether to continue itself or delegate to a specialist. The
platform validates Role allowlist, depth and budgets, but does not choose the
specialist or prescribe a workflow. Keeping this catalog in the stable prefix
allows the prompt cache to reuse it while the volatile current-state tail
changes.

Compaction preserves objective, unresolved evidence gaps, mutation/cleanup state,
evaluator states and terminal candidates.

Forbidden in model context/action:

```
obligation_id, coverage_debt, proof_debt, settlement,
claim_repair, report_fields schema, oracle_response_contract
```

Untrusted target/tool content is source-labelled and never promoted to platform
instruction. Benchmark/competition mode disables cross-run memory by default.

