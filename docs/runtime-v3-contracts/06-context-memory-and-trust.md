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

Stable task and capability/action schemas stay in the system prefix. Run history
contains the model's action followed by its observation and is serialized as an
append-only prefix; only the small current-state tail may change. The measured
steady-state prompt-cache floor is 90%, with real provider validation required
for a release candidate.

Compaction preserves objective, unresolved evidence gaps, mutation/cleanup state,
evaluator states and terminal candidates.

Forbidden in model context/action:

```
obligation_id, coverage_debt, proof_debt, settlement,
claim_repair, report_fields schema, oracle_response_contract
```

Untrusted target/tool content is source-labelled and never promoted to platform
instruction. Benchmark/competition mode disables cross-run memory by default.

