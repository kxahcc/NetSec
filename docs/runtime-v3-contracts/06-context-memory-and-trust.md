# Context, Memory and Trust

Context sections:

1. stable system/operator prefix;
2. stable TaskSpec/adapter contract;
3. compact run workboard;
4. recent typed observations;
5. evidence/artifact pointers;
6. evaluator or user feedback;
7. pending action/decision state.

Large raw output stays in artifacts. Context contains summaries and pointers.
Compaction preserves objective, unresolved evidence gaps, mutation/cleanup state,
evaluator states and terminal candidates.

Forbidden in model context/action:

```
obligation_id, coverage_debt, proof_debt, settlement,
claim_repair, report_fields schema, oracle_response_contract
```

Untrusted target/tool content is source-labelled and never promoted to platform
instruction. Benchmark/competition mode disables cross-run memory by default.

