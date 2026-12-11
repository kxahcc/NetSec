# Outcome, Verification and Evaluator

## OutcomeContract

Every task selects an executable outcome:

| Type | Completion |
| --- | --- |
| ctf/benchmark | evaluator accepted |
| web/api | objective evidence accepted + declared stop policy |
| whitebox | evidence conclusion; patch/test only when required |
| crypto/reverse/forensics | verifier or evaluator accepted |
| host/AD | accepted effect + cleanup |
| open-ended | operator stop policy + truthful partial/complete |

## Three independent roles

- **Verifier** checks whether objective facts satisfy the OutcomeContract.
- **Judge** checks whether evidence supports a semantic claim and owns verdicts.
- **Evaluator** obtains the external benchmark/CTF accepted/pending/rejected
  verdict.

An accepted Judge verdict proves a claim about evidence; it does not by itself
prove that the task objective is complete. The objective verifier consumes the
canonical accepted claims/evidence and evaluates `OutcomeContract` success
conditions, required evidence kinds and cleanup state. If no verifier can make a
decision, the run remains pending rather than succeeding.

Planner, Judge and objective verifier model bindings are frozen independently at
run creation. A Judge or verifier may use the same configured provider/model as
the planner only when no separate role binding exists, and that fallback must be
visible in run metadata rather than silently collapsing the roles.

The submission tool never owns success. Evaluator endpoints are isolated from
ordinary target tools where possible. Judge/evaluator identity, prompt/hash,
evidence and reasons are audited.

Platform payload-shape match is not evaluator acceptance.

