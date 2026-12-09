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

The submission tool never owns success. Evaluator endpoints are isolated from
ordinary target tools where possible. Judge/evaluator identity, prompt/hash,
evidence and reasons are audited.

Platform payload-shape match is not evaluator acceptance.

