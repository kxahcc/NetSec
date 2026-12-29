# Outcome, Verification and Evaluator

## OutcomeContract

Every task selects an executable outcome:

| Type | Completion |
| --- | --- |
| ctf/benchmark outcome | evaluator accepted and complete |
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

Evaluator authority follows `OutcomeContract.kind`, not the domain `task_type`.
A Web, cryptography, reverse, forensics or other specialist task may therefore
retain its domain Role/task type while declaring `outcome.kind=benchmark` and
`evaluator_required=true`. A non-ctf/benchmark outcome still may not declare an
evaluator, and a ctf/benchmark outcome may not omit one.

`EvaluatorFeedback.status` describes the adjudication of one submission. An
optional structured receipt separates that call-level status from its
`disposition` (including duplicate), `completion` (complete/partial/none/unknown),
declared progress counts, mapped scalar fields and an officially accepted
answer. Only `status=accepted` with `completion=complete` can produce evaluator
success; a partial accept continues the same Run. Concrete success is a
platform-owned Claim/Verdict/Finding bound to the evaluator observation, and
its `verified_result` is the only value permitted into confirmed findings,
delivery cards and report verified-result sections. Rejected, pending and
unreachable submissions never create a verified finding.

Only model answers submitted through the platform evaluator can produce these
records. Shell/Python output from a direct external submit is ordinary
untrusted target/tool output and is not an official receipt.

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

