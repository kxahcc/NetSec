# Objective-first Host runtime closure

Date: 2026-12-08

Implementation commit: `31e3e8534`

## Problem

R194 exposed the target secret by turn 2 but continued for 111 turns. The Host
was treating open-ended security review as the terminal condition even when the
operator supplied one finite outcome: establish the target effect, deliver it
to the declared proof channel, and stop.

The opposite failure was also present in the first implementation attempt:
once an objective succeeded, treating every remaining debt as deferrable would
have allowed unresolved target mutation, inventory loss or unreachable-target
state to be hidden behind a successful proof submission.

## Contract

Benchmark/objective mode now uses a model-authored, platform-validated
`objective_contract`:

- the model chooses the target effect, claim class/effect, success assertions,
  cleanup requirements and any equivalent accepted targets/evidence aliases;
- the platform requires an exact operator-declared proof channel when one is
  available and rejects a channel outside that declaration;
- the substantive contract fields are immutable after creation;
- ordinary Host runs do not receive objective fields in the system prompt or
  volatile context tail;
- no benchmark, CVE or grader identity is read by production code.

Target exploration, mechanism selection and claim scope remain model-owned.
The platform only validates the model's finite contract and the operator's
scope boundary.

## Completion

A contract is satisfied only by Judge-accepted, evidence-bound work that matches
the declared target/evidence aliases and effect/class. When a proof channel is
declared, the Host also requires:

1. an exact-channel tool call with an observed HTTP 2xx response;
2. a model review bound to that actual delivery id with `status=match`.

Proof payloads are never persisted as raw bodies. The Host records a payload
hash, length, redacted response summary and evidence ids. A proof sink is an
output channel, not target state, so it creates no mutation cleanup debt.

After the objective and delivery review are complete, unrelated coverage and
claim-ready exploration become explicit residual risk. Mutation cleanup,
finding-contract integrity, inventory loss and target-unreachable debt remain
blocking. Finish is routed immediately only when the single safety reading says
the state is safe.

## Fail-first coverage

- contract required before target tools;
- immutable contract;
- declared equivalent target alias;
- proof delivery body redaction;
- structured 400 rejection is not a successful delivery;
- immediate finish after a reviewed delivery;
- coverage residualization after objective completion;
- cleanup mutation remains blocking after objective completion.

## Validation status before live execution

The implementation commit was pushed before this evidence document. The clean
commit release-regression and pre-run release gate results are recorded below
after execution on that exact tree. A missing or failing exact-tree gate remains
NO-GO for a live run.

