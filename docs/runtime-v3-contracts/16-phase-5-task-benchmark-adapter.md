# Phase 5: Task and Benchmark Adapters

Authority: root `最终改进方案.md`, Phase 5.

## Adapter contract

Adapters declare only:

- adapter identity/version;
- task type and objective;
- authorized target and environment ID;
- capability IDs or capability packs;
- OutcomeContract;
- optional submission and evaluator response mapping;
- termination policy.

They do not contain kernel branches, finding generation, Judge logic or report
field schemas.

## Evaluator contract

The evaluator is a platform port, isolated from ordinary target tools.
Submission payloads are built from adapter-declared templates. Official
accepted/pending/rejected/unknown mapping is explicit and independently scoped.
Only accepted creates evaluator success; pending pauses; all other values cannot
complete successfully.

Adapters may also declare `submission.body_mode: solution_json` when the
official proof sink requires the model-authored JSON object as the top-level
body. A separate `oracle` contract can poll an independent grader after proof
delivery. In that mode a 2xx proof-sink response only proves delivery; success
still requires an accepted oracle verdict. Both submission and oracle URLs are
bound to the engagement scope.

## Compatibility

Web/API tasks without evaluators remain verifier/operator terminated and may be
truthful partial. CTF and benchmark tasks require official evaluator acceptance.
Adding or replacing an adapter must not modify AgentKernel, termination, Judge,
finding identity or report logic.

Adapter compilation is audited as a closure: its environment ID must match the
selected environment, its termination mode must agree with evaluator authority,
its objective/operator context must reach TaskSpec, and every required model
action must have a registered protocol. Dead declaration fields are release-gate
failures.

## Exit gate

Phase 5 is `passed` only when multiple adapter fixtures compile to the same
TaskSpec contract, evaluator response mappings are tested, unknown tasks remain
portable, and the clean-commit release regression passes.
