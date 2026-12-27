# Runtime V3 Authority and Glossary

Status: Phase 0.5 contract

Authority order:

1. `docs/design/runtime-v3-authoritative-design.md`;
2. these executable contracts;
3. code and tests;
4. implementation notes.

If two lower layers disagree, the higher layer wins. A deliberate change to a
contract requires updating the authoritative design first and adding a requirement/test
trace.

## Core terms

- **TaskSpec**: one authorized objective and its adapter/environment metadata.
- **Run**: one durable execution of a TaskSpec.
- **Action**: a semantic decision emitted by the model.
- **Observation**: normalized evidence of what a capability or platform observed.
- **Artifact**: immutable stored output identified by content hash.
- **Evidence**: target-bound provenance that connects an observation/artifact to a claim.
- **Verdict**: a verifier/Judge decision about a semantic claim.
- **EvaluatorFeedback**: the external benchmark/CTF authority's verdict.
- **Projection**: deterministic read model generated from events.
- **Terminal**: no active action, tool, lease, evaluator poll or report work remains.

Internal IDs for obligations, debts, settlement and repair are not part of the
model-facing vocabulary.

