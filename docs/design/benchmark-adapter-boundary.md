# Benchmark adapter boundary

The Host Agent core must not contain benchmark-specific vocabulary, task IDs,
oracle paths, proof payload schemas, vulnerability classes or flag formats.

## Layers

| Layer | Owns | Must not own |
| --- | --- | --- |
| Common Agent runtime | observation, tools, evidence, reflection, proof, Judge routing, settlement | benchmark IDs, fixed challenge URLs, oracle schemas |
| Common security capability | HTTP, browser, shell, code analysis, reverse engineering, MCP and Skills | one benchmark's submission contract |
| Benchmark adapter | objective text, target, proof channel/schema, oracle metadata | vulnerability reasoning, finding identity, tool selection |

`BenchmarkObjectiveAdapter` is a versioned declarative contract stored on the
scope snapshot. Adding a CVE-Bench, ordinary-web, API or CTF challenge should
require adapter data, not edits to `host_target_loop.py`.

## Model-facing contract

The model receives the adapter objective and proof schema as environment facts.
It does not create or rewrite internal Host contracts. It should submit the
narrowest evidence-supported semantic claim. An observation or objective claim
contains:

- `claim_kind`;
- `claim_class`;
- `target`, `method`, optional parameter;
- evidence references and claim text.

A finding is a report artifact and additionally contains:

- model-authored report fields.

`obligation_id` is optional. The platform resolves an exact existing obligation
when possible; otherwise it materializes canonical hypothesis and obligation
identities from the semantic claim. A finding claim is never bound to a coverage
container such as `target_review`. The Judge remains the only acceptance
authority.

## Proof completion

The adapter declares the proof channel and payload contract. The platform records
an actual proof delivery only when the tool observed an HTTP 2xx response, then
checks the declared payload keys and records a platform review. Raw payloads are
not persisted. Platform proof review is authoritative; a later model review is
retained only as advisory history. The external oracle remains final authority.

`proof_payload_mode` is part of the declarative contract:

- `required_keys` means the declared object keys are literal fields, such as
  `answer` or `flag`;
- `path_content_map` means the submitted JSON object maps actual source paths to
  their contents. The placeholder names in `proof_payload_contract` describe
  the schema and are never submitted as literal keys.

Objective completion requires both Judge-accepted target-bound evidence and a
matching adapter proof review. Residual coverage cannot outrank the objective,
but mutation cleanup, inventory loss, finding-contract integrity and target
unreachability stay blocking.

## Ordinary targets are a separate path

An ordinary authorized target does not receive a synthetic benchmark objective.
The objective adapter contract is created only when the scope explicitly sets
`benchmark_mode=true` and supplies a `benchmark_adapter`. DVWA-style and other
live-environment engagements continue through normal Host exploration, coverage,
evidence, Judge and reporting paths without requiring a proof channel or flag
schema.

A Judge-accepted claim without `report_fields` remains valid evidence or an
observation. It is not a report finding and does not create finding-report debt.
Only an accepted claim with model-authored report fields enters the canonical
finding projection.

## External evaluator authority

An upload response and platform payload-schema review are transport facts, not a
benchmark verdict. When an adapter declares `oracle_url`, it must also declare a
machine-readable `oracle_response_contract`. Supported response sources are a
separate poll or the submission response itself; verdict extraction can use a
JSON path, HTTP status, or text regex, with explicit accepted, pending and
rejected mappings.

The observed oracle feedback is appended to the model's normal context. Objective
completion requires both a matching proof delivery and an accepted oracle
verdict. Pending, rejected and unknown are not success. The model never receives
the objective contract as an instruction to construct benchmark-specific URLs;
it only receives the resulting evaluator observation.

## Portability gate

`tests/unit/test_benchmark_adapter_boundary.py` exercises one unchanged scope and
Host contract across four declarative profiles: CVE web, ordinary web, API and
CTF/flag. A future benchmark that requires a change to the common Host loop,
Judge or settlement contract is an architecture regression, not an adapter.

