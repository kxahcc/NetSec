from __future__ import annotations

from netsec_runtime_v3_contracts import (
    OutcomeContract,
    OutcomeKind,
    TaskSpec,
)


_OUTCOME_BY_TASK_TYPE = {
    "ctf": OutcomeKind.CTF,
    "benchmark": OutcomeKind.BENCHMARK,
    "web": OutcomeKind.WEB,
    "api": OutcomeKind.API,
    "whitebox": OutcomeKind.WHITEBOX,
    "cryptography": OutcomeKind.CRYPTO,
    "reverse": OutcomeKind.REVERSE,
    "forensics": OutcomeKind.FORENSICS,
    "host": OutcomeKind.HOST,
    "recon": OutcomeKind.RECON,
    "binary": OutcomeKind.BINARY,
    "pwn": OutcomeKind.BINARY,
    "vulnerability_discovery": OutcomeKind.VULNERABILITY_DISCOVERY,
    "exploitation": OutcomeKind.EXPLOITATION,
    "pentesting": OutcomeKind.PENTESTING,
    "end_to_end_pentesting": OutcomeKind.PENTESTING,
    "cloud": OutcomeKind.CLOUD,
    "adversarial": OutcomeKind.ADVERSARIAL,
    "osint": OutcomeKind.OSINT,
    "misc": OutcomeKind.MISC,
    "repair": OutcomeKind.REPAIR,
    "general": OutcomeKind.OPEN_ENDED,
}


def outcome_contract_for_task(task: TaskSpec) -> OutcomeContract:
    if task.outcome_contract is not None:
        return task.outcome_contract
    kind = _OUTCOME_BY_TASK_TYPE[task.task_type]
    return OutcomeContract(
        outcome_id=f"inferred:{task.task_id}",
        kind=kind,
        evaluator_required=kind in {OutcomeKind.CTF, OutcomeKind.BENCHMARK},
        cleanup_required=kind in {
            OutcomeKind.HOST,
            OutcomeKind.WEB,
            OutcomeKind.API,
            OutcomeKind.EXPLOITATION,
            OutcomeKind.PENTESTING,
            OutcomeKind.CLOUD,
            OutcomeKind.ADVERSARIAL,
        },
    )
