from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_int, bounded_text, descriptor
from agent.tools.capability_packs import CapabilityPack
from agent.verification.evidence_artifact_support import (
    load_utf_text_input,
    parse_bounded_xml,
    redact_evidence_text,
)


JUNIT_TEXT_LIMIT = 8 * 1024 * 1024
JUNIT_TESTCASE_LIMIT = 5000
JUNIT_SUITE_LIMIT = 256
JUNIT_MESSAGE_CHARS = 1024
JUNIT_DETAILS_CHARS = 2048


def _local_name(element: Any) -> str:
    return str(getattr(element, "tag", "")).rsplit("}", 1)[-1]


def _optional_float(value: Any) -> float | None:
    raw = bounded_text(value, 64)
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        return None


def _case_status(case: Any) -> tuple[str, Any | None]:
    failure = case.find("failure")
    if failure is not None:
        return "failed", failure
    error = case.find("error")
    if error is not None:
        return "error", error
    skipped = case.find("skipped")
    if skipped is not None:
        return "skipped", skipped
    return "passed", None


def _case_row(case: Any, global_index: int) -> tuple[dict[str, Any], str]:
    status, detail_element = _case_status(case)
    message = ""
    details = ""
    detail_type = ""
    if detail_element is not None:
        message = redact_evidence_text(
            detail_element.get("message"),
            JUNIT_MESSAGE_CHARS,
        )
        details = redact_evidence_text(
            detail_element.text,
            JUNIT_DETAILS_CHARS,
        )
        detail_type = bounded_text(detail_element.get("type"), 256)
    row = {
        "index": global_index,
        "name": bounded_text(case.get("name"), 512),
        "classname": bounded_text(case.get("classname") or case.get("class"), 512),
        "status": status,
        "time": _optional_float(case.get("time")),
        "type": detail_type,
        "message": message,
        "details": details,
    }
    return row, status


def inspect_junit(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    text, source = load_utf_text_input(
        arguments,
        workspace,
        max_bytes=JUNIT_TEXT_LIMIT,
        label="JUnit XML",
    )
    root = parse_bounded_xml(text, "JUnit XML")
    root_name = _local_name(root)
    if root_name == "testsuites":
        suite_elements = [
            item for item in list(root) if _local_name(item) == "testsuite"
        ]
    elif root_name == "testsuite":
        suite_elements = [root]
    else:
        raise CapabilityArgumentError("JUnit XML root must be testsuites or testsuite")
    limit = bounded_int(
        arguments,
        "limit",
        default=500,
        minimum=1,
        maximum=JUNIT_TESTCASE_LIMIT,
    )
    counts = {"passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    suites: list[dict[str, Any]] = []
    total_cases = 0
    projected_cases = 0
    truncated = len(suite_elements) > JUNIT_SUITE_LIMIT
    for suite_index, suite in enumerate(suite_elements):
        case_elements = [
            item for item in list(suite) if _local_name(item) == "testcase"
        ]
        total_cases += len(case_elements)
        if suite_index >= JUNIT_SUITE_LIMIT:
            truncated = True
            for case in case_elements:
                status, _detail = _case_status(case)
                counts["errors" if status == "error" else status] += 1
            continue
        projected_suite_cases: list[dict[str, Any]] = []
        for case in case_elements:
            status, _detail = _case_status(case)
            counts["errors" if status == "error" else status] += 1
            if projected_cases >= limit:
                truncated = True
                continue
            row, _status = _case_row(case, projected_cases)
            projected_suite_cases.append(row)
            projected_cases += 1
        suites.append(
            {
                "name": bounded_text(suite.get("name"), 512),
                "suite_index": suite_index,
                "source_testcase_count": len(case_elements),
                "projected_testcases": len(projected_suite_cases),
                "declared": {
                    "tests": bounded_text(suite.get("tests"), 64),
                    "failures": bounded_text(suite.get("failures"), 64),
                    "errors": bounded_text(suite.get("errors"), 64),
                    "skipped": bounded_text(suite.get("skipped"), 64),
                },
                "time": _optional_float(suite.get("time")),
                "testcases": projected_suite_cases,
            }
        )
    payload = {
        "source": source,
        "suite_count": len(suite_elements),
        "testcase_count": total_cases,
        "projected_testcase_count": projected_cases,
        "counts": counts,
        "suites": suites,
        "limits": {
            "testcases": limit,
            "suites": JUNIT_SUITE_LIMIT,
            "message_chars": JUNIT_MESSAGE_CHARS,
            "details_chars": JUNIT_DETAILS_CHARS,
        },
        "truncated": truncated,
    }
    return {
        "kind": "repair_junit_evidence",
        "status": "ok",
        "summary": (
            f"JUnit XML contains {len(suite_elements)} suite(s) and {total_cases} "
            f"testcase(s); passed={counts['passed']} failed={counts['failed']} "
            f"errors={counts['errors']} skipped={counts['skipped']}"
        ),
        "payload": payload,
    }


def build_junit_evidence_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_junit(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="repair-evidence",
            domains=("repair", "verification", "junit", "test", "regression"),
            description="Bounded JUnit XML test-result normalization for repair and regression observations.",
            capabilities=(
                descriptor(
                    "repair.junit.inspect",
                    ("repair", "verification", "junit", "test", "regression"),
                    "Parse JUnit XML suites and testcases into bounded passed/failed/error/skipped evidence with redacted diagnostics.",
                    input_schema={
                        "path": {"type": "string", "required": False},
                        "data": {"type": "string", "required": False},
                        "limit": {
                            "type": "integer",
                            "required": False,
                            "minimum": 1,
                            "maximum": JUNIT_TESTCASE_LIMIT,
                        },
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "repair.junit.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: handler,
            },
        },
    )
