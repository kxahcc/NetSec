from __future__ import annotations

import json
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
    build_domain_pack_registry,
)
from netsec_agent_framework.runtime_v3.browser_forensics_pack import (  # noqa: E402
    inspect_browser_history,
)
from netsec_agent_framework.runtime_v3.api_contract_pack import (  # noqa: E402
    inspect_asyncapi,
    inspect_openapi_diff,
)
from netsec_agent_framework.runtime_v3.container_config_pack import (  # noqa: E402
    inspect_compose,
    inspect_dockerfile,
)
from netsec_agent_framework.runtime_v3.dependency_lock_pack import (  # noqa: E402
    inspect_sbom,
)
from netsec_agent_framework.runtime_v3.evidence_artifact_support import (  # noqa: E402
    redact_evidence_text,
)
from netsec_agent_framework.runtime_v3.host_baseline_pack import (  # noqa: E402
    inspect_host_linux,
)
from netsec_agent_framework.runtime_v3.junit_evidence_pack import (  # noqa: E402
    inspect_junit,
)
from netsec_agent_framework.runtime_v3.pwn_core_pack import inspect_core  # noqa: E402
from netsec_agent_framework.runtime_v3.sarif_osv_pack import inspect_sarif  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _execute(
    workspace: Path,
    *,
    run_id: str,
    pack: str,
    capability_id: str,
    arguments: dict[str, Any],
    task_type: str,
):
    registry = build_domain_pack_registry(
        workspace=workspace,
        allowed_pack_ids=(pack,),
    )
    return registry.execute(
        run_id=run_id,
        step=0,
        task=TaskSpec(
            task_id=f"task-{run_id}",
            objective=f"Exercise {capability_id}.",
            task_type=task_type,
            capability_packs=(pack,),
        ),
        environment=ExecutionEnvironmentSpec(
            environment_id="audit-closure-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_shared_redactor_handles_quoted_json_cli_flags_and_urls() -> None:
    raw = (
        '{"password":"hunter2","api_key":"key-secret","note":"ok"} '
        r'{"nested":{\"password\":\"escaped-secret\"}} '
        "tool --token token-secret "
        "https://alice:url-secret@example.test/path?token=query-secret"
    )

    redacted = redact_evidence_text(raw, 2048)

    for secret in (
        "hunter2",
        "key-secret",
        "token-secret",
        "escaped-secret",
        "url-secret",
        "query-secret",
    ):
        assert secret not in redacted
    assert '"note":"ok"' in redacted
    assert "[REDACTED]" in redacted


def test_dockerfile_healthcheck_secret_and_stage_caps(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    result = inspect_dockerfile(
        {
            "data": (
                "FROM alpine\n"
                "HEALTHCHECK NONE\n"
                "RUN tool --password hunter2\n"
            )
        },
        workspace,
    )
    stage = result["payload"]["stages"][0]
    run_preview = next(
        item["command_preview"]
        for item in stage["instructions"]
        if item["instruction"] == "RUN"
    )
    assert stage["has_healthcheck"] is False
    assert "hunter2" not in run_preview
    assert "[REDACTED]" in run_preview

    overflow = inspect_dockerfile(
        {"data": "".join(f"FROM image{i}\n" for i in range(129))},
        workspace,
    )
    assert overflow["payload"]["source_stage_count"] == 129
    assert overflow["payload"]["stage_count"] == 128
    assert overflow["payload"]["truncated"] is True


def test_compose_top_level_collection_cap_is_explicit(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    document = {
        "services": {"app": {"image": "alpine"}},
        "volumes": {f"v{index}": None for index in range(129)},
    }

    result = inspect_compose({"data": json.dumps(document)}, workspace)

    assert len(result["payload"]["volumes"]) == 128
    assert result["payload"]["truncated"] is True


def test_dependency_lock_depth_cutoff_marks_truncation(tmp_path: Path) -> None:
    current: dict[str, Any] = {}
    top = current
    for index in range(18):
        meta: dict[str, Any] = {"version": "1.0.0", "integrity": "sha512-x"}
        current[f"p{index}"] = meta
        if index < 17:
            child: dict[str, Any] = {}
            meta["dependencies"] = child
            current = child
    document = {
        "name": "root",
        "lockfileVersion": 1,
        "dependencies": top,
    }

    result = _execute(
        tmp_path,
        run_id="audit-dep-depth",
        pack="supply-chain",
        capability_id="supply_chain.lock.inspect",
        arguments={"data": json.dumps(document), "format": "package-lock-json"},
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    assert result.payload["component_count"] == 17
    assert result.payload["truncated"] is True


def test_poetry_bad_collection_type_is_invalid_argument(tmp_path: Path) -> None:
    result = _execute(
        tmp_path,
        run_id="audit-poetry-type",
        pack="supply-chain",
        capability_id="supply_chain.lock.inspect",
        arguments={
            "data": '[[package]]\nname="x"\nversion="1"\nfiles=1\n',
            "format": "poetry-lock",
        },
        task_type="vulnerability_discovery",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_sbom_projection_caps_and_spdx_purl_search_are_honest(tmp_path: Path) -> None:
    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "name": "a",
                "version": "1",
                "licenses": [
                    {"license": {"id": f"L{index}"}} for index in range(17)
                ],
            }
        ],
    }
    result = inspect_sbom(
        {"data": json.dumps(cyclonedx), "format": "cyclonedx-json"},
        tmp_path,
    )
    component = result["payload"]["components"][0]
    assert len(component["metadata"]["licenses"]) == 16
    assert component["metadata"]["licenses_truncated"] is True
    assert result["payload"]["truncated"] is True

    external_refs = [
        {
            "referenceCategory": "OTHER",
            "referenceType": "X",
            "referenceLocator": f"x{index}",
        }
        for index in range(16)
    ]
    external_refs.append(
        {
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:pypi/foo@1",
        }
    )
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"name": "foo", "versionInfo": "1", "externalRefs": external_refs}
        ],
        "relationships": [],
    }
    spdx_result = inspect_sbom(
        {"data": json.dumps(spdx), "format": "spdx-json"},
        tmp_path,
    )
    spdx_component = spdx_result["payload"]["components"][0]
    assert spdx_component["ecosystem"] == "pypi"
    assert spdx_component["metadata"]["purl"] == "pkg:pypi/foo@1"


def test_elf_core_segment_and_malformed_prstatus_are_explicit(tmp_path: Path) -> None:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        4,
        62,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        513,
        0,
        0,
        0,
    )
    program_headers = b"".join(
        struct.pack(
            "<IIQQQQQQ",
            1,
            4,
            0,
            index * 0x1000,
            0,
            0,
            0x1000,
            0x1000,
        )
        for index in range(513)
    )
    (tmp_path / "segments.core").write_bytes(header + program_headers)

    segments = inspect_core({"path": "segments.core"}, tmp_path)
    assert len(segments["payload"]["segments"]) == 512
    assert segments["payload"]["truncated"] is True

    note = struct.pack("<III", 5, 8, 1) + b"CORE\x00" + b"\x00" * 3 + b"X" * 8
    note_offset = 120
    malformed_header = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        4,
        62,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    note_header = struct.pack(
        "<IIQQQQQQ",
        4,
        4,
        note_offset,
        0,
        0,
        len(note),
        0,
        4,
    )
    image = bytearray(note_offset + len(note))
    image[:64] = malformed_header
    image[64:120] = note_header
    image[note_offset:] = note
    (tmp_path / "malformed.core").write_bytes(image)

    malformed = inspect_core({"path": "malformed.core"}, tmp_path)
    assert malformed["payload"]["threads"][0]["register_decoder"] == "malformed_prstatus"
    assert malformed["payload"]["truncated"] is True


def test_browser_history_host_cap_and_exact_download_limit(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    history = workspace / "History"
    connection = sqlite3.connect(history)
    connection.execute(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
        "visit_count INTEGER, last_visit_time INTEGER)"
    )
    connection.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)"
    )
    for index in range(129):
        connection.execute(
            "INSERT INTO urls VALUES (?, ?, ?, ?, ?)",
            (
                index + 1,
                f"https://host{index}.example.test/",
                "title",
                1,
                index + 1,
            ),
        )
    connection.commit()
    connection.close()

    result = inspect_browser_history(
        {"path": "History", "limit": 200},
        workspace,
    )
    assert len(result["payload"]["history"]["top_hosts"]) == 128
    assert result["payload"]["history"]["truncated"] is True
    assert result["payload"]["truncated"] is True

    exact_workspace = tmp_path / "exact"
    exact_workspace.mkdir()
    exact = exact_workspace / "History"
    connection = sqlite3.connect(exact)
    connection.executescript(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
        "visit_count INTEGER, last_visit_time INTEGER);"
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);"
        "CREATE TABLE downloads (id INTEGER PRIMARY KEY, current_path TEXT, "
        "target_path TEXT, start_time INTEGER, end_time INTEGER, "
        "received_bytes INTEGER, total_bytes INTEGER, state INTEGER, "
        "danger_type INTEGER, mime_type TEXT, tab_url TEXT, tab_referrer_url TEXT);"
    )
    connection.execute(
        "INSERT INTO urls VALUES (1, 'https://one.example.test/', 'one', 1, 1)"
    )
    for index in range(500):
        connection.execute(
            "INSERT INTO downloads VALUES (?, '', '', ?, ?, 0, 0, 1, 0, '', '', '')",
            (index + 1, index, index),
        )
    connection.commit()
    connection.close()

    exact_result = inspect_browser_history(
        {"path": "History", "limit": 10},
        exact_workspace,
    )
    assert len(exact_result["payload"]["downloads"]) == 500
    assert exact_result["payload"]["truncated"] is False


def test_host_baseline_sudoers_rule_cap_marks_truncation(tmp_path: Path) -> None:
    commands = ", ".join(f"/usr/bin/c{index}" for index in range(135))
    (tmp_path / "sudoers").write_text(
        f"root ALL=(ALL) NOPASSWD: {commands}\n",
        encoding="utf-8",
    )

    result = inspect_host_linux({"path": "sudoers"}, tmp_path)

    rule = result["payload"]["sudoers_files"][0]["rules"][0]
    assert len(rule["commands"]) == 128
    assert result["payload"]["sudoers_files"][0]["truncated"] is True
    assert result["payload"]["truncated"] is True


def test_openapi_schema_diff_and_parameter_caps_do_not_hide_changes(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    def document(properties: dict[str, Any], parameters: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "openapi": "3.0.3",
            "paths": {
                "/x": {
                    "post": {
                        "parameters": parameters,
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": properties,
                                    }
                                }
                            },
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }

    (workspace / "baseline.json").write_text(
        json.dumps(document({}, [])),
        encoding="utf-8",
    )
    (workspace / "candidate.json").write_text(
        json.dumps(
            document(
                {f"p{index}": {"type": "string"} for index in range(65)},
                [],
            )
        ),
        encoding="utf-8",
    )
    diff = inspect_openapi_diff(
        {
            "baseline_path": "baseline.json",
            "candidate_path": "candidate.json",
        },
        workspace,
    )
    schema_changes = [
        item
        for item in diff["payload"]["changes"]
        if item["kind"] == "schema_changed"
    ]
    assert len(schema_changes) == 65
    assert diff["payload"]["truncated"] is False

    parameters = [
        {
            "name": f"p{index}",
            "in": "query",
            "required": False,
            "schema": {"type": "string"},
        }
        for index in range(65)
    ]
    (workspace / "many.json").write_text(
        json.dumps(document({}, parameters)),
        encoding="utf-8",
    )
    normalized = inspect_openapi_diff(
        {"baseline_path": "many.json", "candidate_path": "many.json"},
        workspace,
    )
    operation = next(iter(normalized["payload"]["changed_operations"]), None)
    assert operation is None
    # A same-document projection still reports its structural truncation.
    assert normalized["payload"]["truncated"] is True


def test_sarif_rule_tags_and_asyncapi_security_caps_are_explicit(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "scanner",
                        "rules": [
                            {
                                "id": "R1",
                                "properties": {
                                    "tags": [f"t{index}" for index in range(33)]
                                },
                            }
                        ],
                    }
                },
                "results": [],
            }
        ],
    }
    sarif_result = inspect_sarif({"data": json.dumps(sarif)}, workspace)
    assert len(sarif_result["payload"]["rules"][0]["tags"]) == 32
    assert sarif_result["payload"]["truncated"] is True

    asyncapi = {
        "asyncapi": "2.6.0",
        "components": {
            "securitySchemes": {
                "a": {"type": "http", "scheme": "bearer"},
                "b": {"type": "apiKey", "scheme": ""},
            }
        },
    }
    async_result = inspect_asyncapi(
        {"data": json.dumps(asyncapi), "limit": 1},
        workspace,
    )
    assert len(async_result["payload"]["components"]["security_schemes"]) == 1
    assert async_result["payload"]["truncated"] is True


def test_junit_suite_overflow_does_not_overcount_projected_cases(
    tmp_path: Path,
) -> None:
    document = "<testsuites>" + "".join(
        f'<testsuite name="s{index}"><testcase name="t" /></testsuite>'
        for index in range(257)
    ) + "</testsuites>"

    result = inspect_junit({"data": document, "limit": 5000}, tmp_path)

    assert result["payload"]["suite_count"] == 257
    assert len(result["payload"]["suites"]) == 256
    assert result["payload"]["testcase_count"] == 257
    assert result["payload"]["projected_testcase_count"] == 256
    assert result["payload"]["truncated"] is True


def test_registry_json_secret_value_is_redacted(tmp_path: Path) -> None:
    data = (
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\Fixture]\r\n"
        '"Config"="{\\"password\\":\\"hunter2\\"}"\r\n'
    )
    result = _execute(
        tmp_path,
        run_id="audit-registry-json-secret",
        pack="forensics-artifacts",
        capability_id="forensics.registry.reg.inspect",
        arguments={"data": data},
        task_type="forensics",
    )

    assert result.status == "ok"
    value = result.payload["keys"][0]["values"][0]["value"]
    assert "hunter2" not in value
    assert "[REDACTED]" in value


def test_corrupt_sqlite_is_invalid_argument_not_tool_crash(tmp_path: Path) -> None:
    (tmp_path / "broken.sqlite").write_bytes(b"not a sqlite database")

    result = _execute(
        tmp_path,
        run_id="audit-corrupt-sqlite",
        pack="forensics-browser",
        capability_id="forensics.browser.history.inspect",
        arguments={"path": "broken.sqlite"},
        task_type="forensics",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_openapi_yaml_numeric_keys_and_asyncapi_message_map_edges(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    baseline = """openapi: 3.0.3
paths:
  /x:
    get:
      responses:
        200:
          description: ok
          content:
            application/json:
              schema:
                type: object
                properties:
                  1: {type: string}
"""
    candidate = baseline.replace("1: {type: string}", "1: {type: integer}")
    (workspace / "baseline.yaml").write_text(baseline, encoding="utf-8")
    (workspace / "candidate.yaml").write_text(candidate, encoding="utf-8")

    diff = inspect_openapi_diff(
        {
            "baseline_path": "baseline.yaml",
            "candidate_path": "candidate.yaml",
        },
        workspace,
    )
    assert "response_schema_changed" in diff["payload"]["change_facts"]

    asyncapi = {
        "asyncapi": "3.0.0",
        "operations": {
            "send": {
                "action": "send",
                "messages": {
                    "name": {"payload": {"type": "object"}},
                    "title": {"payload": {"type": "object"}},
                },
            }
        },
    }
    inspected = inspect_asyncapi(
        {"data": json.dumps(asyncapi), "limit": 10},
        workspace,
    )
    assert len(inspected["payload"]["operations"][0]["messages"]) == 2
