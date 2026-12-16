from __future__ import annotations

import base64
import hashlib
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
    ArtifactStore,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _execute(
    registry,
    *,
    run_id: str,
    capability_id: str,
    arguments: dict[str, Any],
    pack: str,
    task_type: str,
    step: int = 0,
):
    task = TaskSpec(
        task_id=f"task-{run_id}",
        objective=f"Exercise {capability_id}.",
        task_type=task_type,
        capability_packs=(pack,),
    )
    return registry.execute(
        run_id=run_id,
        step=step,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave3-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def _pe_fixture() -> bytes:
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1020)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<I", data, optional + 32, 0x1000)
    struct.pack_into("<I", data, optional + 36, 0x200)
    struct.pack_into("<I", data, optional + 56, 0x3000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<H", data, optional + 70, 0x8160)
    struct.pack_into("<I", data, optional + 108, 2)
    struct.pack_into("<II", data, optional + 112, 0x2000, 0x40)
    struct.pack_into("<II", data, optional + 120, 0x2100, 0x80)
    section = optional + 0xF0
    struct.pack_into(
        "<8sIIIIIIHHI",
        data,
        section,
        b".text\x00\x00\x00",
        0x100,
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    data[0x200:0x300] = bytes(range(256))
    return bytes(data)


def _macho_fixture() -> bytes:
    segment_name = b"__TEXT" + b"\x00" * 10
    segment = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        segment_name,
        0x100000000,
        0x1000,
        0,
        0x200,
        7,
        5,
        0,
        0,
    )
    uuid_command = struct.pack("<II16s", 0x1B, 24, bytes(range(16)))
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_size = 24 + len(dylib_name)
    dylib_size += (-dylib_size) % 8
    dylib = (
        struct.pack("<IIIIII", 0x0C, dylib_size, 24, 0, 0x10000, 0x10000)
        + dylib_name
    ).ljust(dylib_size, b"\x00")
    commands_size = len(segment) + len(uuid_command) + len(dylib)
    header = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,
        0x01000007,
        3,
        2,
        3,
        commands_size,
        0x200000,
        0,
    )
    return header + segment + uuid_command + dylib


def test_graphql_sdl_and_introspection_are_real_schema_evidence(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    sdl = """
    schema { query: Query mutation: Mutation }
    type Query {
      user(id: ID!, includeInactive: Boolean = false): User
      legacyStatus: String @deprecated(reason: "use statusV2")
    }
    type Mutation { updateUser(input: UpdateUserInput!): User! }
    input UpdateUserInput { id: ID!, name: String }
    enum Role { ADMIN USER @deprecated(reason: "legacy") }
    type User { id: ID! name: String role: Role }
    """
    introspection = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "user",
                                "args": [
                                    {
                                        "name": "id",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "ofType": {"kind": "SCALAR", "name": "ID"},
                                        },
                                    }
                                ],
                                "type": {"kind": "OBJECT", "name": "User"},
                                "isDeprecated": False,
                            }
                        ],
                    },
                    {
                        "kind": "ENUM",
                        "name": "Role",
                        "enumValues": [
                            {"name": "ADMIN", "isDeprecated": False},
                        ],
                    },
                ],
            }
        }
    }

    parsed_sdl = _execute(
        registry,
        run_id="graphql-sdl",
        capability_id="api.graphql.inspect",
        arguments={"data": sdl},
        pack="api-graphql",
        task_type="api",
    )
    parsed_json = _execute(
        registry,
        run_id="graphql-json",
        capability_id="api.graphql.inspect",
        arguments={"data": json.dumps(introspection)},
        pack="api-graphql",
        task_type="api",
    )

    assert parsed_sdl.status == "ok"
    assert parsed_sdl.payload["format"] == "sdl"
    assert parsed_sdl.payload["roots"] == {
        "query": "Query",
        "mutation": "Mutation",
    }
    assert [item["name"] for item in parsed_sdl.payload["operations"]["query"]] == [
        "user",
        "legacyStatus",
    ]
    assert parsed_sdl.payload["operations"]["query"][0]["arguments"][0]["type"] == "ID!"
    assert any(
        item["name"] == "legacyStatus"
        for item in parsed_sdl.payload["deprecated"]
    )
    assert parsed_json.status == "ok"
    assert parsed_json.payload["format"] == "introspection_json"
    assert parsed_json.payload["operations"]["query"][0]["arguments"][0]["type"] == "ID!"
    assert parsed_json.payload["types"][1]["kind"] == "ENUM"


def test_source_graph_resolves_python_imports_calls_and_javascript_modules(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "pkg").mkdir(parents=True)
    (workspace / "web").mkdir()
    (workspace / "pkg" / "util.py").write_text(
        "def sink(value):\n    return value\n",
        encoding="utf-8",
    )
    (workspace / "pkg" / "app.py").write_text(
        "from .util import sink\n\ndef run(payload):\n    return sink(payload)\n",
        encoding="utf-8",
    )
    (workspace / "web" / "util.ts").write_text(
        "export function helper(value: string) { return value; }\n",
        encoding="utf-8",
    )
    (workspace / "web" / "app.ts").write_text(
        "import { helper } from './util';\nhelper('x');\n",
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    observation = _execute(
        registry,
        run_id="source-graph",
        capability_id="discovery.source.graph",
        arguments={"path": ".", "max_files": 50, "max_nodes": 200},
        pack="whitebox-sourcegraph",
        task_type="whitebox",
    )

    assert observation.status == "ok"
    payload = observation.payload
    assert payload["counts"]["files"] >= 4
    assert any(item["id"] == "pkg.util:sink" for item in payload["symbols"])
    assert any(
        item["from"] == "pkg.app"
        and item["resolved_target"] == "pkg.util:sink"
        for item in payload["imports"]
    )
    assert any(
        item["from"] == "pkg.app:run"
        and item["resolved_target"] == "pkg.util:sink"
        for item in payload["calls"]
    )
    assert any(
        item["from"] == "web/app.ts"
        and item["resolved_target"] == "web/util.ts"
        for item in payload["imports"]
    )


def test_source_graph_rejects_oversized_source_as_structured_file_error(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "oversized.py").write_text(
        "x = 1\n" * 400_000,
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    observation = _execute(
        registry,
        run_id="source-graph-oversized",
        capability_id="discovery.source.graph",
        arguments={"path": "."},
        pack="whitebox-sourcegraph",
        task_type="whitebox",
    )

    assert observation.status == "ok"
    assert observation.payload["files"][0]["parse_error"].startswith(
        "file exceeds"
    )
    assert observation.payload["symbols"] == []


def test_pe_and_macho_parsers_return_structural_metadata(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "sample.exe").write_bytes(_pe_fixture())
    (workspace / "sample.macho").write_bytes(_macho_fixture())
    registry = build_domain_pack_registry(workspace=workspace)

    pe = _execute(
        registry,
        run_id="pe-inspect",
        capability_id="binary.pe.inspect",
        arguments={"path": "sample.exe"},
        pack="binary-formats",
        task_type="reverse",
    )
    macho = _execute(
        registry,
        run_id="macho-inspect",
        capability_id="binary.macho.inspect",
        arguments={"path": "sample.macho"},
        pack="binary-formats",
        task_type="reverse",
    )

    assert pe.status == "ok"
    assert pe.payload["recognized"] is True
    assert pe.payload["valid"] is True
    assert pe.payload["machine"] == "x86_64"
    assert pe.payload["sections"][0]["name"] == ".text"
    assert "execute" in pe.payload["sections"][0]["flags"]
    assert "nx_compat" in pe.payload["dll_characteristics"]
    assert pe.payload["data_directories"][0]["name"] == "export"

    assert macho.status == "ok"
    assert macho.payload["recognized"] is True
    assert macho.payload["valid"] is True
    assert macho.payload["bits"] == 64
    assert macho.payload["cputype"] == "x86_64"
    assert macho.payload["segments"][0]["name"] == "__TEXT"
    assert macho.payload["dylibs"][0]["path"] == "/usr/lib/libSystem.B.dylib"
    assert macho.payload["uuid"] == "00010203-0405-0607-0809-0a0b0c0d0e0f"


def test_binary_format_parser_accepts_inline_base64(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    observation = _execute(
        registry,
        run_id="pe-inline",
        capability_id="binary.pe.inspect",
        arguments={"base64": base64.b64encode(_pe_fixture()).decode("ascii")},
        pack="binary-formats",
        task_type="reverse",
    )
    assert observation.status == "ok"
    assert observation.payload["recognized"] is True


def test_sqlite_forensics_uses_an_isolated_copy_and_bounds_samples(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "history.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, payload BLOB)")
    connection.execute("INSERT INTO users VALUES (?, ?, ?)", (1, "alice", b"secret-bytes"))
    connection.execute("CREATE VIEW user_names AS SELECT name FROM users")
    connection.commit()
    connection.close()
    before_hash = hashlib.sha256(database.read_bytes()).hexdigest()
    before_entries = sorted(path.name for path in workspace.iterdir())
    registry = build_domain_pack_registry(workspace=workspace)

    observation = _execute(
        registry,
        run_id="sqlite-inspect",
        capability_id="forensics.sqlite.inspect",
        arguments={
            "path": "history.sqlite",
            "table": "users",
            "limit": 1,
            "quick_check": True,
        },
        pack="forensics-sqlite",
        task_type="forensics",
    )

    assert observation.status == "ok"
    assert observation.payload["quick_check"] == "ok"
    table = observation.payload["tables"][0]
    assert table["name"] == "users"
    assert [column["name"] for column in table["columns"]] == ["id", "name", "payload"]
    assert table["sample_rows"][0]["name"] == "alice"
    assert table["sample_rows"][0]["payload"]["encoding"] == "base64"
    assert observation.payload["views"][0]["name"] == "user_names"
    assert hashlib.sha256(database.read_bytes()).hexdigest() == before_hash
    assert sorted(path.name for path in workspace.iterdir()) == before_entries


def test_wave3_pack_errors_are_structured_and_tool_runtime_captures_evidence(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    invalid = _execute(
        registry,
        run_id="graphql-missing",
        capability_id="api.graphql.inspect",
        arguments={},
        pack="api-graphql",
        task_type="api",
    )
    assert invalid.error_code == ActionErrorCode.INVALID_ARGUMENT

    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave3-tool-runtime",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-wave3-evidence",
        objective="Capture wave3 capability output as evidence.",
        task_type="api",
        capability_packs=("api-graphql",),
    )
    observed = runtime.execute(
        run_id="wave3-tool-runtime",
        step=0,
        task=task,
        capability_id="api.graphql.inspect",
        arguments={"data": "type Query { ping: Boolean }"},
    )
    assert observed.status == "ok"
    assert observed.artifact_refs
    assert observed.evidence_refs
    assert observed.payload["artifact_ids"][0] == observed.artifact_refs[0].artifact_id


def test_wave3_packs_are_searchable_and_activate_inside_the_ceiling(
    tmp_path: Path,
) -> None:
    allowed = (
        "api-graphql",
        "whitebox-sourcegraph",
        "binary-formats",
        "forensics-sqlite",
    )
    registry = build_domain_pack_registry(
        workspace=tmp_path,
        allowed_pack_ids=allowed,
    )
    task = TaskSpec(
        task_id="task-wave3-discovery",
        objective="Discover a schema analysis capability.",
        task_type="api",
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="wave3-discovery",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
    )

    search = registry.execute(
        run_id="wave3-discovery",
        step=0,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={"query": "GraphQL schema analysis"},
    )
    active = {
        item.capability_id for item in registry.capabilities_for_task(task)
    }

    assert search.status == "ok"
    assert "api-graphql" in search.payload["activated_packs"]
    assert "api.graphql.inspect" in active
