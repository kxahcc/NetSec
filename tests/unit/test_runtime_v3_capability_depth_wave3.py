from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
    ArtifactStore,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    build_domain_pack_registry,
)
from agent.tools import capability_pack_support  # noqa: E402
from agent.providers.model_tools import provider_tool_parameters  # noqa: E402
from agent.kernel.arguments import (  # noqa: E402
    CapabilityArgumentError,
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


def test_sqlite_forensics_unknown_table_returns_available_schema(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "history.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    connection.execute("INSERT INTO users VALUES (1, 'alice')")
    connection.commit()
    connection.close()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="sqlite-missing-table",
        capability_id="forensics.sqlite.inspect",
        arguments={
            "path": "history.sqlite",
            "table": "missing_table",
            "include_samples": True,
            "quick_check": True,
        },
        pack="forensics-sqlite",
        task_type="forensics",
    )

    assert result.status == "ok"
    assert result.error_code is None
    assert result.payload["table_found"] is False
    assert result.payload["requested_table"] == "missing_table"
    assert result.payload["quick_check"] == "ok"
    assert "users" in result.payload["available_tables"]
    assert any(item["name"] == "users" for item in result.payload["tables"])


def test_artifact_read_schema_distinguishes_workspace_paths_from_artifact_ids(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    descriptor = next(
        item
        for item in registry.builtin_capability_descriptors
        if item.capability_id == "artifact.read"
    )
    ref = descriptor.input_schema["ref"]
    description = str(ref.get("description") or "")
    assert "artifact_id" in description
    assert "workspace path" in description
    assert "whitebox.file.read" in description
    model_ref = provider_tool_parameters(descriptor.input_schema)["properties"]["ref"]
    assert model_ref.get("description") == description


def test_sqlite_forensics_reports_integrity_and_bounded_exact_row_counts(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "evidence.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT)")
    connection.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    connection.executemany(
        "INSERT INTO accounts (name) VALUES (?)",
        [("alice",), ("bob",)],
    )
    connection.executemany(
        "INSERT INTO notes (body) VALUES (?)",
        [(f"note-{index}",) for index in range(10001)],
    )
    connection.commit()
    connection.close()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="sqlite-integrity-count",
        capability_id="forensics.sqlite.inspect",
        arguments={
            "path": "evidence.sqlite",
            "limit": 1,
            "quick_check": True,
            "integrity_check": True,
            "include_row_counts": True,
        },
        pack="forensics-sqlite",
        task_type="forensics",
    )

    assert result.status == "ok"
    assert result.payload["quick_check"] == "ok"
    assert result.payload["integrity_check"] == "ok"
    tables = {item["name"]: item for item in result.payload["tables"]}
    assert tables["accounts"]["row_count"] == 2
    assert tables["accounts"]["row_count_truncated"] is False
    assert tables["notes"]["row_count"] == 10_000
    assert tables["notes"]["row_count_truncated"] is True


def test_bounded_integer_arguments_are_declared_in_model_visible_schemas(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    expected_bounds = {
        ("workspace.git.log", "limit"): (1, 50),
        ("workspace.git.clone", "depth"): (1, 10),
        ("binary.strings", "limit"): (1, 1000),
        ("ctf.flag.scan", "limit"): (1, 100),
        ("recon.network.expand", "limit"): (1, 4096),
        ("adversarial.telemetry.jsonl", "limit"): (1, 100_000),
        ("api.graphql.inspect", "limit"): (1, 500),
        ("discovery.source.graph", "max_files"): (1, 1000),
        ("discovery.source.graph", "max_nodes"): (1, 5000),
        ("forensics.sqlite.inspect", "limit"): (1, 100),
        ("cloud.terraform.inspect", "limit"): (1, 1000),
        ("repair.project.inspect", "max_files"): (1, 2000),
        ("repair.project.inspect", "limit"): (1, 256),
        ("ad.ldap.ldif.inspect", "limit"): (1, 1000),
        ("pwn.pattern.generate", "length"): (1, 1_000_000),
    }
    descriptors = {
        capability.capability_id: capability
        for pack in registry._packs.values()
        for capability in pack.definition.capabilities
    }

    for (capability_id, argument), (minimum, maximum) in expected_bounds.items():
        descriptor = descriptors[capability_id]
        schema = descriptor.input_schema.get("properties", descriptor.input_schema)
        property_schema = schema[argument]
        assert property_schema.get("minimum") == minimum, (
            capability_id,
            argument,
            property_schema,
        )
        assert property_schema.get("maximum") == maximum, (
            capability_id,
            argument,
            property_schema,
        )
        model_property = provider_tool_parameters(descriptor.input_schema)[
            "properties"
        ][argument]
        assert model_property.get("minimum") == minimum
        assert model_property.get("maximum") == maximum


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


def test_graphql_sdl_retains_directives_and_reports_truncation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    sdl = '''
    schema @link(url: "https://example.invalid/spec") { query: Query }
    directive @auth(role: String = "reader") repeatable on FIELD_DEFINITION | OBJECT | SCHEMA
    type Query @auth(role: "reader") {
      f0: String @auth(role: "one")
      f1: String
      f2: String
      f3: String
      f4: String
    }
    extend schema @link(url: "https://example.invalid/ext")
    '''

    result = _execute(
        registry,
        run_id="graphql-directives",
        capability_id="api.graphql.inspect",
        arguments={"data": sdl, "limit": 3},
        pack="api-graphql",
        task_type="api",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["truncated"] is True
    assert [item["name"] for item in payload["schema_directives"]] == ["link", "link"]
    directive = next(item for item in payload["directives"] if item["name"] == "auth")
    assert directive["repeatable"] is True
    assert directive["locations"] == ["FIELD_DEFINITION", "OBJECT", "SCHEMA"]
    query = next(item for item in payload["types"] if item["name"] == "Query")
    assert query["directives"][0]["name"] == "auth"
    assert len(payload["operations"]["query"]) == 3
    assert (
        payload["operations"]["query"][0]["directives"][0]["name"] == "auth"
    )


def test_graphql_introspection_marks_nested_projection_truncation(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)
    introspection = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {"name": f"f{index}", "type": {"kind": "SCALAR", "name": "String"}}
                            for index in range(5)
                        ],
                    }
                ],
            }
        }
    }

    result = _execute(
        registry,
        run_id="graphql-introspection-truncated",
        capability_id="api.graphql.inspect",
        arguments={"data": json.dumps(introspection), "limit": 2},
        pack="api-graphql",
        task_type="api",
    )

    assert result.status == "ok"
    assert len(result.payload["operations"]["query"]) == 2
    assert len(result.payload["types"][0]["fields"]) == 2
    assert result.payload["truncated"] is True


def test_source_graph_excludes_js_literals_and_declares_analysis_method(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.tools import source_graph_pack

    monkeypatch.setattr(
        source_graph_pack,
        "parse_javascript_tree_sitter",
        lambda *_args, **_kwargs: (None, "lexical fallback forced by test"),
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "app.ts").write_text(
        "// import { ghost } from './ghost'\n"
        "/* function commentFake() {} */\n"
        "const text = \"function stringFake() {}\";\n"
        "const pattern = /function regexFake\\(\\)/;\n"
        "export function real(value: string) { return value; }\n",
        encoding="utf-8",
    )
    (workspace / "pkg").mkdir()
    (workspace / "pkg" / "util.py").write_text(
        "def sink(value):\n    return value\n",
        encoding="utf-8",
    )
    (workspace / "pkg" / "app.py").write_text(
        "def run():\n    from .util import sink\n    return sink(1)\n",
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="source-graph-lexical",
        capability_id="discovery.source.graph",
        arguments={"path": ".", "max_files": 50, "max_nodes": 100},
        pack="whitebox-sourcegraph",
        task_type="whitebox",
    )

    assert result.status == "ok"
    payload = result.payload
    assert {item["name"] for item in payload["symbols"]} >= {"real", "run", "sink"}
    assert not {item["name"] for item in payload["symbols"]} & {
        "fake",
        "stringFake",
        "commentFake",
        "regexFake",
    }
    assert not any(item["target"] == "./ghost" for item in payload["imports"])
    nested = next(
        item
        for item in payload["imports"]
        if item["target"] == "pkg.util.sink"
    )
    assert nested["resolved"] is True
    files = {item["path"]: item for item in payload["files"]}
    assert files["app.ts"]["analysis_method"] == "javascript_lexical_heuristic"
    assert files["app.ts"]["analysis_complete"] is False
    assert files["pkg/app.py"]["analysis_method"] == "python_ast"
    assert payload["analysis_limitations"]


@pytest.mark.skipif(
    importlib.util.find_spec("tree_sitter_language_pack") is None,
    reason="optional capabilities/Tree-sitter dependency is not installed",
)
def test_source_graph_uses_tree_sitter_for_typescript_symbols_imports_and_calls(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "web").mkdir(parents=True)
    (workspace / "web" / "util.ts").write_text(
        "export default function greet() { return helper('x'); }\n"
        "export function helper(value: string) { return value; }\n",
        encoding="utf-8",
    )
    (workspace / "web" / "app.ts").write_text(
        "import greet, { helper as runHelper } from './util';\n"
        "export async function main(x: number): Promise<string> {\n"
        "  const local = () => runHelper(x);\n"
        "  class Box { open() { return x; } go() { return this.open(); } }\n"
        "  const box = new Box();\n"
        "  return greet();\n"
        "}\n",
        encoding="utf-8",
    )
    (workspace / "web" / "loader.cts").write_text(
        "const { helper: localHelper } = require('./util');\n"
        "export function run() { return localHelper('x'); }\n",
        encoding="utf-8",
    )
    (workspace / "web" / "broken.ts").write_text(
        "export function broken( {\n",
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="source-graph-tree-sitter",
        capability_id="discovery.source.graph",
        arguments={"path": "web", "max_files": 20, "max_nodes": 200},
        pack="whitebox-sourcegraph",
        task_type="whitebox",
    )

    assert result.status == "ok"
    payload = result.payload
    files = {item["path"]: item for item in payload["files"]}
    assert files["web/app.ts"]["analysis_method"] == "typescript_tree_sitter"
    assert files["web/app.ts"]["analysis_complete"] is True
    assert files["web/loader.cts"]["analysis_method"] == "typescript_tree_sitter"
    assert files["web/broken.ts"]["analysis_complete"] is False
    assert files["web/broken.ts"]["parse_error"]

    symbols = {item["id"] for item in payload["symbols"]}
    assert {
        "web/util.ts:greet",
        "web/util.ts:helper",
        "web/app.ts:main",
        "web/app.ts:main.local",
        "web/app.ts:main.Box",
        "web/app.ts:main.Box.open",
        "web/app.ts:main.Box.go",
        "web/loader.cts:run",
    } <= symbols

    imports = payload["imports"]
    assert any(
        item["from"] == "web/app.ts"
        and item["alias"] == "runHelper"
        and item["imported"] == "helper"
        and item["resolved_target"] == "web/util.ts"
        for item in imports
    )
    assert any(
        item["from"] == "web/loader.cts"
        and item["kind"] == "require"
        and item["alias"] == "localHelper"
        and item["imported"] == "helper"
        and item["resolved_target"] == "web/util.ts"
        for item in imports
    )

    calls = payload["calls"]
    assert any(
        item["from"] == "web/app.ts:main.local"
        and item["call"] == "runHelper"
        and item["resolved_target"] == "web/util.ts:helper"
        for item in calls
    )
    assert any(
        item["from"] == "web/app.ts:main.Box.go"
        and item["call"] == "this.open"
        and item["resolved_target"] == "web/app.ts:main.Box.open"
        for item in calls
    )
    assert any(
        item["from"] == "web/app.ts:main"
        and item["call"] == "greet"
        and item["resolved_target"] == "web/util.ts:greet"
        for item in calls
    )
    assert any(
        item["from"] == "web/loader.cts:run"
        and item["call"] == "localHelper"
        and item["resolved_target"] == "web/util.ts:helper"
        for item in calls
    )


def test_source_graph_aggregate_bytes_are_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent.tools import source_graph_pack

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    for name in ("a.py", "b.py"):
        (workspace / name).write_text("value = 1\n" * 20, encoding="utf-8")
    monkeypatch.setattr(source_graph_pack, "SOURCE_AGGREGATE_BYTES_LIMIT", 250)
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="source-graph-aggregate-limit",
        capability_id="discovery.source.graph",
        arguments={"path": ".", "max_files": 10, "max_nodes": 100},
        pack="whitebox-sourcegraph",
        task_type="whitebox",
    )

    assert result.status == "ok"
    assert result.payload["truncated"] is True
    assert result.payload["limits"]["aggregate_bytes_limit"] == 250
    assert result.payload["counts"]["files"] == 1


def test_pe_and_macho_caps_report_truncated(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    section_count = 97
    pe = bytearray(0x188 + section_count * 40)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH",
        pe,
        0x84,
        0x8664,
        section_count,
        0,
        0,
        0,
        0xF0,
        0x22,
    )
    optional = 0x98
    struct.pack_into("<H", pe, optional, 0x20B)
    table = optional + 0xF0
    for index in range(section_count):
        struct.pack_into(
            "<8sIIIIIIHHI",
            pe,
            table + index * 40,
            f".s{index}".encode().ljust(8, b"\x00"),
            0x10,
            0x1000 + index * 0x100,
            0,
            0,
            0,
            0,
            0,
            0,
            0x60000020,
        )
    (workspace / "many-sections.exe").write_bytes(pe)

    macho_sections = 257
    macho_section_size = 68
    command_size = 56 + macho_sections * macho_section_size
    macho = bytearray(28 + command_size)
    struct.pack_into(
        "<IIIIIII",
        macho,
        0,
        0xFEEDFACE,
        7,
        3,
        2,
        1,
        command_size,
        0,
    )
    struct.pack_into(
        "<II16sIIIIIIII",
        macho,
        28,
        1,
        command_size,
        b"__TEXT".ljust(16, b"\x00"),
        0x1000,
        0x1000,
        0,
        0x1000,
        7,
        5,
        macho_sections,
        0,
    )
    (workspace / "many-sections.macho").write_bytes(macho)
    registry = build_domain_pack_registry(workspace=workspace)

    pe_result = _execute(
        registry,
        run_id="pe-section-cap",
        capability_id="binary.pe.inspect",
        arguments={"path": "many-sections.exe"},
        pack="binary-formats",
        task_type="reverse",
    )
    macho_result = _execute(
        registry,
        run_id="macho-section-cap",
        capability_id="binary.macho.inspect",
        arguments={"path": "many-sections.macho"},
        pack="binary-formats",
        task_type="reverse",
    )

    assert pe_result.status == "ok"
    assert pe_result.payload["section_count"] == 97
    assert len(pe_result.payload["sections"]) == 96
    assert pe_result.payload["truncated"] is True
    assert macho_result.status == "ok"
    assert len(macho_result.payload["sections"]) == 256
    assert macho_result.payload["truncated"] is True


def test_binary_inline_base64_is_bounded_before_decode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called = False

    def forbidden_decode(*args: Any, **kwargs: Any) -> bytes:
        nonlocal called
        called = True
        raise AssertionError("decode must not run after encoded preflight")

    monkeypatch.setattr(capability_pack_support.base64, "b64decode", forbidden_decode)
    with pytest.raises(CapabilityArgumentError):
        capability_pack_support.load_binary_input(
            {"base64": "A" * 100},
            tmp_path,
            max_bytes=16,
        )
    assert called is False


def test_sqlite_forensics_uses_consistent_backup_for_open_wal(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "live.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, value TEXT)")
    connection.execute("INSERT INTO events VALUES (1, 'checkpointed')")
    connection.commit()
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("INSERT INTO events VALUES (2, 'open-wal-a')")
    connection.execute("INSERT INTO events VALUES (3, 'open-wal-b')")
    connection.commit()
    before = hashlib.sha256(database.read_bytes()).hexdigest()
    registry = build_domain_pack_registry(workspace=workspace)

    try:
        result = _execute(
            registry,
            run_id="sqlite-live-wal",
            capability_id="forensics.sqlite.inspect",
            arguments={"path": "live.sqlite", "include_samples": True},
            pack="forensics-sqlite",
            task_type="forensics",
        )
        after_inspection = hashlib.sha256(database.read_bytes()).hexdigest()
    finally:
        connection.close()

    assert result.status == "ok"
    assert result.payload["snapshot_method"] == "sqlite_backup_api"
    rows = result.payload["tables"][0]["sample_rows"]
    assert [item["id"] for item in rows] == [1, 2, 3]
    assert after_inspection == before


def test_sqlite_forensics_rejects_sidecar_outside_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "history.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE t (id INTEGER)")
    connection.commit()
    connection.close()
    outside = tmp_path / "outside-wal"
    outside.write_bytes(b"external evidence")
    sidecar = workspace / "history.sqlite-wal"
    try:
        os.symlink(outside, sidecar)
    except (NotImplementedError, OSError):
        pytest.skip("symlink creation is unavailable on this host")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="sqlite-sidecar-escape",
        capability_id="forensics.sqlite.inspect",
        arguments={"path": "history.sqlite"},
        pack="forensics-sqlite",
        task_type="forensics",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_sqlite_related_file_boundary_helper_rejects_outside_path(
    tmp_path: Path,
) -> None:
    from agent.runtime.sqlite_snapshot import (
        validate_sqlite_sidecars as _validated_sidecars,
    )

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "history.sqlite-wal").write_bytes(b"external evidence")

    with pytest.raises(CapabilityArgumentError):
        _validated_sidecars(outside / "history.sqlite", workspace)
