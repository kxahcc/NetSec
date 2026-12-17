from __future__ import annotations

import base64
import json
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3 import (  # noqa: E402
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
):
    task = TaskSpec(
        task_id=f"task-{run_id}",
        objective=f"Exercise {capability_id}.",
        task_type=task_type,
        capability_packs=(pack,),
    )
    return registry.execute(
        run_id=run_id,
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave6-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_chromium_history_snapshot_projects_safe_forensic_metadata(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "History"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, current_path TEXT, target_path TEXT, start_time INTEGER, end_time INTEGER, received_bytes INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER, mime_type TEXT, tab_url TEXT, tab_referrer_url TEXT);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT);
        CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT);
        CREATE TABLE logins (origin_url TEXT, username_value TEXT, password_value BLOB);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT);
        """
    )
    connection.execute(
        "INSERT INTO urls VALUES (1, ?, ?, 3, ?)",
        ("https://alice:secret@example.test/path?token=hidden", "Example \"quoted\"", 13_300_000_000_000_000),
    )
    connection.execute("INSERT INTO visits VALUES (1, 1, ?)", (13_300_000_100_000_000,))
    connection.execute(
        "INSERT INTO downloads VALUES (7, '/tmp/a.part', '/tmp/a.bin', ?, ?, 10, 20, 1, 0, 'application/octet-stream', ?, '')",
        (13_300_000_200_000_000, 13_300_000_300_000_000, "https://download.test/file?auth=hidden"),
    )
    connection.execute("INSERT INTO downloads_url_chains VALUES (7, 0, 'https://download.test/file?auth=hidden')")
    connection.execute("INSERT INTO cookies VALUES ('example.test', 'session', 'cookie-secret')")
    connection.execute("INSERT INTO logins VALUES ('https://example.test', 'alice', X'70617373776f7264')")
    connection.execute("INSERT INTO keyword_search_terms VALUES (1, 1, 'security research')")
    connection.commit()
    connection.close()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-chromium-history",
        capability_id="forensics.browser.history.inspect",
        arguments={"path": "History", "limit": 10},
        pack="forensics-browser",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["browser"] == "chromium"
    assert payload["history"]["total_urls"] == 1
    assert payload["history"]["total_visits"] == 1
    assert payload["history"]["recent"][0]["url"] == "https://example.test/path"
    assert payload["history"]["top_hosts"] == {"example.test": 1}
    assert payload["downloads"][0]["url_chain"] == ["https://download.test/file"]
    assert payload["downloads"][0]["tab_url"] == "https://download.test/file"
    assert payload["cookie_record_count"] == 1
    assert payload["login_record_count"] == 1
    assert payload["search_terms"] == ["security research"]
    rendered = json.dumps(payload)
    for secret in ("cookie-secret", "secret@example", "token=hidden", "auth=hidden", "password"):
        assert secret not in rendered


def test_firefox_history_projects_download_annotations_and_cookie_domains(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "places.sqlite"
    connection = sqlite3.connect(database)
    connection.executescript(
        """
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
        CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT);
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute TEXT, content TEXT, dateAdded INTEGER);
        """
    )
    connection.execute(
        "INSERT INTO moz_places VALUES (1, ?, 'Firefox page', 2, ?)",
        ("https://firefox.example/path?q=token", 1_700_000_000_000_000),
    )
    connection.execute("INSERT INTO moz_historyvisits VALUES (1, 1, ?)", (1_700_000_100_000_000,))
    connection.execute("INSERT INTO moz_cookies VALUES ('firefox.example', 'sid', 'secret-cookie')")
    connection.execute(
        "INSERT INTO moz_annos VALUES (1, 1, 'downloads/destinationFileURI', 'file:///home/user/Downloads/report.pdf', ?)",
        (1_700_000_200_000_000,),
    )
    connection.commit()
    connection.close()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-firefox-history",
        capability_id="forensics.browser.history.inspect",
        arguments={"path": "places.sqlite"},
        pack="forensics-browser",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["browser"] == "firefox"
    assert payload["history"]["total_urls"] == 1
    assert payload["history"]["recent"][0]["url"] == "https://firefox.example/path"
    assert payload["cookie_host_counts"] == {"firefox.example": 1}
    assert payload["downloads"][0]["destination_path"] == "/home/user/Downloads/report.pdf"
    assert "secret-cookie" not in json.dumps(payload)
    assert "q=token" not in json.dumps(payload)


def test_browser_history_rejects_unrecognized_sqlite(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = workspace / "other.sqlite"
    connection = sqlite3.connect(database)
    connection.execute("CREATE TABLE notes (value TEXT)")
    connection.commit()
    connection.close()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-browser-invalid",
        capability_id="forensics.browser.history.inspect",
        arguments={"path": "other.sqlite"},
        pack="forensics-browser",
        task_type="forensics",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def _ed25519_blob() -> str:
    key_type = b"ssh-ed25519"
    blob = struct.pack(">I", len(key_type)) + key_type + struct.pack(">I", 32) + bytes(range(32))
    return base64.b64encode(blob).decode("ascii")


def test_linux_host_baseline_inspects_ssh_sudo_keys_accounts_without_secrets(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "etc" / "ssh").mkdir(parents=True)
    (workspace / "etc" / "sudoers.d").mkdir(parents=True)
    (workspace / "root" / ".ssh").mkdir(parents=True)
    (workspace / "etc" / "ssh" / "sshd_config").write_text(
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "PermitEmptyPasswords no\n"
        "MaxAuthTries 6\n"
        "Match User backup\n"
        "PasswordAuthentication no\n",
        encoding="utf-8",
    )
    (workspace / "etc" / "sudoers").write_text(
        "%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n"
        "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app\n"
        "Cmnd_Alias APPCTL = /usr/bin/systemctl *\n",
        encoding="utf-8",
    )
    (workspace / "etc" / "sudoers.d" / "admins").write_text(
        "#include /etc/sudoers\nadmin ALL=(root) SETENV: /usr/bin/*\n",
        encoding="utf-8",
    )
    blob = _ed25519_blob()
    (workspace / "root" / ".ssh" / "authorized_keys").write_text(
        f'from="10.0.0.0/8",no-port-forwarding ssh-ed25519 {blob} restricted-key\n'
        f"ssh-ed25519 {blob} unrestricted-key\n",
        encoding="utf-8",
    )
    (workspace / "etc" / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "toor:x:0:0:toor:/root:/bin/bash\n"
        "svc:x:1000:1000:svc:/home/svc:/usr/sbin/nologin\n",
        encoding="utf-8",
    )
    (workspace / "etc" / "shadow").write_text(
        "root:$6$salt$hashvalue:20000:0:99999:7:::\n"
        "svc:!$6$salt$lockedhash:20000:0:99999:7:::\n"
        "empty::20000:0:99999:7:::\n",
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-host-baseline",
        capability_id="host.linux.config.inspect",
        arguments={"path": "."},
        pack="host-baseline",
        task_type="host",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["recognized"] is True
    sshd = payload["sshd_configs"][0]
    assert sshd["global_first_values"]["permitrootlogin"] == "yes"
    assert sshd["max_auth_tries"] == 6
    assert {"root_login_enabled", "password_authentication_enabled", "high_max_auth_tries"} <= set(sshd["signals"])
    assert any(item["context"] == "match:User backup" for item in sshd["directives"])
    sudoers = next(item for item in payload["sudoers_files"] if item["path"].endswith("etc/sudoers"))
    assert sudoers["rules"][0]["tags"] == ["NOPASSWD"]
    assert sudoers["rules"][0]["commands"] == ["ALL"]
    assert {"nopasswd", "all_commands", "runas_all"} <= set(sudoers["rules"][0]["signals"])
    assert any(item["kind"] == "cmnd_alias" for item in sudoers["aliases"])
    keys = payload["authorized_keys_files"][0]["keys"]
    assert keys[0]["fingerprint"].startswith("SHA256:")
    assert keys[0]["bits"] == 256
    assert keys[0]["restricted"] is True
    assert "from" in keys[0]["options"]
    assert keys[1]["restricted"] is False
    passwd = payload["passwd_files"][0]
    assert passwd["signals"].count("uid0_non_root") == 1
    shadow = payload["shadow_files"][0]
    assert shadow["accounts"][0]["hash_algorithm"] == "sha512crypt"
    assert shadow["accounts"][1]["hash_algorithm"] == "locked"
    assert shadow["accounts"][2]["hash_algorithm"] == "empty"
    rendered = json.dumps(payload)
    assert "hashvalue" not in rendered
    assert "lockedhash" not in rendered
    assert blob not in rendered


def test_linux_host_baseline_reports_absent_files_without_error(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-host-empty",
        capability_id="host.linux.config.inspect",
        arguments={"path": "."},
        pack="host-baseline",
        task_type="host",
    )

    assert result.status == "ok"
    assert result.payload["recognized"] is False
    assert result.payload["issues"]


def test_grpc_proto_contract_projects_services_streaming_fields_and_http(
    tmp_path: Path,
) -> None:
    proto = '''
    syntax = "proto3";
    package acme.v1;
    import public "google/api/annotations.proto";
    // comment with service Fake {}
    message User {
      string id = 1;
      repeated string roles = 2;
      map<string, string> labels = 3;
      oneof contact {
        string email = 4;
        string phone = 5;
      }
      message Address { string city = 1; }
    }
    enum Status { UNKNOWN = 0; ACTIVE = 1; }
    service UserService {
      option deprecated = true;
      rpc GetUser (GetUserRequest) returns (User) {
        option (google.api.http) = { get: "/v1/users/{id}" body: "*" };
      }
      rpc WatchUsers (stream WatchRequest) returns (stream User);
    }
    '''
    registry = build_domain_pack_registry(workspace=tmp_path)

    result = _execute(
        registry,
        run_id="wave6-proto",
        capability_id="api.grpc.proto.inspect",
        arguments={"data": proto},
        pack="api-contract",
        task_type="api",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["syntax"] == "proto3"
    assert payload["package"] == "acme.v1"
    assert payload["imports"][0] == {"path": "google/api/annotations.proto", "modifier": "public"}
    service = payload["services"][0]
    assert service["full_name"] == "acme.v1.UserService"
    get_user = service["rpcs"][0]
    assert get_user["request_type"] == "GetUserRequest"
    assert get_user["response_type"] == "User"
    assert get_user["client_streaming"] is False
    assert get_user["http"] == {"get": "/v1/users/{id}", "body": "*"}
    watch = service["rpcs"][1]
    assert watch["client_streaming"] is True
    assert watch["server_streaming"] is True
    user = next(item for item in payload["messages"] if item["full_name"] == "acme.v1.User")
    fields = {item["name"]: item for item in user["fields"]}
    assert fields["roles"]["label"] == "repeated"
    assert fields["labels"]["type"] == "map<string,string>"
    assert fields["email"]["label"] == "oneof:contact"
    assert payload["enums"][0]["values"] == [
        {"name": "UNKNOWN", "number": "0"},
        {"name": "ACTIVE", "number": "1"},
    ]


def test_grpc_proto_rejects_malformed_source(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)

    result = _execute(
        registry,
        run_id="wave6-proto-invalid",
        capability_id="api.grpc.proto.inspect",
        arguments={"data": "syntax = 'proto3'; message Broken { string id = 1;"},
        pack="api-contract",
        task_type="api",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_openapi_diff_projects_operation_security_parameter_and_schema_facts(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    baseline = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example/v1"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id", "email"],
                                        "properties": {
                                            "id": {"type": "string"},
                                            "email": {"type": "string"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/admin": {"post": {"responses": {"201": {"description": "created"}}}},
            "/legacy": {"post": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    candidate = {
        "openapi": "3.1.0",
        "servers": [{"url": "https://api-v2.example"}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/{id}": {
                "get": {
                    "deprecated": True,
                    "security": [],
                    "parameters": [
                        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "tenant", "in": "query", "required": True, "schema": {"type": "string"}},
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["id"],
                                        "properties": {
                                            "id": {"type": "string"},
                                            "age": {"type": "integer"},
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            },
            "/legacy": {"post": {"responses": {}}},
            "/orders": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    (workspace / "baseline.yaml").write_text(yaml.safe_dump(baseline), encoding="utf-8")
    (workspace / "candidate.yaml").write_text(yaml.safe_dump(candidate), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-openapi-diff",
        capability_id="api.openapi.diff",
        arguments={"baseline_path": "baseline.yaml", "candidate_path": "candidate.yaml"},
        pack="api-contract",
        task_type="api",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["added_operations"] == ["GET /orders"]
    assert payload["removed_operations"] == ["POST /admin"]
    facts = set(payload["change_facts"])
    assert {
        "global_servers_changed",
        "operation_security_removed",
        "required_parameter_added",
        "success_response_removed",
        "operation_deprecated",
        "response_schema_changed",
    } <= facts
    changed = {item["operation"]: item for item in payload["changed_operations"]}
    assert "required_parameter_added" in changed["GET /users/{id}"]["facts"]
    assert "success_response_removed" in changed["POST /legacy"]["facts"]
    assert any(
        str(change.get("path") or "").endswith("property_removed")
        for change in changed["GET /users/{id}"]["changes"]
    )


def test_openapi_diff_and_proto_limits_report_truncation(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    baseline = {
        "openapi": "3.0.3",
        "paths": {
            "/a": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/b": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    (workspace / "baseline.yaml").write_text(yaml.safe_dump(baseline), encoding="utf-8")
    (workspace / "candidate.yaml").write_text(yaml.safe_dump(baseline), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    openapi = _execute(
        registry,
        run_id="wave6-openapi-truncated",
        capability_id="api.openapi.diff",
        arguments={"baseline_path": "baseline.yaml", "candidate_path": "candidate.yaml", "limit": 1},
        pack="api-contract",
        task_type="api",
    )
    proto = _execute(
        registry,
        run_id="wave6-proto-truncated",
        capability_id="api.grpc.proto.inspect",
        arguments={
            "data": "syntax='proto3'; message A { string x=1; } message B { string y=1; }",
            "limit": 1,
        },
        pack="api-contract",
        task_type="api",
    )

    assert openapi.status == "ok"
    assert openapi.payload["truncated"] is True
    assert proto.status == "ok"
    assert proto.payload["truncated"] is True
    assert len(proto.payload["messages"]) == 1


def test_asyncapi_inspection_projects_servers_channels_and_message_schemas(
    tmp_path: Path,
) -> None:
    document = {
        "asyncapi": "2.6.0",
        "id": "urn:example:events",
        "defaultContentType": "application/json",
        "servers": {
            "production": {
                "url": "wss://broker.example:8443",
                "protocol": "wss",
                "security": [{"bearer": []}],
                "variables": {"env": {"default": "prod"}},
            }
        },
        "channels": {
            "user/signedup": {
                "subscribe": {
                    "operationId": "onUserSignedUp",
                    "message": {
                        "name": "UserSignedUp",
                        "payload": {
                            "type": "object",
                            "required": ["id"],
                            "properties": {
                                "id": {"type": "string"},
                                "email": {"type": "string", "format": "email"},
                            },
                        },
                    },
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearer": {"type": "http", "scheme": "bearer"}
            }
        },
    }
    registry = build_domain_pack_registry(workspace=tmp_path)

    result = _execute(
        registry,
        run_id="wave6-asyncapi",
        capability_id="api.asyncapi.inspect",
        arguments={"data": json.dumps(document)},
        pack="api-contract",
        task_type="api",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["version"] == "2.6.0"
    assert payload["servers"][0]["protocol"] == "wss"
    assert payload["servers"][0]["security"] == ["bearer"]
    channel = payload["channels"][0]
    assert channel["name"] == "user/signedup"
    operation = channel["operations"][0]
    assert operation["operation_id"] == "onUserSignedUp"
    message = operation["messages"][0]
    assert message["name"] == "UserSignedUp"
    assert set(message["payload"]["properties"]) == {"id", "email"}
    assert payload["components"]["security_schemes"][0]["scheme"] == "bearer"


def test_asyncapi_inspection_supports_v3_top_level_operations(tmp_path: Path) -> None:
    document = {
        "asyncapi": "3.0.0",
        "channels": {"events": {"address": "events.created"}},
        "operations": {
            "sendEvent": {
                "action": "send",
                "channel": {"$ref": "#/channels/events"},
                "messages": [{"name": "Event", "payload": {"type": "object"}}],
            }
        },
    }
    registry = build_domain_pack_registry(workspace=tmp_path)

    result = _execute(
        registry,
        run_id="wave6-asyncapi-v3",
        capability_id="api.asyncapi.inspect",
        arguments={"data": json.dumps(document)},
        pack="api-contract",
        task_type="api",
    )

    assert result.status == "ok"
    assert result.payload["channels"][0]["address"] == "events.created"
    operation = result.payload["operations"][0]
    assert operation["action"] == "send"
    assert operation["messages"][0]["name"] == "Event"


def _elf_note(name: str, note_type: int, desc: bytes) -> bytes:
    name_bytes = name.encode("ascii") + b"\x00"
    header = struct.pack("<III", len(name_bytes), len(desc), note_type)
    return (
        header
        + name_bytes.ljust((len(name_bytes) + 3) & ~3, b"\x00")
        + desc.ljust((len(desc) + 3) & ~3, b"\x00")
    )


def _x86_64_core_dump() -> bytes:
    prstatus = bytearray(336)
    struct.pack_into("<h", prstatus, 12, 11)
    struct.pack_into("<i", prstatus, 32, 4242)
    registers = [0] * 27
    registers[4] = 0x7FFFFFFFE000
    registers[10] = 0x2A
    registers[16] = 0x40123A
    registers[19] = 0x7FFFFFFFD8F0
    struct.pack_into("<27Q", prstatus, 112, *registers)
    siginfo = bytearray(128)
    struct.pack_into("<iii", siginfo, 0, 11, 0, 1)
    struct.pack_into("<Q", siginfo, 16, 0)
    nt_file = struct.pack(
        "<QQQQQ", 1, 4096, 0x400000, 0x401000, 0
    ) + b"/tmp/crash-demo\x00"
    notes = (
        _elf_note("CORE", 1, bytes(prstatus))
        + _elf_note("CORE", 0x53494749, bytes(siginfo))
        + _elf_note("CORE", 0x46494C45, nt_file)
    )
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
        2,
        64,
        0,
        0,
    )
    note_offset = 0x1000
    program_headers = struct.pack(
        "<IIQQQQQQ", 4, 4, note_offset, 0, 0, len(notes), len(notes), 4
    ) + struct.pack(
        "<IIQQQQQQ", 1, 5, note_offset, 0x400000, 0, len(notes), 0x1000, 0x1000
    )
    image = bytearray(note_offset + len(notes))
    image[:64] = header
    image[64:64 + len(program_headers)] = program_headers
    image[note_offset:] = notes
    return bytes(image)


def test_elf_core_inspection_projects_registers_signal_and_file_mappings(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "core.demo").write_bytes(_x86_64_core_dump())
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-core",
        capability_id="pwn.core.inspect",
        arguments={"path": "core.demo"},
        pack="pwn-core",
        task_type="pwn",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["architecture"] == "x86_64"
    assert payload["segments"][0]["permissions"] == "r-x"
    thread = payload["threads"][0]
    assert thread["pid"] == 4242
    assert thread["registers"]["rip"] == "0x40123a"
    assert thread["registers"]["rsp"] == "0x7fffffffd8f0"
    assert payload["siginfo"]["signal_name"] == "SIGSEGV"
    assert payload["siginfo"]["fault_address"] == "0x0"
    assert payload["file_mappings"][0]["path"] == "/tmp/crash-demo"
    assert payload["facts"]["fault_address_in_file_mapping"] is False
    assert payload["facts"]["register_decoder"] == "supported"


def test_elf_core_inspection_rejects_non_core_input(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "not-core.bin").write_bytes(b"not-an-elf")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave6-core-invalid",
        capability_id="pwn.core.inspect",
        arguments={"path": "not-core.bin"},
        pack="pwn-core",
        task_type="pwn",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT
