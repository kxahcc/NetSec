from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import (  # noqa: E402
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
            environment_id="wave7-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def _nmap_xml(host_count: int = 2) -> str:
    hosts = []
    for index in range(host_count):
        address = f"10.0.0.{10 + index}"
        status = "up" if index == 0 else "down"
        ports = ""
        if index == 0:
            ports = """
      <ports>
        <port protocol="tcp" portid="443">
          <state state="open" reason="syn-ack" reason_ttl="64" />
          <service name="https" product="nginx" version="1.24.0" extrainfo="tls" method="probed" conf="10" />
          <script id="ssl-cert" output="subject=example.test url=https://alice:supersecret@example.test/path?token=hidden password=hunter2" />
        </port>
        <port protocol="tcp" portid="22">
          <state state="open" reason="syn-ack" reason_ttl="64" />
          <service name="ssh" product="OpenSSH" version="9.6" method="probed" conf="10" />
        </port>
        <port protocol="udp" portid="53">
          <state state="filtered" reason="no-response" reason_ttl="0" />
          <service name="domain" method="table" conf="3" />
        </port>
      </ports>"""
        hosts.append(
            f"""
    <host starttime="1700000000" endtime="1700000002">
      <status state="{status}" reason="syn-ack" />
      <address addr="{address}" addrtype="ipv4" vendor="Example Vendor" />
      <hostnames><hostname name="host{index}.example.test" type="PTR" /></hostnames>
      {ports}
      <os><osmatch name="Linux 5.x" accuracy="92" /></os>
    </host>"""
        )
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV" start="1700000000" version="7.94" xmloutputversion="1.05">
  <runstats>
    <finished time="1700000010" timestr="2023-11-14 22:13:30" elapsed="10.00" summary="Nmap done" exit="success" />
    <hosts up="1" down="{max(host_count - 1, 0)}" total="{host_count}" />
  </runstats>
  {''.join(hosts)}
</nmaprun>"""


def _sarif_document(result_count: int = 1) -> dict[str, Any]:
    results = []
    for index in range(result_count):
        results.append(
            {
                "ruleId": "NETSEC001",
                "ruleIndex": 0,
                "kind": "fail",
                "level": "error",
                "message": {
                    "text": "Unsafe flow password=hunter2 at https://alice:topsecret@example.test/a?token=hidden"
                },
                "partialFingerprints": {"primary": f"fingerprint-{index}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/app.py", "uriBaseId": "SRCROOT"},
                            "region": {"startLine": 12, "startColumn": 3, "endLine": 12, "endColumn": 20},
                        },
                        "message": {"text": "source value enters sink"},
                    }
                ],
                "codeFlows": [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    {
                                        "location": {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "src/app.py"},
                                                "region": {"startLine": 12},
                                            },
                                            "message": {"text": "tainted source"},
                                        }
                                    },
                                    {
                                        "location": {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "src/db.py"},
                                                "region": {"startLine": 44},
                                            },
                                            "message": {"text": "query sink"},
                                        }
                                    },
                                ]
                            }
                        ]
                    }
                ],
                "suppressions": [{"kind": "external", "status": "underReview"}],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Example Scanner",
                        "version": "1.2.3",
                        "informationUri": "https://scanner.example.test",
                        "rules": [
                            {
                                "id": "NETSEC001",
                                "name": "UnsafeFlow",
                                "shortDescription": {"text": "Flow reaches sensitive sink"},
                                "defaultConfiguration": {"level": "error"},
                                "helpUri": "https://rules.example.test/NETSEC001",
                                "properties": {"tags": ["security", "dataflow"]},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def _osv_batch(record_count: int = 1) -> dict[str, Any]:
    vulns = []
    for index in range(record_count):
        vulns.append(
            {
                "schema_version": "1.6.0",
                "id": f"OSV-2026-{index + 1}",
                "aliases": [f"CVE-2026-{1000 + index}"],
                "related": ["GHSA-related"],
                "summary": "Example dependency issue",
                "details": "Reachable parser bug; password=hunter2; https://bob:secret@example.test/path?token=hidden",
                "published": "2026-01-01T00:00:00Z",
                "modified": "2026-01-02T00:00:00Z",
                "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "affected": [
                    {
                        "package": {
                            "ecosystem": "PyPI",
                            "name": "fixture-package",
                            "purl": "pkg:pypi/fixture-package",
                        },
                        "ranges": [
                            {
                                "type": "SEMVER",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "2.0.1"},
                                ],
                            }
                        ],
                        "versions": ["0.1.0", "1.0.0", "2.0.0"],
                    }
                ],
                "references": [
                    {"type": "ADVISORY", "url": "https://advisory.example.test/osv?token=hidden"},
                    {"type": "WEB", "url": "https://user:pass@example.test/detail"},
                ],
                "credits": [{"name": "Researcher", "type": "FINDER"}],
                "database_specific": {"severity": "HIGH"},
            }
        )
    return {"vulns": vulns}


def _registry_bytes() -> bytes:
    text = (
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\Example]\r\n"
        "@=\"Default value\"\r\n"
        "\"DisplayName\"=\"Acme\"\r\n"
        "\"ApiToken\"=\"top-secret-token\"\r\n"
        "\"Enabled\"=dword:00000001\r\n"
        "\"Command\"=hex(2):25,00,53,00,59,00,53,00,54,00,45,00,4d,00,25,00,00,00\r\n"
        "\"Flags\"=hex(7):4f,00,6e,00,65,00,00,00,54,00,77,00,6f,00,00,00,00,00\r\n"
        "\"Binary\"=hex:01,02,03,04,05\r\n"
        "\"Empty\"=-\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\Example\\Deleted]\r\n"
        "\"Nested\"=\"value\"\r\n"
    )
    return b"\xff\xfe" + text.encode("utf-16-le")


def test_nmap_xml_projects_hosts_ports_services_and_redacts_script_secrets(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "scan.xml").write_text(_nmap_xml(2), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-nmap",
        capability_id="recon.nmap.xml.inspect",
        arguments={"path": "scan.xml"},
        pack="recon-results",
        task_type="recon",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["scanner"] == "nmap"
    assert payload["scanner_version"] == "7.94"
    assert payload["source_host_count"] == 2
    assert payload["projected_host_count"] == 2
    assert payload["open_port_count"] == 2
    assert payload["projected_port_count"] == 3
    host = payload["hosts"][0]
    assert host["status"]["state"] == "up"
    assert host["addresses"][0] == {
        "address": "10.0.0.10",
        "type": "ipv4",
        "vendor": "Example Vendor",
    }
    assert host["hostnames"][0]["name"] == "host0.example.test"
    assert host["ports"][0]["port"] == 443
    assert host["ports"][0]["service"]["product"] == "nginx"
    assert host["os_matches"][0]["name"] == "Linux 5.x"
    assert payload["runstats"]["hosts"]["total"] == 2
    assert payload["runstats"]["finished"]["exit"] == "success"
    rendered = json.dumps(payload)
    for secret in ("supersecret", "token=hidden", "hunter2"):
        assert secret not in rendered
    assert "[REDACTED]" in host["ports"][0]["scripts"][0]["output"]


def test_nmap_xml_reports_host_projection_truncation(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "scan.xml").write_text(_nmap_xml(4), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-nmap-limit",
        capability_id="recon.nmap.xml.inspect",
        arguments={"path": "scan.xml", "limit": 2},
        pack="recon-results",
        task_type="recon",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["source_host_count"] == 4
    assert payload["projected_host_count"] == 2
    assert len(payload["hosts"]) == 2
    assert payload["truncated"] is True


def test_xml_capabilities_reject_doctype_entities_and_wrong_roots(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(workspace=workspace)

    doctype = _execute(
        registry,
        run_id="wave7-nmap-doctype",
        capability_id="recon.nmap.xml.inspect",
        arguments={"data": '<!DOCTYPE x [<!ENTITY y "z">]><nmaprun />'},
        pack="recon-results",
        task_type="recon",
    )
    wrong = _execute(
        registry,
        run_id="wave7-nmap-wrong-root",
        capability_id="recon.nmap.xml.inspect",
        arguments={"data": "<not-nmap />"},
        pack="recon-results",
        task_type="recon",
    )

    assert doctype.error_code == ActionErrorCode.INVALID_ARGUMENT
    assert wrong.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_sarif_inspection_projects_rules_locations_codeflows_and_suppressions(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "report.sarif").write_text(
        json.dumps(_sarif_document(1)), encoding="utf-8"
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-sarif",
        capability_id="vuln.sarif.inspect",
        arguments={"path": "report.sarif"},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["version"] == "2.1.0"
    assert payload["run_count"] == 1
    assert payload["total_results"] == 1
    assert payload["rules"][0]["id"] == "NETSEC001"
    assert payload["rules"][0]["tags"] == ["dataflow", "security"]
    item = payload["results"][0]
    assert item["rule_id"] == "NETSEC001"
    assert item["level"] == "error"
    assert item["locations"][0]["uri"] == "src/app.py"
    assert item["locations"][0]["region"]["start_line"] == 12
    assert item["code_flows"][0][1]["uri"] == "src/db.py"
    assert item["suppressions"][0]["kind"] == "external"
    assert item["partial_fingerprint_keys"] == ["primary"]
    assert "verdict" not in item
    rendered = json.dumps(payload)
    for secret in ("topsecret", "token=hidden", "hunter2"):
        assert secret not in rendered
    assert "[REDACTED]" in item["message"]


def test_sarif_and_osv_report_projection_truncation_and_schema_errors(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "report.sarif").write_text(
        json.dumps(_sarif_document(3)), encoding="utf-8"
    )
    (workspace / "osv.json").write_text(
        json.dumps(_osv_batch(3)), encoding="utf-8"
    )
    registry = build_domain_pack_registry(workspace=workspace)

    sarif = _execute(
        registry,
        run_id="wave7-sarif-limit",
        capability_id="vuln.sarif.inspect",
        arguments={"path": "report.sarif", "limit": 1},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )
    osv = _execute(
        registry,
        run_id="wave7-osv-limit",
        capability_id="supply_chain.osv.inspect",
        arguments={"path": "osv.json", "limit": 1},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )
    bad = _execute(
        registry,
        run_id="wave7-sarif-bad-version",
        capability_id="vuln.sarif.inspect",
        arguments={"data": json.dumps({"version": "1.0.0", "runs": []})},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )

    assert sarif.status == "ok"
    assert sarif.payload["total_results"] == 3
    assert sarif.payload["projected_results"] == 1
    assert sarif.payload["truncated"] is True
    assert osv.status == "ok"
    assert osv.payload["record_count"] == 3
    assert osv.payload["projected_records"] == 1
    assert osv.payload["truncated"] is True
    assert bad.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_osv_inspection_normalizes_affected_ranges_references_and_redacts_details(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "osv.json").write_text(
        json.dumps(_osv_batch(1)), encoding="utf-8"
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-osv",
        capability_id="supply_chain.osv.inspect",
        arguments={"path": "osv.json"},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    record = result.payload["records"][0]
    assert record["id"] == "OSV-2026-1"
    assert record["aliases"] == ["CVE-2026-1000"]
    assert record["affected"][0]["package"]["ecosystem"] == "PyPI"
    assert record["affected"][0]["ranges"][0]["events"][1] == {"fixed": "2.0.1"}
    assert record["references"][0]["url"] == "https://advisory.example.test/osv"
    assert record["references"][1]["url"] == "https://example.test/detail"
    rendered = json.dumps(record)
    for secret in ("bob", "secret", "token=hidden", "hunter2"):
        assert secret not in rendered


def test_volatility_json_inspects_bounded_redacted_rows(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    rows = [
        {
            "PID": 4242,
            "ImageFileName": "server.exe",
            "Args": "--user alice --password hunter2",
            "Meta": {"AccessToken": "token-value", "Count": 3},
        },
        {"PID": 7, "ImageFileName": "System"},
    ]
    (workspace / "pslist.json").write_text(json.dumps(rows), encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-volatility",
        capability_id="forensics.volatility.inspect",
        arguments={"path": "pslist.json", "plugin": "windows.pslist"},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["plugin"] == "windows.pslist"
    assert payload["row_count"] == 2
    assert payload["projected_rows"] == 2
    assert payload["rows"][0]["fields"]["PID"] == 4242
    assert payload["rows"][0]["fields"]["ImageFileName"] == "server.exe"
    assert "hunter2" not in json.dumps(payload)
    assert "token-value" not in json.dumps(payload)


def test_volatility_ndjson_honors_limit_and_rejects_non_row_documents(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "netscan.jsonl").write_text(
        '{"PID":1,"Owner":"a"}\n{"PID":2,"Owner":"b"}\n', encoding="utf-8"
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-volatility-ndjson",
        capability_id="forensics.volatility.inspect",
        arguments={"path": "netscan.jsonl", "limit": 1},
        pack="forensics-artifacts",
        task_type="forensics",
    )
    invalid = _execute(
        registry,
        run_id="wave7-volatility-invalid",
        capability_id="forensics.volatility.inspect",
        arguments={"data": '{"not":"rows"}'},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    assert result.payload["row_count"] == 2
    assert result.payload["projected_rows"] == 1
    assert result.payload["truncated"] is True
    assert invalid.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_registry_reg_inspects_unicode_values_and_redacts_secret_values(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "system.reg").write_bytes(_registry_bytes())
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-registry",
        capability_id="forensics.registry.reg.inspect",
        arguments={"path": "system.reg"},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "regedit5"
    assert payload["key_count"] == 2
    first = payload["keys"][0]
    assert first["path"] == "HKEY_CURRENT_USER\\Software\\Example"
    values = {item["name"]: item for item in first["values"]}
    assert values["@"] == {
        "name": "@",
        "type": "REG_SZ",
        "value": "Default value",
        "redacted": False,
        "truncated": False,
    }
    assert values["ApiToken"]["value"] == "[REDACTED]"
    assert values["ApiToken"]["redacted"] is True
    assert values["Enabled"]["value"] == 1
    assert values["Command"]["value"] == "%SYSTEM%"
    assert values["Flags"]["value"] == ["One", "Two"]
    assert values["Binary"]["value"] == {"byte_length": 5}
    assert values["Empty"]["value"] is None
    assert "top-secret-token" not in json.dumps(payload)


def test_registry_reg_reports_limit_truncation_and_malformed_lines(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    text = (
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Test]\r\n"
        "\"One\"=\"1\"\r\n"
        "\"Two\"=\"2\"\r\n"
        "\"Broken\"=hex:zz\r\n"
    )
    (workspace / "test.reg").write_text(text, encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-registry-limit",
        capability_id="forensics.registry.reg.inspect",
        arguments={"path": "test.reg", "limit": 1},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["value_count"] == 3
    assert payload["projected_value_count"] == 1
    assert len(payload["keys"][0]["values"]) == 1
    assert payload["issues"]
    assert payload["truncated"] is True


def test_junit_inspection_projects_passed_failed_error_and_skipped_cases(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    document = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="suite" tests="4" failures="1" errors="1" skipped="1" time="1.25">
    <testcase classname="tests.sample" name="test_pass" time="0.10" />
    <testcase classname="tests.sample" name="test_fail" time="0.20">
      <failure message="password=hunter2 https://alice:secret@example.test/x?token=hidden">assertion failed</failure>
    </testcase>
    <testcase classname="tests.sample" name="test_error" time="0.30"><error message="boom" /></testcase>
    <testcase classname="tests.sample" name="test_skip" time="0.01"><skipped message="not applicable" /></testcase>
  </testsuite>
</testsuites>"""
    (workspace / "junit.xml").write_text(document, encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-junit",
        capability_id="repair.junit.inspect",
        arguments={"path": "junit.xml"},
        pack="repair-evidence",
        task_type="repair",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["suite_count"] == 1
    assert payload["testcase_count"] == 4
    assert payload["counts"] == {
        "passed": 1,
        "failed": 1,
        "errors": 1,
        "skipped": 1,
    }
    cases = payload["suites"][0]["testcases"]
    assert [item["status"] for item in cases] == [
        "passed",
        "failed",
        "error",
        "skipped",
    ]
    assert cases[1]["message"].startswith("password=[REDACTED]")
    assert cases[1]["details"] == "assertion failed"
    rendered = json.dumps(payload)
    for secret in ("hunter2", "alice", "secret@example", "token=hidden"):
        assert secret not in rendered


def test_junit_honors_case_limit_and_rejects_doctype(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    document = """<testsuite name="suite">
  <testcase name="one" />
  <testcase name="two" />
  <testcase name="three" />
</testsuite>"""
    registry = build_domain_pack_registry(workspace=workspace)

    limited = _execute(
        registry,
        run_id="wave7-junit-limit",
        capability_id="repair.junit.inspect",
        arguments={"data": document, "limit": 2},
        pack="repair-evidence",
        task_type="repair",
    )
    doctype = _execute(
        registry,
        run_id="wave7-junit-doctype",
        capability_id="repair.junit.inspect",
        arguments={"data": '<!DOCTYPE x [<!ENTITY y "z">]><testsuite />'},
        pack="repair-evidence",
        task_type="repair",
    )

    assert limited.status == "ok"
    assert limited.payload["testcase_count"] == 3
    assert limited.payload["projected_testcase_count"] == 2
    assert limited.payload["truncated"] is True
    assert doctype.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_volatility_marks_nested_and_field_caps_as_truncated(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    wide_row = {f"field_{index:02d}": f"value-{index}" for index in range(70)}
    nested_row = {
        "nested_list": list(range(20)),
        "nested_map": {f"key_{index:02d}": index for index in range(40)},
    }
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-volatility-truncated",
        capability_id="forensics.volatility.inspect",
        arguments={"data": json.dumps([wide_row, nested_row])},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["rows"][0]["truncated"] is True
    assert payload["rows"][1]["truncated"] is True
    assert payload["rows"][1]["fields"]["nested_list"]["omitted_items"] == 4
    assert payload["rows"][1]["fields"]["nested_map"]["_omitted_fields"] == 24
    assert payload["truncated"] is True
    assert "nested_list" not in payload["rows"][0]["fields"]


def test_osv_reports_malformed_and_unsupported_records_without_silent_drop() -> None:
    registry = build_domain_pack_registry(workspace=Path.cwd())
    document = {
        "vulns": [
            {"schema_version": "1.6.0", "id": "OSV-OK"},
            {"schema_version": "2.0.0", "id": "OSV-UNSUPPORTED"},
            {"aliases": ["CVE-2026-1"]},
        ]
    }

    result = _execute(
        registry,
        run_id="wave7-osv-issues",
        capability_id="supply_chain.osv.inspect",
        arguments={"data": json.dumps(document)},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    assert result.payload["record_count"] == 3
    assert result.payload["projected_records"] == 1
    assert len(result.payload["issues"]) == 2
    assert any("schema_version" in item for item in result.payload["issues"])
    assert any("missing id" in item for item in result.payload["issues"])


def test_registry_key_cap_marks_truncation_without_spurious_parse_issues() -> None:
    workspace = Path.cwd()
    text = "Windows Registry Editor Version 5.00\r\n\r\n" + "".join(
        f"[HKEY_CURRENT_USER\\Software\\K{index}]\r\n\"V\"=\"x\"\r\n"
        for index in range(513)
    )
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="wave7-registry-key-cap",
        capability_id="forensics.registry.reg.inspect",
        arguments={"data": text},
        pack="forensics-artifacts",
        task_type="forensics",
    )

    assert result.status == "ok"
    assert result.payload["key_count"] == 513
    assert result.payload["projected_key_count"] == 512
    assert result.payload["projected_value_count"] == 512
    assert result.payload["issues"] == []
    assert result.payload["truncated"] is True


def test_xml_structure_depth_limit_fails_closed() -> None:
    registry = build_domain_pack_registry(workspace=Path.cwd())
    nested = "<nmaprun>" + ("<a>" * 65) + ("</a>" * 65) + "</nmaprun>"

    result = _execute(
        registry,
        run_id="wave7-nmap-depth",
        capability_id="recon.nmap.xml.inspect",
        arguments={"data": nested},
        pack="recon-results",
        task_type="recon",
    )

    assert result.error_code == ActionErrorCode.INVALID_ARGUMENT


def test_semgrep_json_scan_results_project_to_capability_assets(
    tmp_path: Path,
) -> None:
    payload = {
        "version": "1.95.0",
        "results": [
            {
                "check_id": "python.lang.security.audit.eval",
                "path": "src/app.py",
                "start": {"line": 17, "col": 5},
                "end": {"line": 17, "col": 29},
                "extra": {
                    "message": "User input reaches eval at https://alice:secret@example.test/a?token=hidden",
                    "severity": "ERROR",
                    "fingerprint": "semgrep-fixture-001",
                },
            }
        ],
        "errors": [{"message": "one local rule was skipped"}],
        "paths": {"scanned": ["src/app.py"]},
    }
    (tmp_path / "semgrep.json").write_text(
        json.dumps(payload),
        encoding="utf-8",
    )
    registry = build_domain_pack_registry(workspace=tmp_path)
    result = _execute(
        registry,
        run_id="wave7-semgrep",
        capability_id="vuln.sarif.inspect",
        arguments={"path": "semgrep.json", "format": "auto"},
        pack="vuln-reports",
        task_type="vulnerability_discovery",
    )

    assert result.status == "ok"
    assert result.payload["analysis_format"] == "semgrep"
    assert result.payload["projected_results"] == 1
    assert result.payload["rules"][0]["id"] == "python.lang.security.audit.eval"
    assert result.payload["scan_errors"] == ["one local rule was skipped"]
    assert result.payload["truncated"] is True
    assert "secret" not in json.dumps(result.payload, ensure_ascii=False)

    from netsec_control_plane.runtime_v3_capability_results import (
        normalize_observation,
    )

    normalized = normalize_observation(
        result.model_copy(update={"kind": "vuln_sarif_report"}),
        project_id="project-semgrep",
    )
    assert normalized.assets
    assert any("python.lang.security.audit.eval" in item.value for item in normalized.assets)
    assert normalized.coverage[0].surface == "vulnerability"
