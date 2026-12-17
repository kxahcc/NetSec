from __future__ import annotations

import json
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
            environment_id="wave4-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_rsa_inspection_recovers_small_factors_and_checks_prime_modulus(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    n = 53 * 61
    e = 17
    result = _execute(
        registry,
        run_id="rsa-small",
        capability_id="crypto.rsa.inspect",
        arguments={"n": n, "e": e},
        pack="crypto-rsa",
        task_type="cryptography",
    )
    prime = _execute(
        registry,
        run_id="rsa-prime",
        capability_id="crypto.rsa.inspect",
        arguments={"n": 1_000_000_007, "e": 65537},
        pack="crypto-rsa",
        task_type="cryptography",
    )

    assert result.status == "ok"
    assert result.payload["valid_rsa_candidate"] is True
    assert [item["value"] for item in result.payload["factors"]] == ["53", "61"]
    assert result.payload["phi"] == str((53 - 1) * (61 - 1))
    assert result.payload["public_exponent_invertible"] is True
    assert result.payload["private_exponent_d"] == str(
        pow(e, -1, (53 - 1) * (61 - 1))
    )
    assert prime.status == "ok"
    assert prime.payload["checks"]["modulus_probable_prime"] is True
    assert prime.payload["factors"] == []
    assert "probable prime" in prime.summary


def test_terraform_plan_inspection_projects_actions_and_no_raw_values(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "outputs": {
                "connection_string": {
                    "sensitive": True,
                    "value": "super-secret-value",
                }
            }
        },
        "resource_changes": [
            {
                "address": "aws_s3_bucket.logs",
                "mode": "managed",
                "type": "aws_s3_bucket",
                "name": "logs",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["create"],
                    "before": None,
                    "after": {"bucket": "secret-bucket", "acl": "private"},
                    "before_sensitive": {},
                    "after_sensitive": {"tags": {"secret": True}},
                },
            },
            {
                "address": "aws_security_group.web",
                "mode": "managed",
                "type": "aws_security_group",
                "name": "web",
                "provider_name": "registry.terraform.io/hashicorp/aws",
                "change": {
                    "actions": ["update"],
                    "before": {
                        "name": "web",
                        "ingress": [{"cidr_blocks": ["0.0.0.0/0"]}],
                    },
                    "after": {
                        "name": "web",
                        "ingress": [{"cidr_blocks": ["10.0.0.0/8"]}],
                    },
                    "before_sensitive": {},
                    "after_sensitive": {},
                },
            },
            {
                "address": "aws_iam_role.old",
                "type": "aws_iam_role",
                "name": "old",
                "change": {
                    "actions": ["delete"],
                    "before": {"name": "old"},
                    "after": None,
                },
            },
            {
                "address": "aws_instance.app",
                "type": "aws_instance",
                "name": "app",
                "change": {
                    "actions": ["delete", "create"],
                    "before": {"instance_type": "t3.small"},
                    "after": {"instance_type": "t3.large"},
                    "replace_paths": [["instance_type"]],
                },
            },
        ],
    }
    result = _execute(
        registry,
        run_id="terraform-plan",
        capability_id="cloud.terraform.inspect",
        arguments={"data": json.dumps(plan)},
        pack="cloud-iac",
        task_type="cloud",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "terraform_plan_json"
    assert payload["action_counts"] == {
        "create": 1,
        "delete": 1,
        "replace": 1,
        "update": 1,
    }
    assert payload["outputs"][0] == {
        "name": "connection_string",
        "sensitive": True,
        "value_present": True,
    }
    assert "super-secret-value" not in json.dumps(payload)
    assert "secret-bucket" not in json.dumps(payload)
    assert payload["resources"][0]["sensitive_paths"] == ["tags.secret"]
    assert payload["resources"][1]["changed_paths"] == ["ingress"]
    assert payload["resources"][3]["action"] == "replace"
    assert payload["resources"][3]["replace_paths"] == [["instance_type"]]


def test_terraform_state_inspection_does_not_project_private_attributes(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path)
    state = {
        "version": 4,
        "terraform_version": "1.9.0",
        "outputs": {"endpoint": {"value": "https://example.invalid", "sensitive": False}},
        "resources": [
            {
                "module": "module.app",
                "mode": "managed",
                "type": "aws_instance",
                "name": "web",
                "provider": "provider.aws",
                "instances": [
                    {
                        "index_key": 0,
                        "schema_version": 1,
                        "dependencies": ["aws_subnet.app"],
                        "sensitive_attributes": [{"secret": True}],
                        "private": "private-state-blob",
                    }
                ],
            }
        ],
    }
    result = _execute(
        registry,
        run_id="terraform-state",
        capability_id="cloud.terraform.inspect",
        arguments={"data": json.dumps(state)},
        pack="cloud-iac",
        task_type="cloud",
    )

    assert result.status == "ok"
    payload = result.payload
    assert payload["format"] == "terraform_state_json"
    assert payload["resource_count"] == 1
    assert payload["resources"][0]["instance_count"] == 1
    assert "private-state-blob" not in json.dumps(payload)
    assert "https://example.invalid" not in json.dumps(payload)


def test_repair_project_graph_reads_manifests_commands_and_test_surfaces(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "pyproject.toml").write_text(
        "[build-system]\nrequires=['setuptools']\nbuild-backend='setuptools.build_meta'\n"
        "[project]\nname='demo'\nversion='0.1'\ndependencies=['requests>=2']\n"
        "[project.scripts]\napp='demo:main'\n",
        encoding="utf-8",
    )
    (workspace / "package.json").write_text(
        json.dumps(
            {
                "name": "frontend",
                "version": "1.0.0",
                "scripts": {"test": "vitest run", "build": "vite build"},
                "dependencies": {"react": "^19.0.0"},
            }
        ),
        encoding="utf-8",
    )
    (workspace / "Makefile").write_text(
        ".PHONY: test\nbuild:\n\techo build\ntest:\n\techo test\n",
        encoding="utf-8",
    )
    (workspace / "requirements.txt").write_text(
        "pytest>=8\n--index-url https://example.invalid/simple\n",
        encoding="utf-8",
    )
    (workspace / "broken").mkdir()
    (workspace / "broken" / "package.json").write_text("{broken", encoding="utf-8")
    (workspace / "tests").mkdir()
    (workspace / "tests" / "test_demo.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    (workspace / "src").mkdir()
    (workspace / "src" / "app.test.ts").write_text("test('x', () => {});\n", encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="repair-project",
        capability_id="repair.project.inspect",
        arguments={"path": "."},
        pack="repair-projectgraph",
        task_type="repair",
    )

    assert result.status == "ok"
    payload = result.payload
    kinds = {item["kind"] for item in payload["manifests"]}
    assert {
        "python_pyproject",
        "node_package",
        "makefile",
        "python_requirements",
    } <= kinds
    commands = {(item["manifest"], item["name"]) for item in payload["declared_commands"]}
    assert ("pyproject.toml", "app") in commands
    assert ("package.json", "test") in commands
    assert ("Makefile", "build") in commands
    assert "tests/test_demo.py" in payload["test_surfaces"]
    assert "src/app.test.ts" in payload["test_surfaces"]
    assert any(item["directory"] == "." for item in payload["projects"])
    broken = next(
        item for item in payload["manifests"] if item["path"] == "broken/package.json"
    )
    assert broken["parse_error"]


def test_ldif_inspection_projects_directory_attributes_and_redacts_passwords(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    secret = "secret-pass"
    encoded = "c2VjcmV0LXBhc3M="
    ldif = (
        "# exported directory record\n"
        "dn: CN=svc_app,DC=corp,DC=test\n"
        "objectClass: top\n"
        "objectClass: person\n"
        "sAMAccountName: svc_app\n"
        "servicePrincipalName: HTTP/app.corp\n"
        "description: folded \n"
        " continuation line\n"
        f"userPassword:: {encoded}\n"
        "adminCount: 1\n"
        "memberOf: CN=Domain Admins,DC=corp,DC=test\n"
    )
    (workspace / "directory.ldif").write_text(ldif, encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)

    result = _execute(
        registry,
        run_id="ldif-inspect",
        capability_id="ad.ldap.ldif.inspect",
        arguments={"path": "directory.ldif", "limit": 10},
        pack="host-ad-ldif",
        task_type="host",
    )

    assert result.status == "ok"
    assert secret not in ldif
    assert encoded not in json.dumps(result.payload)
    entry = result.payload["entries"][0]
    assert entry["dn"] == "CN=svc_app,DC=corp,DC=test"
    assert entry["object_classes"] == ["person", "top"]
    assert entry["attributes"]["serviceprincipalname"] == ["HTTP/app.corp"]
    assert entry["attributes"]["description"] == ["folded continuation line"]
    assert entry["attributes"]["userpassword"] == [{"redacted": True, "length": len(secret)}]
    assert result.payload["object_class_counts"] == {"person": 1, "top": 1}


def test_wave4_pack_errors_and_dynamic_discovery_are_bounded(tmp_path: Path) -> None:
    registry = build_domain_pack_registry(
        workspace=tmp_path,
        allowed_pack_ids=(
            "crypto-rsa",
            "cloud-iac",
            "repair-projectgraph",
            "host-ad-ldif",
        ),
    )
    invalid = _execute(
        registry,
        run_id="terraform-invalid",
        capability_id="cloud.terraform.inspect",
        arguments={"data": "not-json"},
        pack="cloud-iac",
        task_type="cloud",
    )
    assert invalid.error_code == ActionErrorCode.INVALID_ARGUMENT

    discovery_registry = build_domain_pack_registry(
        workspace=tmp_path,
        allowed_pack_ids=(
            "crypto-rsa",
            "cloud-iac",
            "repair-projectgraph",
            "host-ad-ldif",
        ),
    )
    task = TaskSpec(
        task_id="task-wave4-discovery",
        objective="Discover infrastructure analysis.",
        task_type="cloud",
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="wave4-discovery",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
    )
    search = discovery_registry.execute(
        run_id="wave4-discovery",
        step=0,
        task=task,
        environment=environment,
        capability_id="capability.search",
        arguments={"query": "Terraform infrastructure plan"},
    )
    active = {
        item.capability_id
        for item in discovery_registry.capabilities_for_task(task)
    }
    assert "cloud-iac" in search.payload["activated_packs"]
    assert "cloud.terraform.inspect" in active


def test_wave4_tool_runtime_attaches_evidence_to_project_graph(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    registry = build_domain_pack_registry(workspace=workspace)
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="wave4-tool-runtime",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        policy=PolicyEngine(scope=ScopeEnvelope(()), workspace=workspace),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
    )
    task = TaskSpec(
        task_id="task-wave4-project",
        objective="Inspect project manifests.",
        task_type="repair",
        capability_packs=("repair-projectgraph",),
    )
    observation = runtime.execute(
        run_id="wave4-tool-runtime",
        step=0,
        task=task,
        capability_id="repair.project.inspect",
        arguments={"path": "."},
    )
    assert observation.status == "ok"
    assert observation.artifact_refs
    assert observation.evidence_refs
