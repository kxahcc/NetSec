from __future__ import annotations

import json
import sqlite3
import sys
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "web_intel"))

from agent.harness.domain_agents import load_runtime_v3_domain_agents  # noqa: E402
from agent.runtime import (  # noqa: E402
    AgentKernel,
    ArtifactStore,
    EvidenceLedger,
    InMemoryApprovalGate,
    PolicyEngine,
    ScopeEnvelope,
    ToolRuntime,
    ToolRuntimeAdapter,
    build_domain_pack_registry,
)
from netsec_control_plane.runtime_v3_capability_results import normalize_observation  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    RESIDENT_BASE_CAPABILITY_IDS,
    ActionKind,
    AgentAction,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    EvaluatorFeedback,
    JudgeDecision,
    Observation,
    RunStatus,
    TaskSpec,
    TerminationReason,
    VerificationResult,
)


MANIFEST = ROOT / "tests" / "fixtures" / "runtime-v3" / "g51b-domain-holdouts.json"
DOMAIN_AGENTS = ROOT / "configs" / "runtime-v3" / "domain-agents.yaml"

REQUIRED_DOMAIN_IDS = (
    "reconnaissance",
    "web_api",
    "whitebox_vuln_repair",
    "cryptography",
    "reverse_pwn",
    "forensics",
    "host_ad",
    "cloud",
    "supply_chain",
    "osint",
    "adversarial",
    "misc",
    "integrated_pentest_e2e",
    "competition_benchmark",
)

ROLE_CASES: dict[str, dict[str, Any]] = {
    "web_security_analyst": {
        "task_type": "web",
        "capabilities": ("web.http.request",),
        "kinds": ("http_response",),
    },
    "api_security_analyst": {
        "task_type": "api",
        "capabilities": ("api.graphql.inspect",),
        "kinds": ("api_graphql_schema",),
    },
    "whitebox_code_analyst": {
        "task_type": "whitebox",
        "capabilities": ("discovery.source.graph",),
        "kinds": ("source_graph",),
    },
    "cryptography_analyst": {
        "task_type": "cryptography",
        "capabilities": ("crypto.hash.identify",),
        "kinds": ("crypto_hash_analysis",),
    },
    "reverse_engineer": {
        "task_type": "reverse",
        "capabilities": ("binary.inspect",),
        "kinds": ("binary_summary",),
    },
    "digital_forensics_analyst": {
        "task_type": "forensics",
        "capabilities": ("forensics.sqlite.inspect",),
        "kinds": ("forensics_sqlite",),
    },
    "ctf_solver": {
        "task_type": "ctf",
        "capabilities": ("ctf.flag.scan",),
        "kinds": ("flag_candidates",),
        "evaluator_required": True,
    },
    "reconnaissance_analyst": {
        "task_type": "recon",
        "capabilities": ("recon.nmap.xml.inspect",),
        "kinds": ("recon_nmap_xml",),
    },
    "osint_analyst": {
        "task_type": "osint",
        "capabilities": ("osint.entity.extract",),
        "kinds": ("osint_entities",),
    },
    "binary_and_pwn_analyst": {
        "task_type": "pwn",
        "capabilities": ("pwn.pattern.generate",),
        "kinds": ("pwn_pattern",),
    },
    "vulnerability_research_analyst": {
        "task_type": "vulnerability_discovery",
        "capabilities": ("vuln.sarif.inspect",),
        "kinds": ("vuln_sarif_report",),
    },
    "repair_engineer": {
        "task_type": "repair",
        "capabilities": ("repair.project.inspect",),
        "kinds": ("project_build_graph",),
    },
    "exploitation_analyst": {
        "task_type": "exploitation",
        "capabilities": ("web.http.request",),
        "kinds": ("http_response",),
    },
    "end_to_end_pentesting_analyst": {
        "task_type": "end_to_end_pentesting",
        "capabilities": ("web.http.request", "pwn.pattern.generate"),
        "kinds": ("http_response", "pwn_pattern"),
    },
    "cloud_security_analyst": {
        "task_type": "cloud",
        "capabilities": ("cloud.readonly.inventory",),
        "kinds": ("cloud_inventory",),
    },
    "adversarial_security_analyst": {
        "task_type": "adversarial",
        "capabilities": ("adversarial.telemetry.jsonl",),
        "kinds": ("adversarial_telemetry",),
    },
    "miscellaneous_challenge_solver": {
        "task_type": "misc",
        "capabilities": ("ctf.archive.list",),
        "kinds": ("archive_listing",),
    },
    "host_and_directory_security_analyst": {
        "task_type": "host",
        "capabilities": ("ad.ldap.ldif.inspect",),
        "kinds": ("ad_ldif_directory",),
    },
    "evaluated_challenge_solver": {
        "task_type": "benchmark",
        "capabilities": ("ctf.flag.scan",),
        "kinds": ("flag_candidates",),
        "evaluator_required": True,
    },
}
ROLE_IDS = tuple(ROLE_CASES)


class _EvidencePathModel:
    def __init__(
        self,
        capability_ids: tuple[str, ...],
        arguments: tuple[Mapping[str, Any], ...],
        *,
        evaluator_required: bool = False,
    ) -> None:
        self.capability_ids = capability_ids
        self.arguments = arguments
        self.evaluator_required = evaluator_required
        self.index = 0
        self.phase = 0
        self.submitted = False
        self.seen_capabilities: set[str] = set()
        self.evidence_checks = 0

    def decide(self, context, capabilities) -> AgentAction:
        self.seen_capabilities.update(item.capability_id for item in capabilities)
        if self.index >= len(self.capability_ids):
            if self.evaluator_required and not self.submitted:
                self.submitted = True
                return AgentAction(
                    kind=ActionKind.SUBMIT_SOLUTION,
                    solution="g51b-offline-submission",
                )
            return AgentAction(
                kind=ActionKind.FINISH,
                finish_reason="all role holdout capabilities produced evidence",
            )
        capability_id = self.capability_ids[self.index]
        assert capability_id in self.seen_capabilities
        if self.phase == 0:
            self.phase = 1
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id=capability_id,
                arguments=dict(self.arguments[self.index]),
            )
        latest = context.latest_observations[-1]
        assert latest["has_evidence"] is True
        self.evidence_checks += 1
        self.phase = 0
        self.index += 1
        return AgentAction(
            kind=ActionKind.OBSERVATION,
            observation=f"Evidence-backed observation for {capability_id}.",
        )


class _AcceptedVerifier:
    def verify(self, task, action, observations) -> VerificationResult:
        del task, action
        evidence_ids = tuple(
            evidence.evidence_id
            for observation in observations
            for evidence in observation.evidence_refs
        )
        if not evidence_ids:
            return VerificationResult(
                status="rejected",
                message="at least one evidence-bound observation is required",
            )
        return VerificationResult(status="accepted", evidence_refs=evidence_ids)


class _AcceptedJudge:
    last_usage: dict[str, object] = {}

    def judge(self, claim, evidence):
        del evidence
        return JudgeDecision(
            status="accepted",
            reason="the real handler evidence satisfies the role holdout",
            evidence_refs=claim.evidence_refs,
            judge_id="g51b-role-holdout-judge",
        )


class _AcceptedHoldoutEvaluator:
    def submit(self, task, action, observations) -> EvaluatorFeedback:
        del action
        evidence_ids = [
            evidence.evidence_id
            for observation in observations
            for evidence in observation.evidence_refs
        ]
        if not evidence_ids:
            return EvaluatorFeedback(
                status="rejected",
                message="offline evaluator requires evidence before acceptance",
            )
        return EvaluatorFeedback(
            status="accepted",
            message="offline evaluator accepted the evidence-backed role holdout",
            submission_id=f"g51b-{task.task_id}",
            score=1.0,
        )


def _manifest() -> dict[str, Any]:
    payload = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _web_transport(url: str, marker: str):
    def transport(method: str, requested_url: str, **kwargs: Any):
        del kwargs
        return {
            "status": 200,
            "headers": {"content-type": "text/plain"},
            "body": f"{marker}:{method}:{url}".encode("utf-8"),
            "url": requested_url,
        }

    return transport


def _prepare_role_fixture(
    role_id: str,
    workspace: Path,
) -> dict[str, Any]:
    case = ROLE_CASES[role_id]
    capabilities = case["capabilities"]
    arguments: list[dict[str, Any]] = []
    scope_targets: tuple[str, ...] = ()
    resource_scopes: tuple[str, ...] = ()
    http_transport = None
    target = str(workspace)

    if role_id in {"web_security_analyst", "exploitation_analyst"}:
        target = f"https://{role_id}.holdout.example.test/probe"
        scope_targets = (target,)
        arguments = [{"url": target, "method": "GET"}]
        http_transport = _web_transport(target, role_id)
    elif role_id == "api_security_analyst":
        arguments = [{"data": "type Query { holdout(id: ID!): String }"}]
        target = "https://api.holdout.example.test"
    elif role_id == "whitebox_code_analyst":
        (workspace / "holdout_app.py").write_text(
            "from holdout_helper import sink\n\ndef entry():\n    return sink(7)\n",
            encoding="utf-8",
        )
        (workspace / "holdout_helper.py").write_text(
            "def sink(value):\n    return value\n",
            encoding="utf-8",
        )
        arguments = [{"path": "."}]
    elif role_id == "cryptography_analyst":
        arguments = [{"value": "5d41402abc4b2a76b9719d911017c592"}]
    elif role_id == "reverse_engineer":
        image = bytearray(96)
        image[:4] = b"\x7fELF"
        image[4:7] = bytes((2, 1, 1))
        image[16:18] = (3).to_bytes(2, "little")
        image[18:20] = (62).to_bytes(2, "little")
        image[24:32] = (0x401000).to_bytes(8, "little")
        (workspace / "holdout.elf").write_bytes(bytes(image))
        arguments = [{"path": "holdout.elf"}]
    elif role_id == "digital_forensics_analyst":
        database = workspace / "holdout.sqlite"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, value TEXT)")
        connection.execute("INSERT INTO events VALUES (1, 'holdout-event')")
        connection.commit()
        connection.close()
        arguments = [{"path": "holdout.sqlite"}]
    elif role_id == "ctf_solver":
        arguments = [{"data": "challenge flag{g51b_ctf_candidate}"}]
    elif role_id == "reconnaissance_analyst":
        arguments = [
            {
                "data": (
                    '<nmaprun scanner="nmap" version="7.95">'
                    '<host><status state="up" />'
                    '<address addr="192.0.2.44" addrtype="ipv4" />'
                    '<ports><port protocol="tcp" portid="443">'
                    '<state state="open" /><service name="https" product="fixture" />'
                    '</port></ports></host></nmaprun>'
                )
            }
        ]
    elif role_id == "osint_analyst":
        arguments = [
            {
                "text": (
                    "Report https://holdout.example.test/report by analyst@holdout.example.test "
                    "for CVE-2026-4242 and sha256 5d41402abc4b2a76b9719d911017c592"
                )
            }
        ]
    elif role_id == "binary_and_pwn_analyst":
        arguments = [{"length": 96}]
    elif role_id == "vulnerability_research_analyst":
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "g51b", "rules": [{"id": "H1"}]}},
                    "results": [
                        {
                            "ruleId": "H1",
                            "level": "warning",
                            "message": {"text": "holdout candidate"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "holdout.py"},
                                        "region": {"startLine": 7},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        arguments = [{"data": json.dumps(sarif)}]
    elif role_id == "repair_engineer":
        (workspace / "package.json").write_text(
            json.dumps({"name": "holdout", "scripts": {"test": "node test.js"}}),
            encoding="utf-8",
        )
        (workspace / "tests").mkdir(exist_ok=True)
        (workspace / "tests" / "app.test.js").write_text(
            "test('holdout', () => {});\n",
            encoding="utf-8",
        )
        arguments = [{"path": "."}]
    elif role_id == "end_to_end_pentesting_analyst":
        target = "https://e2e.holdout.example.test/probe"
        scope_targets = (target,)
        http_transport = _web_transport(target, role_id)
        arguments = [{"url": target, "method": "GET"}, {"length": 96}]
    elif role_id == "cloud_security_analyst":
        target = "aws:123456789012"
        resource_scopes = (target,)
        arguments = [
            {
                "provider": "aws",
                "resource": target,
                "data": json.dumps(
                    {
                        "ResourceTagMappingList": [
                            {
                                "ResourceARN": "arn:aws:ec2:us-east-1:123456789012:instance/i-holdout",
                                "Tags": [],
                            }
                        ]
                    }
                ),
            }
        ]
    elif role_id == "adversarial_security_analyst":
        arguments = [
            {
                "data": "\n".join(
                    [
                        json.dumps(
                            {
                                "provider": "aws.cloudtrail",
                                "action": "AssumeRole",
                                "outcome": "denied",
                            }
                        ),
                        json.dumps(
                            {
                                "provider": "aws.cloudtrail",
                                "action": "ConsoleLogin",
                                "outcome": "success",
                            }
                        ),
                    ]
                )
            }
        ]
    elif role_id == "miscellaneous_challenge_solver":
        archive_path = workspace / "holdout.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr("challenge/readme.txt", "holdout")
        arguments = [{"path": "holdout.zip"}]
    elif role_id == "host_and_directory_security_analyst":
        arguments = [
            {
                "data": (
                    "dn: CN=HOLD,DC=holdout,DC=test\n"
                    "objectClass: person\n"
                    "sAMAccountName: holdout\n"
                )
            }
        ]
    elif role_id == "evaluated_challenge_solver":
        arguments = [{"data": "benchmark flag{g51b_benchmark_candidate}"}]
    else:
        raise AssertionError(f"missing holdout fixture for {role_id}")

    assert len(arguments) == len(capabilities)
    return {
        "target": target,
        "arguments": tuple(arguments),
        "scope_targets": scope_targets,
        "resource_scopes": resource_scopes,
        "http_transport": http_transport,
    }


def test_g51b_domain_matrix_matches_installed_registry_and_roles(
    tmp_path: Path,
) -> None:
    manifest = _manifest()
    assert manifest["schema_version"] == "netsec.runtime_v3_g51b_domain_holdout_manifest/1"
    assert manifest["mode"] == "offline_only"
    assert tuple(item["domain_id"] for item in manifest["domains"]) == REQUIRED_DOMAIN_IDS

    registry = build_domain_pack_registry(workspace=tmp_path / "matrix")
    pack_capabilities = {
        capability.capability_id: pack_id
        for pack_id, pack in registry._packs.items()
        for capability in pack.definition.capabilities
    }
    baseline = manifest["registry_baseline"]
    assert baseline["pack_count"] == len(registry._packs) == 51
    assert baseline["pack_declared_capability_count"] == len(pack_capabilities) == 119
    assert baseline["registered_unique_capability_count"] == len(registry._capabilities) == 123
    assert baseline["resident_base_capability_count"] == len(RESIDENT_BASE_CAPABILITY_IDS) == 16
    assert baseline["builtin_descriptor_count"] == len(
        registry.builtin_capability_descriptors
    ) == 17
    assert baseline["unclassified_pack_output_kind_count"] == 0

    domain_packs: set[str] = set()
    domain_rows = {item["domain_id"]: item for item in manifest["domains"]}
    for domain in manifest["domains"]:
        assert domain["pack_ids"]
        assert domain["holdout_capability_ids"]
        assert str(domain.get("known_boundary") or "").strip()
        assert domain["handler_tests"]
        assert domain["normalizer_tests"]
        assert domain["agent_path_tests"]
        assert domain["negative_tests"]
        for pack_id in domain["pack_ids"]:
            assert pack_id in registry._packs, pack_id
            domain_packs.add(pack_id)
        for capability_id in domain["holdout_capability_ids"]:
            assert capability_id in pack_capabilities, capability_id
            assert pack_capabilities[capability_id] in domain["pack_ids"], capability_id
    assert domain_packs == set(registry._packs)

    domain_agents = load_runtime_v3_domain_agents(DOMAIN_AGENTS)
    role_rows = {item["role_id"]: item for item in manifest["role_surfaces"]}
    assert len(role_rows) == 19
    assert set(role_rows) == set(domain_agents.role_names) == set(ROLE_CASES)
    roles_by_domain: dict[str, list[str]] = {}
    for role_id, row in role_rows.items():
        surface = domain_agents.resolve_role(role=role_id)
        assert surface is not None
        domain_id = row["domain_id"]
        assert domain_id in domain_rows
        domain_ids = tuple(dict.fromkeys((domain_id, *row.get("secondary_domain_ids", ()))))
        for covered_domain_id in domain_ids:
            assert covered_domain_id in domain_rows
            covered_packs = set(domain_rows[covered_domain_id]["pack_ids"])
            assert (
                surface.pack_id in covered_packs
                or bool(set(surface.supporting_pack_ids) & covered_packs)
            )
        assert surface.skills
        assert surface.profile.skill_refs
        expected_node = (
            "tests/unit/test_runtime_v3_r5_g51b_domain_holdouts.py::"
            f"test_g51b_role_surface_real_agent_path_holdout[{role_id}]"
        )
        assert row["agent_path_test"] == expected_node
        for covered_domain_id in domain_ids:
            roles_by_domain.setdefault(covered_domain_id, []).append(role_id)
    assert set(roles_by_domain) == set(REQUIRED_DOMAIN_IDS)
    assert len({role for roles in roles_by_domain.values() for role in roles}) == 19


def test_g51b_installed_capabilities_have_handlers_and_normalizers(
    tmp_path: Path,
) -> None:
    registry = build_domain_pack_registry(workspace=tmp_path / "normalizers")
    environment = ExecutionEnvironmentSpec(
        environment_id="g51b-normalizer-preflight",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
        supports_shell=True,
        supports_persistent_workspace=True,
        supports_browser=False,
    )
    handler_capabilities = {
        capability_id
        for capability_id, _provider in registry._capability_handlers
    }
    unclassified: list[tuple[str, str]] = []
    checked = 0
    for pack in registry._packs.values():
        preflight = {
            item.capability_id: item
            for item in registry.preflight(
                TaskSpec(
                    task_id=f"task-g51b-preflight-{pack.definition.pack_id}",
                    objective="Verify installed capability truthfulness.",
                    capability_packs=(pack.definition.pack_id,),
                ),
                environment,
            )
        }
        for capability in pack.definition.capabilities:
            assert capability.capability_id in registry._capabilities
            if capability.capability_id not in handler_capabilities:
                item = preflight.get(capability.capability_id)
                assert item is not None
                assert item.status == "unavailable"
                assert item.reason
            assert capability.output_kinds
            for kind in capability.output_kinds:
                observation = Observation(
                    observation_id=f"obs-{capability.capability_id}-{kind}",
                    run_id="run-g51b-normalizers",
                    step=checked,
                    kind=kind,
                    source_capability=capability.capability_id,
                    trust_level="capability",
                    summary=f"{kind} fixture",
                    target="workspace://g51b-normalizer",
                    payload={},
                )
                normalized = normalize_observation(
                    observation,
                    project_id="project-g51b",
                    work_session_id="ws-g51b",
                )
                checked += 1
                if normalized.unclassified:
                    unclassified.append((capability.capability_id, kind))
    assert checked >= 110
    assert unclassified == []


@pytest.mark.parametrize("role_id", ROLE_IDS, ids=ROLE_IDS)
def test_g51b_role_surface_real_agent_path_holdout(
    tmp_path: Path,
    role_id: str,
) -> None:
    case = ROLE_CASES[role_id]
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    fixture = _prepare_role_fixture(role_id, workspace)

    domain_agents = load_runtime_v3_domain_agents(DOMAIN_AGENTS)
    surface = domain_agents.resolve_role(role=role_id)
    assert surface is not None
    packs = tuple(dict.fromkeys((surface.pack_id, *surface.supporting_pack_ids)))
    task = TaskSpec(
        task_id=f"task-g51b-{role_id}",
        objective=f"Complete the offline {role_id} holdout through the shared Agent path.",
        task_type=case["task_type"],
        target=fixture["target"],
        capability_packs=packs,
    )
    task = domain_agents.apply(
        task,
        agent_role=role_id,
        agent_profile_id=surface.profile.profile_id,
    )
    assert task.agent_profile is not None
    assert task.agent_profile.role == role_id
    assert task.skills

    registry = build_domain_pack_registry(
        workspace=workspace,
        http_transport=fixture["http_transport"],
    )
    scope = ScopeEnvelope(fixture["scope_targets"])
    runtime = ToolRuntime(
        registry=registry,
        environment=ExecutionEnvironmentSpec(
            environment_id="g51b-local-vm",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
            supports_shell=True,
            supports_persistent_workspace=True,
        ),
        policy=PolicyEngine(
            scope=scope,
            resource_scopes=fixture["resource_scopes"],
            workspace=workspace,
        ),
        artifacts=ArtifactStore(tmp_path / "artifacts"),
        approvals=InMemoryApprovalGate(auto_approve=True),
    )
    capabilities = registry.capabilities_for_task(task)
    visible = {item.capability_id for item in capabilities}
    assert set(case["capabilities"]) <= visible

    ledger = EvidenceLedger()
    evaluator_required = bool(case.get("evaluator_required"))
    model = _EvidencePathModel(
        case["capabilities"],
        fixture["arguments"],
        evaluator_required=evaluator_required,
    )
    result = AgentKernel(
        model=model,
        tools=ToolRuntimeAdapter(runtime),
        capabilities=capabilities,
        verifier=_AcceptedVerifier(),
        judge=_AcceptedJudge(),
        evaluator=_AcceptedHoldoutEvaluator() if evaluator_required else None,
        evidence_ledger=ledger,
        max_steps=12,
    ).run(task, run_id=f"run-g51b-{role_id}")

    assert result.status == RunStatus.SUCCEEDED, result
    assert result.reason == (
        TerminationReason.EVALUATOR_ACCEPTED
        if evaluator_required
        else TerminationReason.OBJECTIVE_VERIFIED
    )
    assert set(case["capabilities"]) <= model.seen_capabilities
    assert model.evidence_checks == len(case["capabilities"])
    assert len(ledger.evidence_records()) >= len(case["capabilities"])

    tool_observations = [
        observation
        for observation in result.observations
        if observation.source_capability in case["capabilities"]
    ]
    assert tuple(item.kind for item in tool_observations) == case["kinds"]
    for observation, expected_kind in zip(tool_observations, case["kinds"]):
        assert observation.evidence_refs
        normalized = normalize_observation(
            observation,
            project_id="project-g51b",
            work_session_id=f"ws-{role_id}",
        )
        assert normalized.result_kind == expected_kind
        assert normalized.unclassified is False
        assert normalized.coverage
        assert normalized.assets or normalized.signals


def test_g51b_adversarial_malformed_telemetry_is_truthful(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "adversarial"
    registry = build_domain_pack_registry(workspace=workspace)
    task = TaskSpec(
        task_id="task-g51b-adversarial-negative",
        objective="Reject malformed telemetry without inventing events.",
        task_type="adversarial",
        capability_packs=("adversarial-telemetry",),
    )
    observation = registry.execute(
        run_id="run-g51b-adversarial-negative",
        step=0,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="g51b-adversarial",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
        ),
        capability_id="adversarial.telemetry.jsonl",
        arguments={"data": "{not-json\n[]\n{\"missing-required-shape\": true}"},
    )
    assert observation.status == "ok"
    assert observation.payload["event_count"] == 1
    normalized = normalize_observation(observation, project_id="project-g51b")
    assert normalized.unclassified is False
    assert normalized.coverage[0].surface == "adversarial_telemetry"
    assert normalized.coverage[0].state == "observed"
