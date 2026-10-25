from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "web-intel-agent"))

from netsec_v2_contracts import (  # noqa: E402
    Asset,
    AssetStatus,
    AssetType,
    ContractViolation,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
)
from netsec_web_intel_agent import (  # noqa: E402
    NucleiSafeTemplatePolicy,
    WebSurfaceToolExecutionPolicy,
    WebSurfaceArtifactStore,
    WebSurfaceProbeCommand,
    WebSurfaceProbeCommandResult,
    WebSurfaceProbeProfile,
    WebSurfaceProbeWorker,
    classify_web_surface_command_failure,
    parse_httpx_jsonl,
    parse_katana_jsonl,
    parse_naabu_jsonl,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    parse_tlsx_jsonl,
    web_probe_target,
)
from netsec_web_intel_agent.web_surface import (  # noqa: E402
    _commands_for_asset,
    redact_command_arguments,
)


def test_web_surface_probe_profile_defaults_enable_tech_detect() -> None:
    profile = WebSurfaceProbeProfile()
    assert profile.httpx_tech_detect is True
    assert profile.dry_run is True


def test_endpoint_closure_probes_crawled_endpoints_exactly_once() -> None:
    """A crawled endpoint must be requested, not merely recorded."""

    asset = approved_asset(AssetType.URL, "http://app.example.test/")
    runner = FakeWebSurfaceRunner(
        {
            "katana": "\n".join(
                [
                    '{"request":"http://app.example.test/vulnerabilities/exec/"}',
                    '{"request":"http://app.example.test/vulnerabilities/captcha/"}',
                ]
            ),
            "httpx": '{"url":"http://app.example.test/","status_code":200,"title":"Home"}',
        }
    )
    profile = WebSurfaceProbeProfile(
        dry_run=False,
        include_httpx=True,
        include_katana=True,
        endpoint_closure_max_targets=10,
    )
    WebSurfaceProbeWorker(runner=runner).run((asset,), profile=profile)
    httpx_targets = [
        command.argv[command.argv.index("-u") + 1]
        for command in runner.commands
        if command.tool_name == "httpx"
    ]
    assert httpx_targets.count("http://app.example.test/vulnerabilities/exec/") == 1
    assert httpx_targets.count("http://app.example.test/vulnerabilities/captcha/") == 1
    # the already-probed target itself is not probed a second time
    assert httpx_targets.count("http://app.example.test/") == 1


def test_endpoint_closure_can_be_disabled_and_is_bounded() -> None:
    asset = approved_asset(AssetType.URL, "http://app.example.test/")
    katana = "\n".join(
        f'{{"request":"http://app.example.test/p{index}/"}}' for index in range(10)
    )
    disabled_runner = FakeWebSurfaceRunner({"katana": katana, "httpx": ""})
    WebSurfaceProbeWorker(runner=disabled_runner).run(
        (asset,),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_httpx=True,
            include_katana=True,
            include_endpoint_closure=False,
        ),
    )
    seed_only = [c for c in disabled_runner.commands if c.tool_name == "httpx"]

    bounded_runner = FakeWebSurfaceRunner({"katana": katana, "httpx": ""})
    WebSurfaceProbeWorker(runner=bounded_runner).run(
        (asset,),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_httpx=True,
            include_katana=True,
            endpoint_closure_max_targets=3,
        ),
    )
    closure = [
        c
        for c in bounded_runner.commands
        if c.tool_name == "httpx"
        and c.argv[c.argv.index("-u") + 1] not in {
            seed.argv[seed.argv.index("-u") + 1] for seed in seed_only
        }
    ]
    assert len(closure) == 3


def test_httpx_tech_detect_skipped_without_dit_model(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    asset = approved_asset()
    profile = WebSurfaceProbeProfile(dry_run=True, httpx_tech_detect=True)
    commands = list(_commands_for_asset(asset, "https://www.example.test", profile=profile))
    httpx_command = next(command for command in commands if command.tool_name == "httpx")
    assert "-td=false" in httpx_command.argv


class FakeWebSurfaceRunner:
    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = outputs
        self.commands: list[WebSurfaceProbeCommand] = []

    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult:
        self.commands.append(command)
        return WebSurfaceProbeCommandResult(
            command=command,
            exit_code=0,
            stdout=self.outputs.get(command.tool_name, ""),
        )


class FailingWebSurfaceRunner:
    def __init__(self, *, exit_code: int = 127, stderr: str = "binary 'httpx' was not found") -> None:
        self.exit_code = exit_code
        self.stderr = stderr

    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult:
        return WebSurfaceProbeCommandResult(command=command, exit_code=self.exit_code, stderr=self.stderr)


def approved_asset(asset_type: AssetType = AssetType.SUBDOMAIN, value: str = "www.example.test") -> Asset:
    return Asset(
        asset_id="asset-web-1",
        asset_type=asset_type,
        value=value,
        status=AssetStatus.APPROVED,
        scope_snapshot_id="scope-1",
    )


def test_generic_asm_profile_includes_baseline_katana_and_nuclei_safe() -> None:
    asset = approved_asset()
    profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_katana=True,
        include_nuclei_safe=True,
    )
    commands = tuple(_commands_for_asset(asset, "https://www.example.test", profile=profile))
    tool_names = {command.tool_name for command in commands}
    assert "katana" in tool_names
    assert "nuclei_safe" in tool_names


def test_cdncheck_and_katana_commands_use_jsonl_flag() -> None:
    asset = approved_asset()
    profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_cdncheck=True,
        include_katana=True,
    )
    commands = tuple(_commands_for_asset(asset, "https://www.example.test", profile=profile))
    cdncheck = next(command for command in commands if command.tool_name == "cdncheck")
    katana = next(command for command in commands if command.tool_name == "katana")
    assert "-jsonl" in cdncheck.argv
    assert "-json" not in cdncheck.argv
    assert "-jsonl" in katana.argv
    assert "-json" not in katana.argv


def test_exact_url_scope_does_not_scan_other_host_ports() -> None:
    """A URL target authorizes its own endpoint, not the host's whole surface."""

    asset = approved_asset(AssetType.URL, "http://127.0.0.1:9100/")
    profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_httpx=False,
        include_tlsx=True,
        include_wafw00f=False,
        include_cdncheck=True,
        include_naabu=True,
        include_nmap=True,
    )
    commands = tuple(_commands_for_asset(asset, "http://127.0.0.1:9100/", profile=profile))
    tool_names = {command.tool_name for command in commands}

    assert tool_names == {"naabu", "nmap"}
    naabu = next(command for command in commands if command.tool_name == "naabu")
    nmap = next(command for command in commands if command.tool_name == "nmap")
    assert naabu.argv[naabu.argv.index("-port") + 1] == "9100"
    assert "-top-ports" not in naabu.argv
    assert nmap.argv[nmap.argv.index("-p") + 1] == "9100"
    assert "--top-ports" not in nmap.argv


def test_httpx_parser_generates_baseline_findings_without_lab_profile() -> None:
    parsed = parse_httpx_jsonl(
        "\n".join(
            [
                '{"url":"https://www.example.test/login.php","status_code":200,"webserver":"Apache/2.4.41","tech":["PHP"],"content_type":"text/html"}',
            ]
        )
    )
    categories = {finding.category for finding in parsed.candidate_findings}
    assert categories == {"login-interface"}
    assert "Apache HTTP Server 2.4.41" in parsed.web_surface.technologies
    assert "PHP" in parsed.web_surface.technologies
    assert "login-interface" in categories
    assert parsed.web_surface.urls == ("https://www.example.test/login.php",)


def test_all_generated_web_commands_are_policy_allowed() -> None:
    policy = WebSurfaceToolExecutionPolicy()
    asset = approved_asset()
    profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_httpx=True,
        include_tlsx=True,
        include_wafw00f=True,
        include_cdncheck=True,
        include_katana=True,
        include_nuclei_safe=True,
        include_naabu=True,
        include_nmap=True,
    )
    binaries = {
        command.argv[0]
        for command in _commands_for_asset(asset, "https://www.example.test", profile=profile)
    }

    assert binaries
    assert binaries <= set(policy.allowed_binaries)


def test_web_probe_target_requires_approved_asset() -> None:
    candidate = Asset(asset_id="asset-candidate", asset_type=AssetType.SUBDOMAIN, value="www.example.test")

    with pytest.raises(ContractViolation):
        web_probe_target(candidate)


def test_web_surface_probe_dry_run_plans_safe_commands_without_execution() -> None:
    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(dry_run=True),
    )

    assert result.dry_run is True
    assert {command.tool_name for command in result.planned_commands} == {"httpx", "tlsx", "wafw00f", "cdncheck"}
    assert all(command.safe_only for command in result.planned_commands)
    assert all(command.argv[0] in {"pd-httpx", "tlsx", "wafw00f", "cdncheck"} for command in result.planned_commands)
    assert result.command_results == ()


def test_web_surface_probe_consumes_agent_context_as_planning_memory() -> None:
    context = {
        "schema_version": "netsec.agent_context/1",
        "context_fingerprint": "ctx-web-001",
        "engagement_id": "eng-web-ctx",
        "agent_role": "web_asset_intelligence",
        "current_phase": "web_surface_assessment",
        "target_asset_ids": ["asset-web-1"],
        "target_assets": [
            {"asset_id": "asset-web-1", "asset_type": "subdomain", "value": "www.example.test", "status": "approved"}
        ],
        "skill_recommendations": [{"skill": {"name": "web-safe-recon"}}],
        "knowledge_hits": [{"source": {"source_id": "kb-web-safe"}}],
        "safety_policy": {
            "allowed_tool_groups": ["web_surface_safe_probe"],
            "blocked_tool_groups": ["rce_exploit"],
            "human_gate_points": ["stage2_handoff"],
            "evidence_requirements": ["Do not treat banner evidence as control."],
        },
        "guidance_policy": {
            "autonomy_mode": "bounded_exploration",
            "hard_boundaries": ["Stay in approved scope."],
            "soft_constraints": ["Keep competing hypotheses alive."],
            "drift_signals": ["Tool target does not match target_asset_ids."],
            "stall_recovery_actions": ["Change tool or profile before stopping."],
        },
        "prompt_brief": {
            "task_prompt": "Probe approved Web surface only.",
            "recommended_actions": ["Run httpx before safe templates."],
        },
    }

    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(dry_run=True),
        agent_context=context,
    )

    assert result.agent_context is not None
    assert result.agent_context.context_fingerprint == "ctx-web-001"
    assert result.agent_context.skill_names == ("web-safe-recon",)
    assert result.agent_context.knowledge_source_ids == ("kb-web-safe",)
    assert result.agent_context.autonomy_mode == "bounded_exploration"
    assert result.agent_context.soft_constraints == ("Keep competing hypotheses alive.",)
    assert result.agent_context.stall_recovery_actions == ("Change tool or profile before stopping.",)
    assert result.asset_results[0].agent_context_fingerprint == "ctx-web-001"
    assert result.worker_reports[0].worker_name == "web_surface_probe"
    assert result.worker_reports[0].context_fingerprint == "ctx-web-001"


def test_web_surface_probe_records_agent_context_target_mismatch_without_expanding_scope() -> None:
    context = {
        "schema_version": "netsec.agent_context/1",
        "context_fingerprint": "ctx-web-002",
        "agent_role": "web_asset_intelligence",
        "target_asset_ids": ["asset-other"],
    }

    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(dry_run=True),
        agent_context=context,
    )

    assert any("target mismatch" in warning for warning in result.warnings)
    assert result.asset_results[0].warnings == (
        "asset asset-web-1 is outside the supplied Agent Context target_asset_ids",
    )


def test_web_surface_command_failures_are_classified_for_repair() -> None:
    runner = FailingWebSurfaceRunner(exit_code=127, stderr="binary 'httpx' was not found")
    result = WebSurfaceProbeWorker(runner=runner).run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
        ),
    )

    assert result.command_failures[0].failure_category == "missing_tool"
    assert "Install or configure" in result.command_failures[0].repair_hint
    assert result.worker_reports[0].status == "degraded"
    assert result.repair_plan is not None
    assert result.repair_plan.status == "requires_user_action"
    assert result.repair_plan.requires_user_confirmation is True
    assert result.repair_plan.actions[0].action_type == "install_or_configure_kali_tool"
    assert result.asset_results[0].repair_actions[0].failure_category == "missing_tool"
    assert result.web_surface.urls == ()
    assert result.relations == ()

    timeout_failure = classify_web_surface_command_failure(
        WebSurfaceProbeCommandResult(
            command=WebSurfaceProbeCommand(tool_name="httpx", asset_id="asset-web-1", argv=("httpx", "-u", "x")),
            exit_code=124,
            timed_out=True,
        ),
        asset=approved_asset(),
        target="www.example.test",
    )
    assert timeout_failure.failure_category == "timeout"


def test_web_surface_repair_plan_allows_safe_retry_for_rate_limited_profile() -> None:
    runner = FailingWebSurfaceRunner(exit_code=1, stderr="429 too many requests; rate limit exceeded")
    result = WebSurfaceProbeWorker(runner=runner).run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
        ),
    )

    assert result.repair_plan is not None
    assert result.command_failures[0].failure_category == "rate_limited"
    assert result.repair_plan.status == "ready_for_agent_retry"
    assert result.repair_plan.auto_retry_eligible is True
    assert result.repair_plan.actions[0].suggested_profile_updates["execution.rate"] == "reduce"
    assert "do not approve assets or expand scope" in result.repair_plan.safety_notes[0]


def test_web_surface_probe_can_plan_explicit_port_service_tools() -> None:
    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=True,
            include_httpx=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
            include_naabu=True,
            include_nmap=True,
        ),
    )

    assert {command.tool_name for command in result.planned_commands} == {"naabu", "nmap"}
    assert all(command.safe_only for command in result.planned_commands)
    assert ("-top-ports", "100") in tuple(zip(result.planned_commands[0].argv, result.planned_commands[0].argv[1:]))
    assert "-oX" in result.planned_commands[1].argv


def test_nuclei_safe_policy_rejects_high_risk_severities_and_shapes_command() -> None:
    with pytest.raises(ValueError):
        NucleiSafeTemplatePolicy(allowed_severities=("low", "high"))

    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=True,
            include_httpx=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
            include_nuclei_safe=True,
        ),
    )
    command = result.planned_commands[0]

    assert command.tool_name == "nuclei_safe"
    assert "-severity" in command.argv
    assert "info,low,medium" in command.argv
    assert "-exclude-tags" in command.argv
    assert "rce" in command.argv[command.argv.index("-exclude-tags") + 1]


def test_web_surface_probe_executes_runner_persists_artifacts_and_merges_surface_and_findings(
    tmp_path: Path,
) -> None:
    runner = FakeWebSurfaceRunner(
        {
            "httpx": '{"url":"https://www.example.test","status_code":200,"tech":["nginx","Next.js"],"title":"Portal"}\n',
                "nuclei_safe": '{"template-id":"exposed-panel","info":{"name":"Exposed panel","severity":"medium"},"matched-at":"https://www.example.test/admin"}\n',
        }
    )

    result = WebSurfaceProbeWorker(runner=runner, artifact_store=WebSurfaceArtifactStore(tmp_path)).run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
            include_nuclei_safe=True,
        ),
    )

    assert {command.tool_name for command in runner.commands} == {"httpx", "nuclei_safe"}
    assert "https://www.example.test" in result.web_surface.urls
    assert "nginx" in result.web_surface.technologies
    assert result.candidate_findings[0].title == "Exposed panel"
    assert result.candidate_findings[0].stage_cap == "l3_candidate"
    assert result.evidence_refs
    assert result.evidence_refs[0].artifact_hash.startswith("sha256:")
    assert Path(result.evidence_refs[0].artifact_uri).exists()
    assert result.candidate_findings[0].evidence_refs[0].artifact_hash.startswith("sha256:")
    assert len(result.tool_result_envelopes) == len(result.command_results)
    assert {envelope.tool_id for envelope in result.tool_result_envelopes} == {"httpx", "nuclei_safe"}
    httpx_envelope = next(envelope for envelope in result.tool_result_envelopes if envelope.tool_id == "httpx")
    nuclei_envelope = next(envelope for envelope in result.tool_result_envelopes if envelope.tool_id == "nuclei_safe")
    assert httpx_envelope.context_policy.raw_body_in_prompt is False
    assert httpx_envelope.resource_hints[0].uri == httpx_envelope.artifact_refs[0].artifact_uri
    assert nuclei_envelope.evidence_level == "l3_candidate"
    assert nuclei_envelope.parsed_findings_preview[0]["title"] == "Exposed panel"


def test_httpx_jsonl_parser_extracts_urls_services_and_technologies() -> None:
    parsed = parse_httpx_jsonl(
        '{"url":"https://app.example.test","status_code":200,"tech":["React"],"webserver":"nginx","title":"Admin"}\n'
    )

    assert parsed.web_surface.urls == ("https://app.example.test",)
    assert parsed.web_surface.services == ("https",)
    assert "React" in parsed.web_surface.technologies
    assert "nginx" in parsed.web_surface.technologies
    assert parsed.web_surface.service_observations[0].host == "app.example.test"
    assert parsed.web_surface.service_observations[0].port == 443
    assert parsed.web_surface.service_observations[0].status_code == 200


def test_httpx_jsonl_parser_extracts_boundary_relations_and_screenshot_hints() -> None:
    parsed = parse_httpx_jsonl(
        '{"url":"https://app.example.test","final_url":"https://login.example.test/sso",'
        '"a":["198.51.100.10"],"cname":["edge.vendor.test"],'
        '"asn":{"number":"AS64500","org":"Example Transit"},'
        '"cdn_name":"CloudFront","waf":"AWS WAF",'
        '"favicon_hash":"12345","screenshot_path":"runtime/screenshots/app.png"}\n'
    )

    relation_pairs = {(hint.relation_type.value, hint.to_asset_id) for hint in parsed.relation_hints}

    assert "https://login.example.test/sso" in parsed.web_surface.urls
    assert "redirect:cross_domain:https://login.example.test/sso" in parsed.web_surface.exposure_signals
    assert ("redirects_to", "url:https://login.example.test/sso") in relation_pairs
    assert ("resolves_to", "ip:198.51.100.10") in relation_pairs
    assert ("cname_to", "cname:edge.vendor.test") in relation_pairs
    assert ("belongs_to_asn", "asn:as64500") in relation_pairs
    assert parsed.web_surface.cdn == "CloudFront"
    assert parsed.web_surface.waf == "AWS WAF"
    # CDN/WAF belong to their dedicated fields: the technology inventory must
    # stay a technology list (no "cdn-provider:"/"waf-provider:" pseudo tokens),
    # while boundary signals such as the ASN org stay out of it too.
    assert not any(token.startswith(("cdn-provider:", "waf-provider:", "asn-org:")) for token in parsed.web_surface.technologies)
    assert parsed.screenshot_hints == ("runtime/screenshots/app.png",)


def test_web_surface_probe_builds_hosts_service_relations() -> None:
    result = WebSurfaceProbeWorker().run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(dry_run=True),
    )

    assert result.relations
    assert {relation.relation_type.value for relation in result.relations} == {"hosts_service"}
    assert result.relations[0].from_asset_id == "asset-web-1"
    assert result.relations[0].to_asset_id.startswith("websvc_")


def test_web_surface_probe_materializes_parser_relation_hints_and_screenshot_evidence(tmp_path: Path) -> None:
    runner = FakeWebSurfaceRunner(
        {
            "httpx": '{"url":"https://www.example.test","final_url":"https://login.example.test/sso",'
            '"a":["203.0.113.11"],"screenshot_path":"runtime/screenshots/www.png"}\n'
        }
    )

    result = WebSurfaceProbeWorker(runner=runner, artifact_store=WebSurfaceArtifactStore(tmp_path)).run(
        (approved_asset(),),
        profile=WebSurfaceProbeProfile(
            dry_run=False,
            include_tlsx=False,
            include_wafw00f=False,
            include_cdncheck=False,
        ),
    )

    relation_pairs = {(relation.relation_type.value, relation.to_asset_id) for relation in result.relations}

    assert ("redirects_to", "url:https://login.example.test/sso") in relation_pairs
    assert ("resolves_to", "ip:203.0.113.11") in relation_pairs
    assert result.web_surface.screenshots[0].evidence_type.value == "screenshot"
    assert result.tool_result_envelopes[0].key_facts
    assert any(fact["type"] == "asset_relation_hints" for fact in result.tool_result_envelopes[0].key_facts)


def test_katana_jsonl_parser_classifies_web_api_admin_login_and_exposure_surface() -> None:
    parsed = parse_katana_jsonl(
        "\n".join(
            [
                '{"url":"https://app.example.test/api/v1/users"}',
                '{"url":"https://app.example.test/admin"}',
                '{"url":"https://app.example.test/login"}',
                '{"url":"https://app.example.test/.env"}',
            ]
        )
    )

    assert "https://app.example.test/api/v1/users" in parsed.web_surface.api_endpoints
    assert "https://app.example.test/admin" in parsed.web_surface.admin_interfaces
    assert "https://app.example.test/login" in parsed.web_surface.login_interfaces
    assert "https://app.example.test/.env" in parsed.web_surface.exposure_signals
    assert "/api/v1/users" in parsed.web_surface.observed_paths


def test_katana_jsonl_parser_creates_web_family_candidate_findings() -> None:
    parsed = parse_katana_jsonl(
        "\n".join(
            [
                '{"url":"https://app.example.test/openapi.json"}',
                '{"url":"https://app.example.test/admin"}',
                '{"url":"https://app.example.test/.env"}',
                '{"url":"https://files.s3.amazonaws.com/public"}',
            ]
        )
    )

    categories = {finding.category for finding in parsed.candidate_findings}

    assert {"api-schema-exposed", "admin-interface", "exposed-config", "cloud-storage-exposure"} <= categories


def test_nuclei_jsonl_parser_creates_l3_candidate_findings() -> None:
    parsed = parse_nuclei_jsonl(
        '{"template-id":"exposed-panel","info":{"name":"Exposed admin panel","severity":"medium"}}\n',
        run_id="web_surface_test",
        asset=approved_asset(),
    )

    assert parsed.candidate_findings[0].category == "exposed-panel"
    assert parsed.candidate_findings[0].severity_signal == "medium"
    # The parser describes the finding; it does not mint evidence.  It used to invent
    # ``evidence_<run>_<asset>_nuclei`` (no digest, hard-coded producer), which every
    # results report then cited as evidence the platform does not have.
    assert parsed.candidate_findings[0].evidence_refs == ()


def test_a_nuclei_finding_cites_the_recorded_command_evidence_and_nothing_else() -> None:
    """The binding step attaches the one reference the platform actually recorded."""

    from netsec_web_intel_agent.web_surface import _attach_command_evidence_to_parsed_result

    parsed = parse_nuclei_jsonl(
        '{"template-id":"exposed-panel","info":{"name":"Exposed admin panel","severity":"medium"}}\n',
        run_id="web_surface_test",
        asset=approved_asset(),
    )
    recorded = EvidenceReference(
        evidence_id="evidence_web_surface_test_asset_url_1_nuclei_safe_fa473a3b34ee",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=TargetBinding(url="http://app.example.test/"),
        artifact_uri="runtime/evidence/web-surface/nuclei-safe.jsonl",
        artifact_hash="sha256:" + "0" * 64,
        evidence_type=EvidenceType.RAW_OUTPUT,
    )

    bound = _attach_command_evidence_to_parsed_result(parsed, recorded)

    refs = bound.candidate_findings[0].evidence_refs
    assert [ref.evidence_id for ref in refs] == [recorded.evidence_id]


def test_nuclei_jsonl_parser_normalizes_common_web_families() -> None:
    parsed = parse_nuclei_jsonl(
        "\n".join(
            [
                '{"template-id":"http-missing-security-headers","info":{"name":"Missing security headers","severity":"low","tags":"misconfig,headers"},"matched-at":"https://app.example.test"}',
                '{"template-id":"cors-misconfiguration","info":{"name":"CORS Misconfiguration","severity":"medium","tags":["cors"]}}',
                '{"template-id":"s3-bucket-exposure","info":{"name":"S3 Bucket Exposure","severity":"medium","tags":["cloud","exposure"]}}',
            ]
        ),
            run_id="web_surface_test",
            asset=approved_asset(),
        )

    assert {finding.category for finding in parsed.candidate_findings} == {
        "cloud-exposure",
        "cors-misconfiguration",
    }
    assert not any(
        finding.category == "missing-security-headers" for finding in parsed.candidate_findings
    )


def test_tlsx_jsonl_parser_extracts_certificate_name_relations() -> None:
    parsed = parse_tlsx_jsonl(
        '{"host":"app.example.test","issuer_cn":"Example CA","subject_cn":"app.example.test",'
        '"dns_names":["app.example.test","api.example.test","*.edge.example.test"]}\n'
    )

    relation_pairs = {(hint.relation_type.value, hint.to_asset_id) for hint in parsed.relation_hints}

    assert "tls-issuer:Example CA" in parsed.web_surface.technologies
    assert "tls-san:api.example.test" in parsed.web_surface.technologies
    assert ("certificate_names", "cert-name:api.example.test") in relation_pairs
    assert ("certificate_names", "cert-name:edge.example.test") in relation_pairs


def test_naabu_and_nmap_parsers_create_service_observations() -> None:
    naabu = parse_naabu_jsonl(
        "\n".join(
            [
                '{"host":"www.example.test","port":443}',
                '{"ip":"192.0.2.10","port":"22"}',
            ]
        )
    )
    assert {"https", "ssh"} <= set(naabu.web_surface.services)
    assert any(observation.url == "https://www.example.test" for observation in naabu.web_surface.service_observations)
    assert any(observation.service == "ssh" for observation in naabu.web_surface.service_observations)

    nmap = parse_nmap_xml(
        """
        <nmaprun>
          <host>
            <address addr="192.0.2.20" addrtype="ipv4"/>
            <ports>
              <port protocol="tcp" portid="8080">
                <state state="open"/>
                <service name="http" product="nginx" version="1.24"/>
              </port>
              <port protocol="tcp" portid="25">
                <state state="closed"/>
                <service name="smtp"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
    )

    assert nmap.web_surface.services == ("http",)
    assert nmap.web_surface.service_observations[0].url == "http://192.0.2.20:8080"
    assert "nmap-product:nginx" in nmap.web_surface.technologies


def test_httpx_json_response_at_root_is_classified_as_api_endpoint() -> None:
    from netsec_web_intel_agent.web_surface import parse_httpx_jsonl

    stdout = '{"url":"http://target:9090/","status_code":200,"content_type":"application/json","title":"HTTP API","tech":[]}\n'
    result = parse_httpx_jsonl(stdout)
    assert "http://target:9090/" in result.web_surface.api_endpoints
    assert any("api" in f.category.lower() or "api" in f.title.lower() for f in result.candidate_findings)


def test_httpx_html_response_at_root_is_not_api_endpoint() -> None:
    from netsec_web_intel_agent.web_surface import parse_httpx_jsonl

    stdout = '{"url":"http://target:9090/","status_code":200,"content_type":"text/html","title":"Welcome","tech":[]}\n'
    result = parse_httpx_jsonl(stdout)
    assert "http://target:9090/" not in result.web_surface.api_endpoints


def test_httpx_fingerprints_stay_context_not_proof_obligations() -> None:
    parsed = parse_httpx_jsonl(
        '{"url":"https://app.example.test","status_code":200,"webserver":"Apache/2.4.25",'
        '"waf":"AWS WAF",'
        '"header":{"server":"Apache/2.4.25","strict-transport-security":"max-age=31536000"}}\n'
    )
    categories = {finding.category for finding in parsed.candidate_findings}
    assert categories == set()
    assert "Apache HTTP Server 2.4.25" in parsed.web_surface.technologies
    assert parsed.web_surface.waf == "AWS WAF"
    assert parsed.web_surface.security_headers.get("strict-transport-security") == "max-age=31536000"


def test_session_cookies_and_headers_reach_every_header_capable_probe() -> None:
    """An authenticated session is a probe input, not a per-tool special case."""

    asset = approved_asset(AssetType.URL, "http://app.example.test/")
    profile = WebSurfaceProbeProfile(
        dry_run=True,
        include_httpx=True,
        include_katana=True,
        include_nuclei_safe=True,
        session_cookies=(("PHPSESSID", "abc123"),),
        session_headers=(("X-Test-Identity", "reader"),),
    )
    commands = tuple(_commands_for_asset(asset, "http://app.example.test/", profile=profile))
    for tool in ("httpx", "katana", "nuclei_safe"):
        argv = next(command.argv for command in commands if command.tool_name == tool)
        assert "Cookie: PHPSESSID=abc123" in argv, tool
        assert "X-Test-Identity: reader" in argv, tool


def test_probe_without_a_session_carries_no_cookie_header() -> None:
    asset = approved_asset(AssetType.URL, "http://app.example.test/")
    profile = WebSurfaceProbeProfile(dry_run=True, include_httpx=True, include_katana=True)
    commands = tuple(_commands_for_asset(asset, "http://app.example.test/", profile=profile))
    assert not any("Cookie:" in token for command in commands for token in command.argv)


def test_persisted_command_arguments_redact_sensitive_headers() -> None:
    """Evidence keeps the request shape, never the session credential."""

    argv = (
        "pd-httpx",
        "-u",
        "http://app.example.test/",
        "-H",
        "Cookie: PHPSESSID=abc123",
        "-H",
        "X-Test-Identity: reader",
        "-H",
        "Authorization: Bearer secret-token-value",
    )
    redacted = redact_command_arguments(argv)
    assert "Cookie: [REDACTED]" in redacted
    assert "Authorization: [REDACTED]" in redacted
    # a non-sensitive header and the request target stay readable
    assert "X-Test-Identity: reader" in redacted
    assert "http://app.example.test/" in redacted
    assert not any("abc123" in token for token in redacted)
    assert not any("secret-token-value" in token for token in redacted)
