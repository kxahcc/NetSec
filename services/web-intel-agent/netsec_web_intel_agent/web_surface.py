from __future__ import annotations

import json
import hashlib
import shutil
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from netsec_v2_contracts import (
    Asset,
    AssetRelation,
    AssetStatus,
    AssetType,
    CandidateFinding,
    ContractViolation,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    RelationType,
    TargetBinding,
    WebServiceObservation,
    WebSurface,
    require_asset_approved,
    require_stage1_action_allowed,
)


class NucleiSafeTemplatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_severities: tuple[str, ...] = ("info", "low", "medium")
    include_tags: tuple[str, ...] = ("exposure", "misconfig", "tech")
    exclude_tags: tuple[str, ...] = (
        "rce",
        "intrusive",
        "dos",
        "exploit",
        "exploitation",
        "bruteforce",
        "fuzz",
        "oast",
        "credential-stuffing",
    )

    @field_validator("allowed_severities", "include_tags", "exclude_tags")
    @classmethod
    def normalize_values(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_dedupe(str(value).strip().lower() for value in values))

    @model_validator(mode="after")
    def require_stage1_safe_bounds(self) -> NucleiSafeTemplatePolicy:
        unsafe_severities = {"high", "critical"}
        requested_unsafe = unsafe_severities & set(self.allowed_severities)
        if requested_unsafe:
            raise ValueError(f"Stage 1 nuclei safe policy cannot allow severities: {sorted(requested_unsafe)}")
        if not self.include_tags:
            raise ValueError("Stage 1 nuclei safe policy requires at least one include tag")
        return self

    def command_args(self) -> tuple[str, ...]:
        args = [
            "-severity",
            ",".join(self.allowed_severities),
            "-tags",
            ",".join(self.include_tags),
        ]
        if self.exclude_tags:
            args.extend(["-exclude-tags", ",".join(self.exclude_tags)])
        return tuple(args)


class WebSurfaceProbeProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_names: tuple[str, ...] = Field(default_factory=tuple)
    dry_run: bool = True
    max_assets: int | None = Field(default=None, ge=0)
    include_httpx: bool = True
    include_tlsx: bool = True
    include_wafw00f: bool = True
    include_cdncheck: bool = True
    include_katana: bool = False
    include_nuclei_safe: bool = False
    include_naabu: bool = False
    include_nmap: bool = False
    nuclei_safe_policy: NucleiSafeTemplatePolicy = Field(default_factory=NucleiSafeTemplatePolicy)


class WebSurfaceProbeCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    argv: tuple[str, ...] = Field(min_length=1)
    stdin: str | None = None
    env_keys: tuple[str, ...] = Field(default_factory=tuple)
    safe_only: bool = True
    evidence_hint: str | None = None


class WebSurfaceProbeCommandResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    command: WebSurfaceProbeCommand
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False


class WebSurfaceToolAvailability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    binary: str
    available: bool
    resolved_path: str | None = None


class WebSurfaceProbeAssetResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str
    target: str
    planned_commands: tuple[WebSurfaceProbeCommand, ...] = Field(default_factory=tuple)
    command_results: tuple[WebSurfaceProbeCommandResult, ...] = Field(default_factory=tuple)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


class WebSurfaceProbeRunResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1)
    dry_run: bool
    asset_results: tuple[WebSurfaceProbeAssetResult, ...] = Field(default_factory=tuple)
    planned_commands: tuple[WebSurfaceProbeCommand, ...] = Field(default_factory=tuple)
    command_results: tuple[WebSurfaceProbeCommandResult, ...] = Field(default_factory=tuple)
    web_surface: WebSurface = Field(default_factory=WebSurface)
    relations: tuple[AssetRelation, ...] = Field(default_factory=tuple)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[EvidenceReference, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)
    truncated: bool = False


class WebSurfaceArtifact(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact_uri: str = Field(min_length=1)
    artifact_hash: str = Field(min_length=1)
    byte_count: int = Field(ge=0)


class WebSurfaceCommandRunner(Protocol):
    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult: ...


class WebSurfaceArtifactStore:
    """Writes Web surface command output artifacts for later evidence review."""

    def __init__(self, root: str | Path = "runtime/evidence/web-surface") -> None:
        self.root = Path(root)

    def write_command_result(
        self,
        *,
        run_id: str,
        asset: Asset,
        command: WebSurfaceProbeCommand,
        result: WebSurfaceProbeCommandResult,
    ) -> WebSurfaceArtifact:
        document = {
            "schema_version": "netsec.web_surface_artifact/1",
            "run_id": run_id,
            "asset_id": asset.asset_id,
            "asset_type": asset.asset_type.value,
            "asset_value": asset.value,
            "command": command.model_dump(mode="json"),
            "result": result.model_dump(mode="json"),
        }
        payload = json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        artifact_path = (
            self.root
            / _safe_path_part(run_id)
            / _safe_path_part(asset.asset_id)
            / f"{_safe_path_part(command.tool_name)}-{digest[:12]}.json"
        )
        artifact_path.parent.mkdir(parents=True, exist_ok=True)
        artifact_path.write_bytes(payload)
        return WebSurfaceArtifact(
            artifact_uri=artifact_path.as_posix(),
            artifact_hash=f"sha256:{digest}",
            byte_count=len(payload),
        )


class WebSurfaceToolExecutionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_binaries: tuple[str, ...] = (
        "httpx",
        "tlsx",
        "wafw00f",
        "cdncheck",
        "katana",
        "nuclei",
        "naabu",
        "nmap",
    )
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_stdout_bytes: int = Field(default=2_000_000, ge=1024)
    max_stderr_bytes: int = Field(default=200_000, ge=1024)


class LocalWebSurfaceCommandRunner:
    """Local subprocess runner for non-destructive Web surface tooling."""

    def __init__(self, policy: WebSurfaceToolExecutionPolicy | None = None) -> None:
        self.policy = policy or WebSurfaceToolExecutionPolicy()

    def run(self, command: WebSurfaceProbeCommand) -> WebSurfaceProbeCommandResult:
        if not command.safe_only:
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=126,
                stderr="command is not marked safe_only",
            )
        if not self._is_allowed(command.argv[0]):
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=126,
                stderr=f"binary {command.argv[0]!r} is not allowed for Web surface probing",
            )
        try:
            completed = subprocess.run(
                list(command.argv),
                check=False,
                capture_output=True,
                text=True,
                input=command.stdin,
                timeout=self.policy.timeout_seconds,
            )
        except FileNotFoundError:
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=127,
                stderr=f"binary {command.argv[0]!r} was not found",
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _coerce_output(exc.stdout)
            stderr = _coerce_output(exc.stderr) or "command timed out"
            return WebSurfaceProbeCommandResult(
                command=command,
                exit_code=124,
                stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
                stderr=_truncate_text(stderr, self.policy.max_stderr_bytes),
                timed_out=True,
                stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
                stderr_truncated=_is_truncated(stderr, self.policy.max_stderr_bytes),
            )
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        return WebSurfaceProbeCommandResult(
            command=command,
            exit_code=completed.returncode,
            stdout=_truncate_text(stdout, self.policy.max_stdout_bytes),
            stderr=_truncate_text(stderr, self.policy.max_stderr_bytes),
            stdout_truncated=_is_truncated(stdout, self.policy.max_stdout_bytes),
            stderr_truncated=_is_truncated(stderr, self.policy.max_stderr_bytes),
        )

    def inspect_tools(self) -> tuple[WebSurfaceToolAvailability, ...]:
        return tuple(
            WebSurfaceToolAvailability(
                binary=binary,
                available=(resolved := shutil.which(binary)) is not None,
                resolved_path=resolved,
            )
            for binary in self.policy.allowed_binaries
        )

    def _is_allowed(self, binary: str) -> bool:
        requested = {binary, Path(binary).name}
        return bool(requested & set(self.policy.allowed_binaries))


class WebSurfaceProbeWorker:
    def __init__(
        self,
        *,
        runner: WebSurfaceCommandRunner | None = None,
        artifact_store: WebSurfaceArtifactStore | None = None,
    ) -> None:
        self.runner = runner
        self.artifact_store = artifact_store

    def run(
        self,
        assets: Sequence[Asset],
        *,
        profile: WebSurfaceProbeProfile | None = None,
    ) -> WebSurfaceProbeRunResult:
        active_profile = profile or WebSurfaceProbeProfile()
        require_stage1_action_allowed("web_surface_probe")
        run_id = f"web_surface_{uuid4().hex}"
        approved_assets = _approved_assets(assets)
        max_assets = active_profile.max_assets if active_profile.max_assets is not None else len(approved_assets)
        truncated = len(approved_assets) > max_assets
        selected_assets = approved_assets[:max_assets]
        warnings = []
        if truncated:
            warnings.append(f"web surface asset quota truncated {len(approved_assets)} assets to {max_assets}")

        asset_results = tuple(
            self._probe_asset(asset, profile=active_profile, run_id=run_id) for asset in selected_assets
        )
        return WebSurfaceProbeRunResult(
            run_id=run_id,
            dry_run=active_profile.dry_run,
            asset_results=asset_results,
            planned_commands=tuple(command for result in asset_results for command in result.planned_commands),
            command_results=tuple(command for result in asset_results for command in result.command_results),
            web_surface=_merge_web_surfaces(result.web_surface for result in asset_results),
            relations=tuple(relation for result in asset_results for relation in result.relations),
            candidate_findings=tuple(finding for result in asset_results for finding in result.candidate_findings),
            evidence_refs=tuple(ref for result in asset_results for ref in result.evidence_refs),
            warnings=tuple([*warnings, *(warning for result in asset_results for warning in result.warnings)]),
            truncated=truncated,
        )

    def _probe_asset(
        self,
        asset: Asset,
        *,
        profile: WebSurfaceProbeProfile,
        run_id: str,
    ) -> WebSurfaceProbeAssetResult:
        try:
            target = web_probe_target(asset)
        except ContractViolation as exc:
            return WebSurfaceProbeAssetResult(asset_id=asset.asset_id, target=asset.value, warnings=(str(exc),))
        commands = tuple(_commands_for_asset(asset, target, profile=profile))
        if profile.dry_run:
            return WebSurfaceProbeAssetResult(
                asset_id=asset.asset_id,
                target=target,
                planned_commands=commands,
                web_surface=_surface_from_target(target),
                relations=_relations_for_asset_surface(asset, _surface_from_target(target)),
            )
        if self.runner is None:
            return WebSurfaceProbeAssetResult(
                asset_id=asset.asset_id,
                target=target,
                planned_commands=commands,
                warnings=("web surface runner is required when dry_run is false",),
                web_surface=_surface_from_target(target),
                relations=_relations_for_asset_surface(asset, _surface_from_target(target)),
            )
        results: list[WebSurfaceProbeCommandResult] = []
        warnings: list[str] = []
        evidence_refs: list[EvidenceReference] = []
        surface_fragments: list[WebSurface] = [_surface_from_target(target)]
        findings: list[CandidateFinding] = []
        for command in commands:
            result = self.runner.run(command)
            results.append(result)
            if result.exit_code != 0:
                warnings.append(f"{command.tool_name} exited {result.exit_code} for {target}: {result.stderr.strip()}")
            artifact: WebSurfaceArtifact | None = None
            command_evidence_ref: EvidenceReference | None = None
            if result.stdout or result.stderr:
                if self.artifact_store is not None:
                    artifact = self.artifact_store.write_command_result(
                        run_id=run_id,
                        asset=asset,
                        command=command,
                        result=result,
                    )
                command_evidence_ref = _evidence_ref(run_id, asset, command, result, artifact=artifact)
                evidence_refs.append(command_evidence_ref)
            parsed = parse_web_surface_command_result(
                result,
                run_id=run_id,
                asset=asset,
                evidence_hint=(artifact.artifact_uri if artifact else None),
                artifact_hash=(artifact.artifact_hash if artifact else None),
            )
            surface_fragments.append(_attach_evidence_to_service_observations(parsed.web_surface, command_evidence_ref))
            findings.extend(parsed.candidate_findings)
            warnings.extend(parsed.warnings)
        web_surface = _merge_web_surfaces(surface_fragments)
        return WebSurfaceProbeAssetResult(
            asset_id=asset.asset_id,
            target=target,
            planned_commands=commands,
            command_results=tuple(results),
            web_surface=web_surface,
            relations=_relations_for_asset_surface(asset, web_surface),
            candidate_findings=tuple(findings),
            evidence_refs=tuple(evidence_refs),
            warnings=tuple(warnings),
        )


class ParsedWebSurfaceResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    web_surface: WebSurface = Field(default_factory=WebSurface)
    candidate_findings: tuple[CandidateFinding, ...] = Field(default_factory=tuple)
    warnings: tuple[str, ...] = Field(default_factory=tuple)


def web_probe_target(asset: Asset) -> str:
    require_asset_approved(asset)
    if asset.asset_type is AssetType.URL:
        return asset.value
    if asset.asset_type in {AssetType.ROOT_DOMAIN, AssetType.SUBDOMAIN, AssetType.IP}:
        return asset.value
    raise ContractViolation(f"asset type {asset.asset_type.value} cannot be used for Web surface probing")


def parse_web_surface_command_result(
    result: WebSurfaceProbeCommandResult,
    *,
    run_id: str,
    asset: Asset,
    evidence_hint: str | None = None,
    artifact_hash: str | None = None,
) -> ParsedWebSurfaceResult:
    if result.command.tool_name == "httpx":
        return parse_httpx_jsonl(result.stdout)
    if result.command.tool_name == "nuclei_safe":
        return parse_nuclei_jsonl(
            result.stdout,
            run_id=run_id,
            asset=asset,
            evidence_hint=evidence_hint or result.command.evidence_hint,
            artifact_hash=artifact_hash,
        )
    if result.command.tool_name == "wafw00f":
        return parse_wafw00f_output(result.stdout)
    if result.command.tool_name == "cdncheck":
        return parse_cdncheck_output(result.stdout)
    if result.command.tool_name == "tlsx":
        return parse_tlsx_jsonl(result.stdout)
    if result.command.tool_name == "katana":
        return parse_katana_jsonl(result.stdout)
    if result.command.tool_name == "naabu":
        return parse_naabu_jsonl(result.stdout)
    if result.command.tool_name == "nmap":
        return parse_nmap_xml(result.stdout)
    return ParsedWebSurfaceResult()


def parse_httpx_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    technologies: list[str] = []
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    warnings: list[str] = []
    for line_number, document in _iter_jsonl(stdout, "httpx", warnings):
        if not isinstance(document, dict):
            warnings.append(f"httpx JSONL line {line_number} was not an object")
            continue
        url = _first_string(document, ("url", "input", "host"))
        if url:
            normalized_url = _url_with_scheme(url, document)
            urls.append(normalized_url)
            classification = _classify_web_url(normalized_url)
            observed_paths.extend(classification["observed_paths"])
            api_endpoints.extend(classification["api_endpoints"])
            admin_interfaces.extend(classification["admin_interfaces"])
            login_interfaces.extend(classification["login_interfaces"])
            exposure_signals.extend(classification["exposure_signals"])
            services.append(_service_from_url(normalized_url))
        tech_values = document.get("tech")
        if isinstance(tech_values, list):
            technologies.extend(str(item) for item in tech_values if str(item).strip())
        webserver = document.get("webserver")
        if isinstance(webserver, str) and webserver.strip():
            technologies.append(webserver.strip())
        title = document.get("title")
        if isinstance(title, str) and title.strip():
            technologies.append(f"title:{title.strip()[:80]}")
        if url:
            service_observations.append(
                _service_observation_from_url(
                    normalized_url,
                    source_tool="httpx",
                    status_code=_coerce_status_code(document),
                    title=_coerce_str(document.get("title")),
                    technologies=_coerce_technology_tuple(tech_values),
                )
            )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            urls=tuple(_dedupe(urls)),
            observed_paths=tuple(_dedupe(observed_paths)),
            api_endpoints=tuple(_dedupe(api_endpoints)),
            admin_interfaces=tuple(_dedupe(admin_interfaces)),
            login_interfaces=tuple(_dedupe(login_interfaces)),
            exposure_signals=tuple(_dedupe(exposure_signals)),
            technologies=tuple(_dedupe(technologies)),
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        warnings=tuple(warnings),
    )


def parse_nuclei_jsonl(
    stdout: str,
    *,
    run_id: str,
    asset: Asset,
    evidence_hint: str | None,
    artifact_hash: str | None = None,
) -> ParsedWebSurfaceResult:
    findings: list[CandidateFinding] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "nuclei", warnings):
        if not isinstance(document, dict):
            continue
        info = document.get("info") if isinstance(document.get("info"), dict) else {}
        title = _coerce_str(info.get("name")) or _coerce_str(document.get("template-id")) or "Nuclei safe finding"
        category = _coerce_str(document.get("template-id")) or "nuclei_safe"
        severity = _coerce_str(info.get("severity")) or "unknown"
        evidence_id = f"evidence_{run_id}_{asset.asset_id}_nuclei"
        findings.append(
            CandidateFinding(
                finding_id=f"finding_{run_id}_{len(findings) + 1}",
                title=title,
                category=category,
                severity_signal=severity,
                stage_cap="l3_candidate",
                evidence_refs=(
                    EvidenceReference(
                        evidence_id=evidence_id,
                        stage=EvidenceStage.WEB_ASSET,
                        target_binding=_target_binding(asset),
                        artifact_uri=evidence_hint or f"web-surface://{run_id}/{asset.asset_id}/nuclei",
                        artifact_hash=artifact_hash,
                        evidence_type=EvidenceType.RAW_OUTPUT,
                    ),
                ),
            )
        )
    return ParsedWebSurfaceResult(candidate_findings=tuple(findings), warnings=tuple(warnings))


def parse_wafw00f_output(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    try:
        document = json.loads(stdout)
    except json.JSONDecodeError:
        detected = _best_effort_keyword(stdout, ("cloudflare", "akamai", "imperva", "sucuri", "aws", "azure"))
        return ParsedWebSurfaceResult(web_surface=WebSurface(waf=detected))
    waf = _extract_named_value(document, ("waf", "firewall", "detected_by", "manufacturer"))
    return ParsedWebSurfaceResult(web_surface=WebSurface(waf=waf))


def parse_cdncheck_output(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    warnings: list[str] = []
    cdn_values: list[str] = []
    for _, document in _iter_jsonl(stdout, "cdncheck", warnings):
        cdn = _extract_named_value(document, ("cdn", "provider", "matched"))
        if cdn:
            cdn_values.append(cdn)
    if not cdn_values:
        detected = _best_effort_keyword(stdout, ("cloudflare", "akamai", "fastly", "cloudfront", "azure", "google"))
        if detected:
            cdn_values.append(detected)
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(cdn=", ".join(_dedupe(cdn_values)) or None),
        warnings=tuple(warnings),
    )


def parse_tlsx_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    technologies: list[str] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "tlsx", warnings):
        issuer = _extract_named_value(document, ("issuer_cn", "issuer", "issuer_org"))
        subject = _extract_named_value(document, ("subject_cn", "subject"))
        if issuer:
            technologies.append(f"tls-issuer:{issuer}")
        if subject:
            technologies.append(f"tls-subject:{subject}")
    return ParsedWebSurfaceResult(web_surface=WebSurface(technologies=tuple(_dedupe(technologies))), warnings=tuple(warnings))


def parse_katana_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    warnings: list[str] = []
    for _, document in _iter_jsonl(stdout, "katana", warnings):
        url = _first_string(document, ("request", "url", "endpoint"))
        if url:
            urls.append(url)
            services.append(_service_from_url(url))
            service_observations.append(_service_observation_from_url(url, source_tool="katana"))
            classification = _classify_web_url(url)
            observed_paths.extend(classification["observed_paths"])
            api_endpoints.extend(classification["api_endpoints"])
            admin_interfaces.extend(classification["admin_interfaces"])
            login_interfaces.extend(classification["login_interfaces"])
            exposure_signals.extend(classification["exposure_signals"])
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            urls=tuple(_dedupe(urls)),
            observed_paths=tuple(_dedupe(observed_paths)),
            api_endpoints=tuple(_dedupe(api_endpoints)),
            admin_interfaces=tuple(_dedupe(admin_interfaces)),
            login_interfaces=tuple(_dedupe(login_interfaces)),
            exposure_signals=tuple(_dedupe(exposure_signals)),
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        warnings=tuple(warnings),
    )


def parse_naabu_jsonl(stdout: str) -> ParsedWebSurfaceResult:
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    warnings: list[str] = []
    for line_number, document in _iter_jsonl(stdout, "naabu", warnings):
        if not isinstance(document, dict):
            warnings.append(f"naabu JSONL line {line_number} was not an object")
            continue
        host = _first_string(document, ("host", "ip", "hostname"))
        port = _coerce_port(document.get("port"))
        if not host or port is None:
            warnings.append(f"naabu JSONL line {line_number} missing host or port")
            continue
        service = _service_name_for_port(port)
        scheme = _scheme_for_service(service, port)
        services.append(service)
        service_observations.append(
            _service_observation_from_network(
                host=host,
                port=port,
                service=service,
                scheme=scheme,
                source_tool="naabu",
            )
        )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            services=tuple(_dedupe(services)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        ),
        warnings=tuple(warnings),
    )


def parse_nmap_xml(stdout: str) -> ParsedWebSurfaceResult:
    if not stdout.strip():
        return ParsedWebSurfaceResult()
    try:
        root = ET.fromstring(stdout)
    except ET.ParseError as exc:
        return ParsedWebSurfaceResult(warnings=(f"nmap XML parse failed: {exc}",))
    services: list[str] = []
    technologies: list[str] = []
    service_observations: list[WebServiceObservation] = []
    for host_node in root.findall("host"):
        host = _nmap_host_label(host_node)
        if not host:
            continue
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            if state_node is not None and state_node.attrib.get("state") != "open":
                continue
            port = _coerce_port(port_node.attrib.get("portid"))
            if port is None:
                continue
            service_node = port_node.find("service")
            service = (
                _coerce_str(service_node.attrib.get("name")) if service_node is not None else None
            ) or _service_name_for_port(port)
            scheme = _scheme_for_service(service, port)
            technologies.extend(_nmap_technology_tokens(service_node))
            services.append(service)
            service_observations.append(
                _service_observation_from_network(
                    host=host,
                    port=port,
                    service=service,
                    scheme=scheme,
                    source_tool="nmap",
                    technologies=_nmap_technology_tokens(service_node),
                )
            )
    return ParsedWebSurfaceResult(
        web_surface=WebSurface(
            services=tuple(_dedupe(services)),
            technologies=tuple(_dedupe(technologies)),
            service_observations=tuple(_dedupe_service_observations(service_observations)),
        )
    )


def _commands_for_asset(
    asset: Asset,
    target: str,
    *,
    profile: WebSurfaceProbeProfile,
) -> Iterable[WebSurfaceProbeCommand]:
    selected = set(profile.tool_names)
    urls = _candidate_urls(target)
    host = _host_for_tools(target)
    if profile.include_httpx and _tool_enabled("httpx", selected):
        for url in urls:
            yield WebSurfaceProbeCommand(
                tool_name="httpx",
                asset_id=asset.asset_id,
                argv=("httpx", "-u", url, "-json", "-silent", "-title", "-tech-detect", "-status-code", "-location"),
                evidence_hint=f"web-surface://{asset.asset_id}/httpx/{url}",
            )
    if profile.include_tlsx and host and _tool_enabled("tlsx", selected):
        yield WebSurfaceProbeCommand(
            tool_name="tlsx",
            asset_id=asset.asset_id,
            argv=("tlsx", "-json", "-silent"),
            stdin=f"{host}\n",
            evidence_hint=f"web-surface://{asset.asset_id}/tlsx/{host}",
        )
    if profile.include_wafw00f and _tool_enabled("wafw00f", selected):
        for url in urls[:1]:
            yield WebSurfaceProbeCommand(
                tool_name="wafw00f",
                asset_id=asset.asset_id,
                argv=("wafw00f", url, "-o", "-", "-f", "json"),
                evidence_hint=f"web-surface://{asset.asset_id}/wafw00f/{url}",
            )
    if profile.include_cdncheck and host and _tool_enabled("cdncheck", selected):
        yield WebSurfaceProbeCommand(
            tool_name="cdncheck",
            asset_id=asset.asset_id,
            argv=("cdncheck", "-i", host, "-json"),
            evidence_hint=f"web-surface://{asset.asset_id}/cdncheck/{host}",
        )
    if profile.include_naabu and host and _tool_enabled("naabu", selected):
        yield WebSurfaceProbeCommand(
            tool_name="naabu",
            asset_id=asset.asset_id,
            argv=("naabu", "-host", host, "-json", "-silent", "-top-ports", "100"),
            evidence_hint=f"web-surface://{asset.asset_id}/naabu/{host}",
        )
    if profile.include_nmap and host and _tool_enabled("nmap", selected):
        yield WebSurfaceProbeCommand(
            tool_name="nmap",
            asset_id=asset.asset_id,
            argv=("nmap", "-Pn", "-sV", "--version-light", "--top-ports", "100", "-oX", "-", host),
            evidence_hint=f"web-surface://{asset.asset_id}/nmap/{host}",
        )
    if profile.include_katana and _tool_enabled("katana", selected):
        for url in urls[:1]:
            yield WebSurfaceProbeCommand(
                tool_name="katana",
                asset_id=asset.asset_id,
                argv=("katana", "-u", url, "-json", "-silent"),
                evidence_hint=f"web-surface://{asset.asset_id}/katana/{url}",
            )
    if profile.include_nuclei_safe and _tool_enabled("nuclei_safe", selected):
        for url in urls:
            yield WebSurfaceProbeCommand(
                tool_name="nuclei_safe",
                asset_id=asset.asset_id,
                argv=(
                    "nuclei",
                    "-u",
                    url,
                    "-jsonl",
                    "-silent",
                    *profile.nuclei_safe_policy.command_args(),
                ),
                evidence_hint=f"web-surface://{asset.asset_id}/nuclei-safe/{url}",
            )


def _approved_assets(assets: Sequence[Asset]) -> list[Asset]:
    approved: list[Asset] = []
    for asset in assets:
        require_asset_approved(asset)
        if asset.status is not AssetStatus.APPROVED:
            raise ContractViolation(f"asset {asset.asset_id} must be approved")
        approved.append(asset)
    return approved


def _surface_from_target(target: str) -> WebSurface:
    urls = _candidate_urls(target)
    services = tuple(_dedupe(_service_from_url(url) for url in urls))
    return WebSurface(
        urls=urls,
        services=services,
        service_observations=tuple(
            _service_observation_from_url(url, source_tool="target_seed") for url in urls
        ),
    )


def _candidate_urls(target: str) -> tuple[str, ...]:
    if _looks_like_url(target):
        return (target,)
    return (f"https://{target}", f"http://{target}")


def _host_for_tools(target: str) -> str | None:
    if _looks_like_url(target):
        return urlsplit(target).hostname
    return target


def _looks_like_url(value: str) -> bool:
    return "://" in value


def _url_with_scheme(value: str, document: dict[str, Any]) -> str:
    if _looks_like_url(value):
        return value
    scheme = _coerce_str(document.get("scheme")) or "https"
    return f"{scheme}://{value}"


def _service_from_url(url: str) -> str:
    parsed = urlsplit(url if "://" in url else f"https://{url}")
    return parsed.scheme or "https"


def _service_observation_from_url(
    url: str,
    *,
    source_tool: str,
    status_code: int | None = None,
    title: str | None = None,
    technologies: tuple[str, ...] = (),
    evidence_refs: tuple[EvidenceReference, ...] = (),
) -> WebServiceObservation:
    parsed = urlsplit(url if "://" in url else f"https://{url}")
    scheme = parsed.scheme or "https"
    host = parsed.hostname or parsed.netloc or parsed.path
    port = parsed.port or _default_port_for_scheme(scheme)
    service = scheme
    service_id = _service_id(host=host, port=port, service=service)
    return WebServiceObservation(
        service_id=service_id,
        host=host,
        port=port,
        service=service,
        scheme=scheme,
        url=url,
        status_code=status_code,
        title=title,
        technologies=tuple(_dedupe(technologies)),
        source_tool=source_tool,
        evidence_refs=evidence_refs,
    )


def _service_observation_from_network(
    *,
    host: str,
    port: int,
    service: str,
    scheme: str | None,
    source_tool: str,
    technologies: tuple[str, ...] = (),
    evidence_refs: tuple[EvidenceReference, ...] = (),
) -> WebServiceObservation:
    service_id = _service_id(host=host, port=port, service=service)
    return WebServiceObservation(
        service_id=service_id,
        host=host,
        port=port,
        service=service,
        scheme=scheme,
        url=_url_for_network_service(host=host, port=port, scheme=scheme),
        technologies=tuple(_dedupe(technologies)),
        source_tool=source_tool,
        evidence_refs=evidence_refs,
    )


def _service_id(*, host: str, port: int | None, service: str) -> str:
    value = f"{host.lower()}:{port or 'unknown'}:{service.lower()}"
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]
    return f"websvc_{digest}"


def _default_port_for_scheme(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def _url_for_network_service(*, host: str, port: int, scheme: str | None) -> str | None:
    if scheme is None:
        return None
    default_port = _default_port_for_scheme(scheme)
    suffix = "" if default_port == port else f":{port}"
    return f"{scheme}://{host}{suffix}"


def _scheme_for_service(service: str, port: int) -> str | None:
    normalized = service.lower()
    if normalized in {"https", "ssl/http", "https-alt"} or port in {443, 8443, 9443}:
        return "https"
    if normalized in {"http", "http-proxy", "http-alt"} or port in {80, 8080, 8000, 8888}:
        return "http"
    return None


def _service_name_for_port(port: int) -> str:
    if port in {443, 8443, 9443}:
        return "https"
    if port in {80, 8080, 8000, 8888}:
        return "http"
    if port == 22:
        return "ssh"
    if port == 25:
        return "smtp"
    if port in {53, 853}:
        return "dns"
    if port in {110, 995}:
        return "pop3"
    if port in {143, 993}:
        return "imap"
    if port == 445:
        return "smb"
    if port == 3389:
        return "rdp"
    return f"tcp/{port}"


def _coerce_port(value: object) -> int | None:
    if isinstance(value, int):
        return value if 1 <= value <= 65535 else None
    if isinstance(value, str) and value.isdigit():
        parsed = int(value)
        return parsed if 1 <= parsed <= 65535 else None
    return None


def _nmap_host_label(host_node: ET.Element) -> str | None:
    for address_node in host_node.findall("address"):
        address = _coerce_str(address_node.attrib.get("addr"))
        if address:
            return address
    hostname_node = host_node.find("./hostnames/hostname")
    if hostname_node is not None:
        return _coerce_str(hostname_node.attrib.get("name"))
    return None


def _nmap_technology_tokens(service_node: ET.Element | None) -> tuple[str, ...]:
    if service_node is None:
        return ()
    tokens: list[str] = []
    for key, prefix in (
        ("product", "product"),
        ("version", "version"),
        ("extrainfo", "extrainfo"),
        ("ostype", "ostype"),
    ):
        value = _coerce_str(service_node.attrib.get(key))
        if value:
            tokens.append(f"nmap-{prefix}:{value}")
    return tuple(_dedupe(tokens))


def _coerce_status_code(document: dict[str, Any]) -> int | None:
    for key in ("status_code", "status-code", "status"):
        value = document.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return None


def _coerce_technology_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(_dedupe(str(item) for item in value if str(item).strip()))


def _attach_evidence_to_service_observations(
    surface: WebSurface,
    evidence_ref: EvidenceReference | None,
) -> WebSurface:
    if evidence_ref is None or not surface.service_observations:
        return surface
    observations = tuple(
        observation.model_copy(
            update={"evidence_refs": tuple(_dedupe_evidence_refs((*observation.evidence_refs, evidence_ref)))}
        )
        for observation in surface.service_observations
    )
    return surface.model_copy(update={"service_observations": observations})


def _relations_for_asset_surface(asset: Asset, surface: WebSurface) -> tuple[AssetRelation, ...]:
    relations: list[AssetRelation] = []
    for observation in surface.service_observations:
        relation_key = f"{asset.asset_id}:{observation.service_id}:hosts_service"
        digest = hashlib.sha256(relation_key.encode("utf-8")).hexdigest()[:20]
        relations.append(
            AssetRelation(
                relation_id=f"rel_{digest}",
                from_asset_id=asset.asset_id,
                to_asset_id=observation.service_id,
                relation_type=RelationType.HOSTS_SERVICE,
                confidence=0.6 if not observation.evidence_refs else 0.95,
                evidence_refs=observation.evidence_refs,
            )
        )
    return tuple(_dedupe_relations(relations))


def _tool_enabled(tool_name: str, selected: set[str]) -> bool:
    return not selected or tool_name in selected


def _evidence_ref(
    run_id: str,
    asset: Asset,
    command: WebSurfaceProbeCommand,
    result: WebSurfaceProbeCommandResult,
    *,
    artifact: WebSurfaceArtifact | None = None,
) -> EvidenceReference:
    digest = hashlib.sha256("\x00".join(command.argv).encode("utf-8")).hexdigest()[:12]
    return EvidenceReference(
        evidence_id=f"evidence_{run_id}_{asset.asset_id}_{command.tool_name}_{digest}",
        stage=EvidenceStage.WEB_ASSET,
        target_binding=_target_binding(asset),
        artifact_uri=artifact.artifact_uri
        if artifact
        else command.evidence_hint or f"web-surface://{run_id}/{asset.asset_id}/{command.tool_name}",
        artifact_hash=artifact.artifact_hash if artifact else None,
        evidence_type=EvidenceType.RAW_OUTPUT,
        confidence=1.0 if result.exit_code == 0 else 0.5,
    )


def _target_binding(asset: Asset) -> TargetBinding:
    if asset.asset_type is AssetType.URL:
        return TargetBinding(asset_id=asset.asset_id, url=asset.value)
    if asset.asset_type is AssetType.IP:
        return TargetBinding(asset_id=asset.asset_id, ip=asset.value)
    return TargetBinding(asset_id=asset.asset_id, domain=asset.value)


def _merge_web_surfaces(surfaces: Iterable[WebSurface]) -> WebSurface:
    urls: list[str] = []
    observed_paths: list[str] = []
    api_endpoints: list[str] = []
    admin_interfaces: list[str] = []
    login_interfaces: list[str] = []
    exposure_signals: list[str] = []
    technologies: list[str] = []
    services: list[str] = []
    service_observations: list[WebServiceObservation] = []
    screenshots: list[EvidenceReference] = []
    waf_values: list[str] = []
    cdn_values: list[str] = []
    for surface in surfaces:
        urls.extend(surface.urls)
        observed_paths.extend(surface.observed_paths)
        api_endpoints.extend(surface.api_endpoints)
        admin_interfaces.extend(surface.admin_interfaces)
        login_interfaces.extend(surface.login_interfaces)
        exposure_signals.extend(surface.exposure_signals)
        technologies.extend(surface.technologies)
        services.extend(surface.services)
        service_observations.extend(surface.service_observations)
        screenshots.extend(surface.screenshots)
        if surface.waf:
            waf_values.append(surface.waf)
        if surface.cdn:
            cdn_values.append(surface.cdn)
    return WebSurface(
        urls=tuple(_dedupe(urls)),
        observed_paths=tuple(_dedupe(observed_paths)),
        api_endpoints=tuple(_dedupe(api_endpoints)),
        admin_interfaces=tuple(_dedupe(admin_interfaces)),
        login_interfaces=tuple(_dedupe(login_interfaces)),
        exposure_signals=tuple(_dedupe(exposure_signals)),
        technologies=tuple(_dedupe(technologies)),
        waf=", ".join(_dedupe(waf_values)) or None,
        cdn=", ".join(_dedupe(cdn_values)) or None,
        services=tuple(_dedupe(services)),
        service_observations=tuple(_dedupe_service_observations(service_observations)),
        screenshots=tuple(screenshots),
    )


def _classify_web_url(url: str) -> dict[str, list[str]]:
    parsed = urlsplit(url if "://" in url else f"https://placeholder.local{url if url.startswith('/') else '/' + url}")
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    observed = f"{path}{query}"
    lowered = observed.lower()
    classification: dict[str, list[str]] = {
        "observed_paths": [observed],
        "api_endpoints": [],
        "admin_interfaces": [],
        "login_interfaces": [],
        "exposure_signals": [],
    }
    if _matches_any(
        lowered,
        (
            "/api",
            "/graphql",
            "/swagger",
            "/openapi",
            "/v1/",
            "/v2/",
            "/rest/",
            "/rpc/",
        ),
    ):
        classification["api_endpoints"].append(url)
    if _matches_any(
        lowered,
        (
            "/admin",
            "/administrator",
            "/wp-admin",
            "/console",
            "/manager",
            "/dashboard",
            "/backend",
        ),
    ):
        classification["admin_interfaces"].append(url)
    if _matches_any(
        lowered,
        (
            "/login",
            "/signin",
            "/sign-in",
            "/auth",
            "/sso",
            "/oauth",
            "/session",
        ),
    ):
        classification["login_interfaces"].append(url)
    if _matches_any(
        lowered,
        (
            "/.env",
            "/.git",
            "/config",
            "/backup",
            ".bak",
            ".sql",
            "/debug",
            "/actuator",
            "/server-status",
            "/phpinfo",
        ),
    ):
        classification["exposure_signals"].append(url)
    return classification


def _matches_any(value: str, needles: tuple[str, ...]) -> bool:
    return any(needle in value for needle in needles)


def _safe_path_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in {"-", "_", "."} else "_" for char in value)
    return cleaned[:160] or "artifact"


def _iter_jsonl(stdout: str, tool_name: str, warnings: list[str]) -> Iterable[tuple[int, Any]]:
    for line_number, raw_line in enumerate(stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            yield line_number, json.loads(line)
        except json.JSONDecodeError as exc:
            warnings.append(f"{tool_name} JSONL line {line_number} could not be parsed: {exc.msg}")


def _first_string(document: object, keys: tuple[str, ...]) -> str | None:
    if not isinstance(document, dict):
        return None
    for key in keys:
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _extract_named_value(document: object, keys: tuple[str, ...]) -> str | None:
    if isinstance(document, dict):
        value = _first_string(document, keys)
        if value:
            return value
        for nested in document.values():
            value = _extract_named_value(nested, keys)
            if value:
                return value
    if isinstance(document, list):
        for item in document:
            value = _extract_named_value(item, keys)
            if value:
                return value
    return None


def _best_effort_keyword(value: str, keywords: tuple[str, ...]) -> str | None:
    lowered = value.lower()
    for keyword in keywords:
        if keyword.lower() in lowered:
            return keyword
    return None


def _coerce_str(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _truncate_text(value: str, max_bytes: int) -> str:
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return f"{truncated}\n[truncated to {max_bytes} bytes]"


def _is_truncated(value: str, max_bytes: int) -> bool:
    return len(value.encode("utf-8")) > max_bytes


def _coerce_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _dedupe(values: Iterable[str]) -> list[str]:
    return sorted({value.strip() for value in values if value and value.strip()})


def _dedupe_evidence_refs(values: Iterable[EvidenceReference]) -> list[EvidenceReference]:
    by_id = {value.evidence_id: value for value in values}
    return [by_id[key] for key in sorted(by_id)]


def _dedupe_relations(values: Iterable[AssetRelation]) -> list[AssetRelation]:
    by_id = {value.relation_id: value for value in values}
    return [by_id[key] for key in sorted(by_id)]


def _dedupe_service_observations(values: Iterable[WebServiceObservation]) -> list[WebServiceObservation]:
    by_id: dict[str, WebServiceObservation] = {}
    for observation in values:
        current = by_id.get(observation.service_id)
        if current is None:
            by_id[observation.service_id] = observation
            continue
        by_id[observation.service_id] = current.model_copy(
            update={
                "url": current.url or observation.url,
                "status_code": current.status_code or observation.status_code,
                "title": current.title or observation.title,
                "technologies": tuple(_dedupe((*current.technologies, *observation.technologies))),
                "source_tool": current.source_tool or observation.source_tool,
                "evidence_refs": tuple(_dedupe_evidence_refs((*current.evidence_refs, *observation.evidence_refs))),
            }
        )
    return [by_id[key] for key in sorted(by_id)]
