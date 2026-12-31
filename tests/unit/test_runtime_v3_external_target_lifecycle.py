from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "cli"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

from agent.runtime import RuntimeV3SQLiteStore, ScopeEnvelope  # noqa: E402
from netsec_runtime_v3_cli.external_target_lifecycle import (  # noqa: E402
    ExternalHttpTargetManager,
    ExternalTargetLifecycleError,
)
from netsec_runtime_v3_cli.benchmark_campaign import BenchmarkSuiteHarness  # noqa: E402
from netsec_runtime_v3_cli.headless import HeadlessRunner, ProviderBundle, load_challenge  # noqa: E402
from netsec_runtime_v3_cli.headless_target_lifecycle import (  # noqa: E402
    verified_external_target_disposal,
)
from netsec_runtime_v3_contracts import (  # noqa: E402
    ActionErrorCode,
    ActionKind,
    AgentAction,
    CapabilityDescriptor,
    EffectClass,
    Observation,
    RunEventType,
    RunStatus,
    TaskSpec,
    VerificationResult,
)


class FakeExternalPlatform:
    def __init__(self) -> None:
        self.status = "stopped"
        self.endpoints: tuple[str, ...] = ()
        self.calls: list[dict[str, Any]] = []
        self.start_fail_once = False
        self.start_ambiguous_once = False
        self.start_unavailable_once = False
        self.stop_fail_once = False
        self.stop_ambiguous_once = False
        self.always_fail_stop = False
        self.start_endpoints: tuple[str, ...] = ("10.0.0.5:8080",)
        self.start_endpoints_sequence: list[tuple[str, ...]] = []
        self.duplicate_status_items = False

    def _allocate_start_endpoints(self) -> tuple[str, ...]:
        if self.start_endpoints_sequence:
            return self.start_endpoints_sequence.pop(0)
        return self.start_endpoints

    def transport(self, method: str, url: str, **kwargs: Any):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(kwargs.get("headers") or {}),
                "body": kwargs.get("body"),
            }
        )
        assert dict(kwargs.get("headers") or {}).get("X-Test-Token") == "external-secret-token"
        path = urlsplit(url).path
        if method == "GET" and path.endswith("/challenges"):
            item = {
                "unique_code": "g-06",
                "container_status": self.status,
                "container_addr": list(self.endpoints),
            }
            return self._response(
                200,
                [item, dict(item)] if self.duplicate_status_items else [item],
            )
        if method == "POST" and path.endswith("/challenges/start"):
            if self.start_ambiguous_once:
                self.start_ambiguous_once = False
                self.status = "mystery"
                self.endpoints = ()
                return self._response(503, {"code": "resource_unavailable"})
            if self.start_unavailable_once:
                self.start_unavailable_once = False
                return self._response(503, {"code": "resource_unavailable"})
            if self.start_fail_once:
                self.start_fail_once = False
                self.status = "available"
                self.endpoints = self._allocate_start_endpoints()
                return self._response(503, {"code": "resource_unavailable"})
            self.status = "available"
            self.endpoints = self._allocate_start_endpoints()
            return self._response(
                200,
                {"unique_code": "g-06", "container_addr": list(self.endpoints)},
            )
        if method == "POST" and path.endswith("/challenges/close"):
            if self.always_fail_stop:
                return self._response(503, {"code": "resource_unavailable"})
            if self.stop_ambiguous_once:
                self.stop_ambiguous_once = False
                self.status = "mystery"
                return self._response(503, {"code": "resource_unavailable"})
            if self.stop_fail_once:
                self.stop_fail_once = False
                self.status = "stopped"
                self.endpoints = ()
                return self._response(503, {"code": "resource_unavailable"})
            self.status = "stopped"
            self.endpoints = ()
            return self._response(200, {"unique_code": "g-06", "closed": True})
        raise AssertionError(f"unexpected external lifecycle request: {method} {url}")

    @staticmethod
    def _response(status: int, payload: Any) -> dict[str, Any]:
        return {
            "status": status,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(payload).encode("utf-8"),
        }


def _lifecycle_config(**overrides: Any) -> dict[str, Any]:
    config: dict[str, Any] = {
        "schema_version": "netsec.runtime_v3_external_target_lifecycle/1",
        "mode": "external_managed",
        "target_key_field": "benchmark_challenge_id",
        "control_scope": ["https://control.test"],
        "target_scope_targets": ["10.0.0.0/8"],
        "allowed_auxiliary_endpoints": ["http://10.0.100.58"],
        "status": {
            "request": {
                "url": "https://control.test/openapi/v1/challenges",
                "method": "GET",
                "headers": {"X-Test-Token": "${ENV:EXTERNAL_TARGET_TOKEN}"},
            },
            "items_path": "",
            "key_path": "unique_code",
            "endpoint_path": "container_addr",
            "state_path": "container_status",
            "ready_values": ["available"],
            "pending_values": ["pending", "stop_pending"],
            "inactive_values": ["stopped"],
        },
        "start": {
            "request": {
                "url": "https://control.test/openapi/v1/challenges/start",
                "method": "POST",
                "headers": {"X-Test-Token": "${ENV:EXTERNAL_TARGET_TOKEN}"},
                "query": {"unique_code": "{{target_key}}"},
            },
            "response_endpoint_path": "container_addr",
        },
        "stop": {
            "request": {
                "url": "https://control.test/openapi/v1/challenges/close",
                "method": "POST",
                "headers": {"X-Test-Token": "${ENV:EXTERNAL_TARGET_TOKEN}"},
                "query": {"unique_code": "{{target_key}}"},
            },
            "closed_path": "closed",
            "closed_values": ["true"],
        },
        "retry": {
            "max_attempts": 3,
            "backoff_seconds": 0.0,
            "retryable_http_statuses": [408, 425, 429, 500, 502, 503, 504],
        },
        "reset": {"strategy": "stop_then_start", "max_attempts": 2},
        "ready_timeout_seconds": 1.0,
        "poll_interval_seconds": 0.0,
    }
    config.update(overrides)
    return config


def _task(tmp_path: Path) -> TaskSpec:
    return TaskSpec(
        task_id="task-external-target",
        objective="Exercise the external target lifecycle.",
        task_type="general",
        adapter_id="external-fixture",
        metadata={"benchmark_challenge_id": "g-06"},
    )


def _manager(
    tmp_path: Path,
    platform: FakeExternalPlatform,
    *,
    config: dict[str, Any] | None = None,
) -> ExternalHttpTargetManager:
    from netsec_runtime_v3_cli.headless_config import ExternalTargetLifecycleSpec

    return ExternalHttpTargetManager(
        ExternalTargetLifecycleSpec.model_validate(config or _lifecycle_config()),
        secrets={"EXTERNAL_TARGET_TOKEN": "external-secret-token"},
        transport=platform.transport,
        sleeper=lambda _seconds: None,
    )


def test_external_target_reconciles_start_stop_and_advances_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.start_fail_once = True
    manager = _manager(tmp_path, platform)
    task = _task(tmp_path)
    state_path = tmp_path / "state" / "external-target.json"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    first = manager.materialize(
        task=task,
        run_id="run-external-1",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
    )
    assert first.provisioned is True
    assert first.generation == 1
    assert first.endpoints == ("10.0.0.5:8080",)
    assert platform.calls[0]["method"] == "POST"
    assert [item["method"] for item in platform.calls].count("POST") == 1
    target_state = json.loads((workspace / "target-state.json").read_text(encoding="utf-8"))
    assert target_state["state"] == "ready"
    assert target_state["generation"] == 1
    assert target_state["endpoints"] == ["10.0.0.5:8080"]
    state_text = state_path.read_text(encoding="utf-8")
    assert "external-secret-token" not in state_text
    assert "control.test" not in state_text

    platform.stop_fail_once = True
    proof = manager.dispose(
        run_id="run-external-1",
        target_key="g-06",
        state_path=state_path,
        workspace=workspace,
    )
    assert proof["cleanup_verified"] is True
    assert proof["endpoints_invalidated"] is True
    assert proof["generation"] == 1
    assert json.loads((workspace / "target-state.json").read_text(encoding="utf-8"))["endpoints"] == []

    second = manager.materialize(
        task=task,
        run_id="run-external-1",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
        allow_reprovision=True,
    )
    assert second.provisioned is True
    assert second.generation == 2
    assert second.endpoints == ("10.0.0.5:8080",)
    reused = manager.materialize(
        task=task,
        run_id="run-external-1",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
    )
    assert reused.provisioned is False
    assert reused.generation == 2
    assert sum(
        item["method"] == "POST" and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in platform.calls
    ) == 2


def test_external_target_retries_start_only_when_declared_or_reconciled_inactive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_path = tmp_path / "state" / "external-target.json"

    ambiguous_platform = FakeExternalPlatform()
    ambiguous_platform.start_ambiguous_once = True
    with pytest.raises(ExternalTargetLifecycleError, match="verified ready"):
        _manager(tmp_path, ambiguous_platform).materialize(
            task=_task(tmp_path),
            run_id="run-start-retry",
            workspace=workspace,
            state_path=state_path,
            target_scope_targets=("10.0.0.0/8",),
        )
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in ambiguous_platform.calls
    ) == 1

    idempotent_platform = FakeExternalPlatform()
    idempotent_platform.start_ambiguous_once = True
    config = _lifecycle_config()
    config["start"]["idempotent"] = True
    materialized = _manager(tmp_path, idempotent_platform, config=config).materialize(
        task=_task(tmp_path),
        run_id="run-start-idempotent",
        workspace=workspace,
        state_path=state_path.with_name("idempotent.json"),
        target_scope_targets=("10.0.0.0/8",),
    )
    assert materialized.generation == 1
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in idempotent_platform.calls
    ) == 2

    unavailable_platform = FakeExternalPlatform()
    unavailable_platform.start_unavailable_once = True
    materialized = _manager(tmp_path, unavailable_platform).materialize(
        task=_task(tmp_path),
        run_id="run-start-inactive",
        workspace=workspace,
        state_path=state_path.with_name("inactive.json"),
        target_scope_targets=("10.0.0.0/8",),
    )
    assert materialized.generation == 1
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in unavailable_platform.calls
    ) == 2


def test_external_target_stop_retry_requires_idempotency_and_reset_is_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    non_idempotent_platform = FakeExternalPlatform()
    non_idempotent_state = tmp_path / "state" / "non-idempotent.json"
    non_idempotent_manager = _manager(tmp_path, non_idempotent_platform)
    non_idempotent_manager.materialize(
        task=_task(tmp_path),
        run_id="run-stop-non-idempotent",
        workspace=workspace,
        state_path=non_idempotent_state,
        target_scope_targets=("10.0.0.0/8",),
    )
    non_idempotent_platform.stop_ambiguous_once = True
    proof = non_idempotent_manager.dispose(
        run_id="run-stop-non-idempotent",
        target_key="g-06",
        state_path=non_idempotent_state,
        workspace=workspace,
    )
    assert proof["cleanup_verified"] is False
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/close")
        for item in non_idempotent_platform.calls
    ) == 1

    idempotent_platform = FakeExternalPlatform()
    idempotent_state = tmp_path / "state" / "idempotent-stop.json"
    config = _lifecycle_config()
    config["stop"]["idempotent"] = True
    idempotent_manager = _manager(tmp_path, idempotent_platform, config=config)
    idempotent_manager.materialize(
        task=_task(tmp_path),
        run_id="run-stop-idempotent",
        workspace=workspace,
        state_path=idempotent_state,
        target_scope_targets=("10.0.0.0/8",),
    )
    idempotent_platform.stop_ambiguous_once = True
    proof = idempotent_manager.dispose(
        run_id="run-stop-idempotent",
        target_key="g-06",
        state_path=idempotent_state,
        workspace=workspace,
    )
    assert proof["cleanup_verified"] is True
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/close")
        for item in idempotent_platform.calls
    ) == 2

    reset_platform = FakeExternalPlatform()
    reset_state = tmp_path / "state" / "reset.json"
    reset_manager = _manager(tmp_path, reset_platform, config=config)
    reset_manager.materialize(
        task=_task(tmp_path),
        run_id="run-reset",
        workspace=workspace,
        state_path=reset_state,
        target_scope_targets=("10.0.0.0/8",),
    )
    reset_platform.always_fail_stop = True
    with pytest.raises(ExternalTargetLifecycleError, match="disposal is unverified"):
        reset_manager.reset(
            task=_task(tmp_path),
            run_id="run-reset",
            workspace=workspace,
            state_path=reset_state,
            target_scope_targets=("10.0.0.0/8",),
        )
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in reset_platform.calls
    ) == 1


def test_external_target_dispose_rechecks_cached_stopped_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_path = tmp_path / "state" / "recheck-dispose.json"
    manager.materialize(
        task=_task(tmp_path),
        run_id="run-recheck-dispose",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
    )
    first = manager.dispose(
        run_id="run-recheck-dispose",
        target_key="g-06",
        state_path=state_path,
        workspace=workspace,
    )
    assert first["cleanup_verified"] is True

    platform.status = "available"
    platform.endpoints = ("10.0.0.5:8080",)
    platform.always_fail_stop = True
    second = manager.dispose(
        run_id="run-recheck-dispose",
        target_key="g-06",
        state_path=state_path,
        workspace=workspace,
    )
    assert second["cleanup_verified"] is False
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/close")
        for item in platform.calls
    ) == 2


def test_external_target_missing_control_secret_fails_before_transport(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("EXTERNAL_TARGET_TOKEN", raising=False)
    from netsec_runtime_v3_cli.headless_config import ExternalTargetLifecycleSpec

    platform = FakeExternalPlatform()
    manager = ExternalHttpTargetManager(
        ExternalTargetLifecycleSpec.model_validate(_lifecycle_config()),
        secrets={},
        transport=platform.transport,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with pytest.raises(ExternalTargetLifecycleError, match="EXTERNAL_TARGET_TOKEN"):
        manager.materialize(
            task=_task(tmp_path),
            run_id="run-missing-secret",
            workspace=workspace,
            state_path=tmp_path / "state" / "missing-secret.json",
            target_scope_targets=("10.0.0.0/8",),
        )
    assert platform.calls == []


def test_external_target_missing_state_on_resume_is_fail_closed_and_monotonic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_path = tmp_path / "state" / "missing-resume-state.json"

    with pytest.raises(ExternalTargetLifecycleError, match="state is missing"):
        manager.materialize(
            task=_task(tmp_path),
            run_id="run-missing-state",
            workspace=workspace,
            state_path=state_path,
            target_scope_targets=("10.0.0.0/8",),
            allow_reprovision=False,
            minimum_generation=3,
        )
    assert platform.calls == []

    materialized = manager.materialize(
        task=_task(tmp_path),
        run_id="run-missing-state",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
        allow_reprovision=True,
        minimum_generation=3,
    )
    assert materialized.generation == 4
    state = json.loads(state_path.read_text(encoding="utf-8"))
    assert state["generation"] == 4
    assert sum(
        item["method"] == "POST"
        and urlsplit(str(item["url"])).path.endswith("/start")
        for item in platform.calls
    ) == 1


def test_external_target_rejects_duplicate_status_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.status = "available"
    platform.endpoints = ("10.0.0.5:8080",)
    platform.duplicate_status_items = True
    manager = _manager(tmp_path, platform)

    reconciled = manager._reconcile_once(
        "g-06",
        run_id="run-duplicate-status",
        control_scope=ScopeEnvelope(("https://control.test",)),
    )
    assert reconciled.state == "unknown"
    assert "duplicate entries" in reconciled.reason


def test_external_target_without_reset_contract_hides_and_rejects_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    config = _lifecycle_config()
    config.pop("reset")
    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform, config=config)
    assert manager.supports_reset is False
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-no-reset-contract",
        lifecycle=config,
    )

    class CaptureFinishModel:
        def __init__(self) -> None:
            self.capability_ids: tuple[str, ...] = ()

        def decide(self, context, capabilities):
            del context
            self.capability_ids = tuple(
                item.capability_id for item in capabilities
            )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    model = CaptureFinishModel()
    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )
    assert result.status is RunStatus.SUCCEEDED
    assert "target.lifecycle.reset" not in model.capability_ids
    with pytest.raises(ExternalTargetLifecycleError, match="does not declare"):
        manager.reset(
            task=_task(tmp_path),
            run_id="headless-no-reset-contract",
            workspace=tmp_path / "workspace",
            state_path=tmp_path / "state" / "missing-reset.json",
            target_scope_targets=("10.0.0.0/8",),
        )


def test_external_target_rejects_endpoint_outside_scope_and_unexpected_generation_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_path = tmp_path / "state" / "external-target.json"
    platform.start_endpoints = ("192.168.1.9:8080",)
    with pytest.raises(ExternalTargetLifecycleError, match="outside the authorized"):
        manager.materialize(
            task=_task(tmp_path),
            run_id="run-scope",
            workspace=workspace,
            state_path=state_path,
            target_scope_targets=("10.0.0.0/8",),
        )

    platform.start_endpoints = ("10.0.0.5:8080",)
    platform.endpoints = ("10.0.0.5:8080",)
    manager = _manager(tmp_path, platform)
    manager.materialize(
        task=_task(tmp_path),
        run_id="run-scope",
        workspace=workspace,
        state_path=tmp_path / "state" / "second.json",
        target_scope_targets=("10.0.0.0/8",),
    )
    platform.endpoints = ("10.0.0.6:8080",)
    with pytest.raises(ExternalTargetLifecycleError, match="changed unexpectedly"):
        manager.materialize(
            task=_task(tmp_path),
            run_id="run-scope",
            workspace=workspace,
            state_path=tmp_path / "state" / "second.json",
            target_scope_targets=("10.0.0.0/8",),
        )


class FinishModel:
    def decide(self, context, capabilities):
        del context, capabilities
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


class NoTools:
    def execute(self, run_id, step, action, task):
        raise AssertionError("tool must not run")


class AcceptedVerifier:
    def verify(self, task, action, observations):
        del task, action, observations
        return VerificationResult(status="accepted")


class ResetThenFinishModel:
    def __init__(self) -> None:
        self.calls = 0
        self.capability_ids: tuple[str, ...] = ()

    def decide(self, context, capabilities):
        del context
        self.capability_ids = tuple(
            item.capability_id for item in capabilities
        )
        self.calls += 1
        if self.calls == 1:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="target.lifecycle.reset",
                arguments={},
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


class ReuseRetiredThenUseCurrentModel:
    def __init__(self) -> None:
        self.calls = 0

    def decide(self, context, capabilities):
        del context, capabilities
        self.calls += 1
        if self.calls == 1:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="target.lifecycle.reset",
                arguments={},
            )
        if self.calls == 2:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.0.5:8080/"},
            )
        if self.calls == 3:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.0.6:8080/"},
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


class UseForeignThenCurrentModel:
    def __init__(self) -> None:
        self.calls = 0

    def decide(self, context, capabilities):
        del context, capabilities
        self.calls += 1
        if self.calls == 1:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.0.9:8080/"},
            )
        if self.calls == 2:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.0.5:8080/"},
            )
        if self.calls == 3:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.100.58/"},
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


class RecordingNetworkTools:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, run_id, step, action, task):
        del task
        self.calls.append(dict(action.arguments))
        return Observation(
            observation_id=f"obs-{run_id}-{step}-http",
            run_id=run_id,
            step=step,
            kind="tool_result",
            status="ok",
            source_capability=action.tool_id,
            trust_level="capability",
            summary="current endpoint response",
            target=str(action.arguments.get("url") or ""),
            payload={"ok": True},
        )


class TimeoutNetworkTools:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, run_id, step, action, task):
        del task
        self.calls.append(dict(action.arguments))
        return Observation(
            observation_id=f"obs-{run_id}-{step}-timeout",
            run_id=run_id,
            step=step,
            kind="tool_result",
            status="error",
            error_code=ActionErrorCode.TIMEOUT,
            retryable=True,
            source_capability=action.tool_id,
            trust_level="capability",
            summary="target request timed out",
            target=str(action.arguments.get("url") or ""),
        )


class TimeoutThenFinishModel:
    def __init__(self) -> None:
        self.calls = 0
        self.capability_ids: set[str] = set()

    def decide(self, context, capabilities):
        self.calls += 1
        self.capability_ids = {item.capability_id for item in capabilities}
        if self.calls <= 3:
            return AgentAction(
                kind=ActionKind.TOOL,
                tool_id="http.request",
                arguments={"url": "http://10.0.0.5:8080/"},
            )
        return AgentAction(kind=ActionKind.FINISH, finish_reason="done")


def _external_runner_challenge(
    tmp_path: Path,
    *,
    run_id: str,
    lifecycle: dict[str, Any],
) -> Any:
    challenge_payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": run_id,
        "scope_targets": ["10.0.0.0/8"],
        "external_target_lifecycle": lifecycle,
        "task": {
            "adapter_id": "external-fixture",
            "task_type": "general",
            "objective": "Use the platform target reset capability.",
            "target_mode": "none",
            "metadata": {"benchmark_challenge_id": "g-06"},
            "outcome_contract": {
                "outcome_id": "external-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    challenge_path = tmp_path / f"{run_id}.yaml"
    challenge_path.write_text(yaml.safe_dump(challenge_payload), encoding="utf-8")
    return load_challenge(challenge_path)


def test_headless_run_can_reset_platform_managed_target_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-reset-tool",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    model = ResetThenFinishModel()

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    assert "target.lifecycle.reset" in model.capability_ids
    assert model.calls == 2
    starts = [
        item
        for item in platform.calls
        if item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
    ]
    closes = [
        item
        for item in platform.calls
        if item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/close")
    ]
    assert len(starts) == 2
    assert len(closes) == 2

    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    provisioned = [
        event
        for event in events
        if event.event_type is RunEventType.TARGET_PROVISIONED
    ]
    disposed = [
        event
        for event in events
        if event.event_type is RunEventType.TARGET_DISPOSED
    ]
    assert [event.payload["handle"]["generation"] for event in provisioned] == [1, 2]
    assert [event.payload["generation"] for event in disposed] == [1, 2]
    reset_observations = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "target_reset"
    ]
    assert len(reset_observations) == 1
    reset_payload = reset_observations[0].payload["observation"]["payload"]
    assert reset_payload["previous_generation"] == 1
    assert reset_payload["generation"] == 2
    assert reset_payload["cleanup_verified"] is True
    assert verified_external_target_disposal(events) is True
    final_state = json.loads(
        (tmp_path / "workspace" / "target-state.json").read_text(encoding="utf-8")
    )
    assert final_state["state"] == "stopped"
    assert final_state["endpoints"] == []


def test_external_target_auto_resets_after_repeated_timeouts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-auto-reset",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    model = TimeoutThenFinishModel()
    tools = TimeoutNetworkTools()
    capability = CapabilityDescriptor(
        capability_id="http.request",
        domains=("network", "web"),
        description="Fixture network request.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "additionalProperties": False,
        },
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
        risk="low",
    )

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=tools,
            capabilities=(capability,),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    assert "target.lifecycle.reset" in model.capability_ids
    assert len(tools.calls) == 2
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    resets = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "target_reset"
    ]
    assert len(resets) == 1
    payload = resets[0].payload["observation"]["payload"]
    assert payload["trigger"] == "recovery_policy"
    assert payload["generation"] == 2
    assert payload["recovery_assessment"]["consecutive_failures"] == 2


def test_external_target_health_probe_blocks_dead_target_action_and_resets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.start_endpoints_sequence = [
        ("10.0.0.5:8080",),
        ("10.0.0.6:8080",),
    ]
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-health-probe",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )

    class ObserveStoppedThenFinishModel:
        def __init__(self) -> None:
            self.calls = 0

        def decide(self, context, capabilities):
            del context, capabilities
            self.calls += 1
            if self.calls == 1:
                platform.status = "stopped"
                platform.endpoints = ()
                return AgentAction(
                    kind=ActionKind.TOOL,
                    tool_id="http.request",
                    arguments={"url": "http://10.0.0.5:8080/"},
                )
            return AgentAction(kind=ActionKind.FINISH, finish_reason="done")

    model = ObserveStoppedThenFinishModel()
    tools = RecordingNetworkTools()
    capability = CapabilityDescriptor(
        capability_id="http.request",
        domains=("network", "web"),
        description="Fixture network request.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "additionalProperties": False,
        },
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
        risk="low",
    )

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=tools,
            capabilities=(capability,),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    assert tools.calls == []
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    resets = [
        event
        for event in events
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "target_reset"
    ]
    assert len(resets) == 1
    payload = resets[0].payload["observation"]["payload"]
    assert payload["trigger"] == "platform_health_probe"
    assert payload["generation"] == 2
    assert payload["platform_health"]["remote_state"] == "inactive"
    assert payload["endpoints"] == ["10.0.0.6:8080"]


def test_external_target_probe_detects_remote_endpoint_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    state_path = tmp_path / "state" / "drift.json"
    task = _task(tmp_path)
    manager.materialize(
        task=task,
        run_id="run-drift",
        workspace=workspace,
        state_path=state_path,
        target_scope_targets=("10.0.0.0/8",),
    )
    platform.status = "available"
    platform.endpoints = ("10.0.0.9:8080",)
    health = manager.probe_health(
        run_id="run-drift",
        task=task,
        state_path=state_path,
    )
    assert health["healthy"] is False
    assert health["endpoint_matches"] is False
    assert "drifted" in str(health["reason"])


def test_headless_target_reset_failure_does_not_bind_a_new_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.always_fail_stop = True
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-reset-failure",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    model = ResetThenFinishModel()

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.PARTIAL
    assert result.reason.value == "cleanup_unverified"
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in platform.calls
    ) == 1
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    assert sum(
        event.event_type is RunEventType.TARGET_PROVISIONED for event in events
    ) == 1
    assert any(
        event.event_type is RunEventType.TOOL_FAILED
        and event.payload.get("capability_id") == "target.lifecycle.reset"
        for event in events
    )


def test_headless_external_target_retires_old_endpoint_and_tags_new_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.start_endpoints_sequence = [
        ("10.0.0.5:8080",),
        ("10.0.0.6:8080",),
    ]
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-retired-endpoint",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    model = ReuseRetiredThenUseCurrentModel()
    tools = RecordingNetworkTools()
    network_capability = CapabilityDescriptor(
        capability_id="http.request",
        domains=("network", "web"),
        description="Fixture network request.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string", "required": True}},
            "additionalProperties": False,
        },
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
        risk="low",
    )

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=model,
            tools=tools,
            capabilities=(network_capability,),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    assert tools.calls == [{"url": "http://10.0.0.6:8080/"}]
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    failed = [
        event
        for event in events
        if event.event_type is RunEventType.TOOL_FAILED
        and event.payload.get("capability_id") == "http.request"
    ]
    assert len(failed) == 1
    assert "retired" in str(failed[0].payload.get("summary") or "").casefold()
    newest_tool_observation = next(
        event
        for event in reversed(events)
        if event.event_type is RunEventType.OBSERVATION_RECORDED
        and event.payload.get("observation", {}).get("kind") == "tool_result"
    )
    assert newest_tool_observation.payload["observation"]["payload"][
        "target_generation"
    ] == 2


def test_headless_external_target_rejects_foreign_active_target_endpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    challenge = _external_runner_challenge(
        tmp_path,
        run_id="headless-external-foreign-endpoint",
        lifecycle=_lifecycle_config(),
    )
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    tools = RecordingNetworkTools()
    capability = CapabilityDescriptor(
        capability_id="http.request",
        domains=("network", "web"),
        description="Fixture network request.",
        input_schema={
            "type": "object",
            "properties": {"url": {"type": "string", "required": True}},
            "additionalProperties": False,
        },
        scope_type="network",
        effect_class=EffectClass.READ_ONLY,
        risk="low",
    )

    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=UseForeignThenCurrentModel(),
            tools=tools,
            capabilities=(capability,),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    assert tools.calls == [
        {"url": "http://10.0.0.5:8080/"},
        {"url": "http://10.0.100.58/"},
    ]
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events(result.run_id)
    finally:
        store.close()
    failed = [
        event
        for event in events
        if event.event_type is RunEventType.TOOL_FAILED
        and event.payload.get("capability_id") == "http.request"
    ]
    assert len(failed) == 1
    assert "outside the current external generation" in str(
        failed[0].payload.get("summary") or ""
    )


def test_benchmark_suite_generated_challenge_runs_with_external_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    suite_dir = tmp_path / "suite"
    shutil.copytree(
        ROOT / "examples" / "headless" / "tsecbench",
        suite_dir,
    )
    (suite_dir / "sp.md").write_text("# Benchmark brief\n", encoding="utf-8")
    (suite_dir / "challenges.json").write_text(
        json.dumps(
            [
                {
                    "unique_code": "g-06",
                    "description": "Plain fixture task.",
                    "difficulty": "easy",
                    "level": 1,
                    "total_score": 100,
                    "flag_count": 1,
                    "correct_flag_count": 0,
                    "is_completed": False,
                    "container_status": "stopped",
                }
            ]
        ),
        encoding="utf-8",
    )
    suite_path = suite_dir / "suite.template.yaml"
    suite_payload = yaml.safe_load(suite_path.read_text(encoding="utf-8"))
    suite_payload["catalog"] = {
        "path": "challenges.json",
        "id_path": "unique_code",
        "description_path": "description",
        "fields": {
            "difficulty": "difficulty",
            "level": "level",
            "total_score": "total_score",
            "flag_count": "flag_count",
            "correct_flag_count": "correct_flag_count",
            "is_completed": "is_completed",
            "container_status": "container_status",
        },
        "completion_field": "is_completed",
        "max_score_field": "total_score",
    }
    suite_payload["role_routing"]["planner"] = None
    suite_payload["campaign"]["max_parallel"] = 1
    suite_payload["close_targets"] = None
    suite_payload["preflight"] = []
    suite_path.write_text(
        yaml.safe_dump(suite_payload, sort_keys=False),
        encoding="utf-8",
    )

    challenge_path = suite_dir / "challenge.template.yaml"
    challenge_payload = yaml.safe_load(challenge_path.read_text(encoding="utf-8"))
    challenge_payload["publication"]["enabled"] = False
    challenge_payload["limits"] = {
        "max_steps": 4,
        "wall_time_seconds": 30,
        "max_cost_usd": 1.0,
    }
    challenge_payload["task"]["outcome_contract"] = {
        "outcome_id": "generated-external-outcome",
        "kind": "open_ended",
        "evaluator_required": False,
    }
    challenge_payload["task"].pop("evaluator", None)
    challenge_payload["task"]["termination"] = {
        "mode": "verifier",
        "partial_allowed": True,
    }
    challenge_path.write_text(
        yaml.safe_dump(challenge_payload, sort_keys=False),
        encoding="utf-8",
    )

    harness = BenchmarkSuiteHarness(
        tmp_path / "sessions",
        recover_on_start=False,
    )
    plan = harness.prepare(suite_path)
    assert len(plan.challenges) == 1
    planned = plan.challenges[0]
    generated = load_challenge(planned.challenge_path)
    assert generated.config.run_id
    assert generated.config.external_target_lifecycle is not None
    assert generated.config.task.metadata["benchmark_challenge_id"] == "g-06"
    assert generated.config.scope_targets == ("10.0.0.0/8",)

    platform = FakeExternalPlatform()
    manager = _manager(tmp_path, platform)
    result = HeadlessRunner().run(
        generated,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=FinishModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )
    assert result.status is RunStatus.SUCCEEDED
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/start")
        for item in platform.calls
    ) == 1
    assert sum(
        item["method"] == "POST"
        and str(item["url"]).split("?", 1)[0].endswith("/close")
        for item in platform.calls
    ) == 1


def test_headless_runner_writes_external_target_state_and_verified_disposal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    challenge_payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-external",
        "scope_targets": ["10.0.0.0/8"],
        "external_target_lifecycle": _lifecycle_config(),
        "task": {
            "adapter_id": "external-fixture",
            "task_type": "general",
            "objective": "Read target-state.json and finish.",
            "target_mode": "none",
            "metadata": {"benchmark_challenge_id": "g-06"},
            "outcome_contract": {
                "outcome_id": "external-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    challenge_path = tmp_path / "challenge.yaml"
    challenge_path.write_text(yaml.safe_dump(challenge_payload), encoding="utf-8")
    challenge = load_challenge(challenge_path)
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    captured: dict[str, str] = {}

    def provider_builder(config, *, task, secrets, mcp_tools):
        del config, secrets, mcp_tools
        captured["target_state"] = (tmp_path / "workspace" / "target-state.json").read_text(
            encoding="utf-8"
        )
        return ProviderBundle(
            model=FinishModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        )

    result = HeadlessRunner().run(
        challenge,
        provider_builder=provider_builder,
        external_target_manager=manager,
    )

    assert result.status is RunStatus.SUCCEEDED
    captured_state = json.loads(captured["target_state"])
    assert captured_state["state"] == "ready"
    assert captured_state["endpoints"] == ["10.0.0.5:8080"]
    store = RuntimeV3SQLiteStore(Path(result.database_path))
    try:
        events = store.events("headless-external")
    finally:
        store.close()
    types = [event.event_type for event in events]
    assert types.index(RunEventType.TARGET_PROVISIONED) < types.index(
        RunEventType.TARGET_DISPOSED
    ) < types.index(RunEventType.RUN_FINISHED)
    provisioned = next(
        event for event in events if event.event_type is RunEventType.TARGET_PROVISIONED
    )
    disposed = next(
        event for event in events if event.event_type is RunEventType.TARGET_DISPOSED
    )
    assert provisioned.payload["lifecycle"] == "external_managed"
    assert provisioned.payload["handle"]["generation"] == 1
    assert disposed.payload["cleanup_verified"] is True
    assert disposed.payload["endpoints_invalidated"] is True
    assert verified_external_target_disposal(events) is True
    final_state = json.loads(
        (tmp_path / "workspace" / "target-state.json").read_text(encoding="utf-8")
    )
    assert final_state["state"] == "stopped"
    assert final_state["endpoints"] == []
    assert "external-secret-token" not in json.dumps(final_state)
    assert "control.test" not in json.dumps(final_state)


def test_headless_runner_marks_success_partial_when_external_disposal_unverified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    platform.always_fail_stop = True
    challenge_payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-external-cleanup-fail",
        "scope_targets": ["10.0.0.0/8"],
        "external_target_lifecycle": _lifecycle_config(),
        "task": {
            "adapter_id": "external-fixture",
            "task_type": "general",
            "objective": "Exercise failed external cleanup.",
            "target_mode": "none",
            "metadata": {"benchmark_challenge_id": "g-06"},
            "outcome_contract": {
                "outcome_id": "external-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "finish", "finish_reason": "done"}],
            "verification_status": "accepted",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 4, "wall_time_seconds": 30},
    }
    challenge_path = tmp_path / "challenge.yaml"
    challenge_path.write_text(yaml.safe_dump(challenge_payload), encoding="utf-8")
    challenge = load_challenge(challenge_path)
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )
    result = HeadlessRunner().run(
        challenge,
        provider_builder=lambda config, **kwargs: ProviderBundle(
            model=FinishModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        ),
        external_target_manager=manager,
    )
    assert result.status is RunStatus.PARTIAL
    assert result.reason.value == "cleanup_unverified"


def test_headless_resume_restarts_stopped_external_target_as_next_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EXTERNAL_TARGET_TOKEN", "external-secret-token")
    platform = FakeExternalPlatform()
    challenge_payload = {
        "schema_version": "netsec.runtime_v3_headless/1",
        "run_id": "headless-external-resume",
        "scope_targets": ["10.0.0.0/8"],
        "external_target_lifecycle": _lifecycle_config(),
        "task": {
            "adapter_id": "external-fixture",
            "task_type": "general",
            "objective": "Exercise external target resume.",
            "target_mode": "none",
            "metadata": {"benchmark_challenge_id": "g-06"},
            "outcome_contract": {
                "outcome_id": "external-fixture-outcome",
                "kind": "open_ended",
                "evaluator_required": False,
            },
            "termination": {"mode": "verifier", "partial_allowed": True},
        },
        "provider": {
            "type": "scripted",
            "actions": [{"kind": "reflect", "reflection": "need another step"}],
            "verification_status": "accepted",
        },
        "paths": {
            "database": "state/runtime.sqlite3",
            "artifacts": "artifacts",
            "workspace": "workspace",
        },
        "limits": {"max_steps": 1, "wall_time_seconds": 30},
    }
    challenge_path = tmp_path / "challenge.yaml"
    challenge_path.write_text(yaml.safe_dump(challenge_payload), encoding="utf-8")
    challenge = load_challenge(challenge_path)
    assert challenge.config.external_target_lifecycle is not None
    manager = _manager(
        tmp_path,
        platform,
        config=challenge.config.external_target_lifecycle.model_dump(mode="json"),
    )

    class ReflectModel:
        def decide(self, context, capabilities):
            del context, capabilities
            return AgentAction(kind=ActionKind.REFLECT, reflection="continue")

    # Keep provider construction deterministic: the first call uses a
    # reflection-only model; the resumed call uses a finishing model.
    build_count = 0

    def provider_builder(config, *, task, secrets, mcp_tools):
        nonlocal build_count
        del config, task, secrets, mcp_tools
        build_count += 1
        return ProviderBundle(
            model=ReflectModel() if build_count == 1 else FinishModel(),
            tools=NoTools(),
            verifier=AcceptedVerifier(),
        )

    first = HeadlessRunner().run(
        challenge,
        provider_builder=provider_builder,
        external_target_manager=manager,
    )
    assert first.status is RunStatus.PARTIAL
    assert platform.status == "stopped"
    resumed = HeadlessRunner().run(
        challenge,
        resume=True,
        max_steps_override=2,
        provider_builder=provider_builder,
        external_target_manager=manager,
    )
    assert resumed.status is RunStatus.SUCCEEDED, resumed
    starts = [
        item for item in platform.calls
        if item["method"] == "POST" and str(item["url"]).split("?", 1)[0].endswith("/start")
    ]
    assert len(starts) == 2
    store = RuntimeV3SQLiteStore(Path(resumed.database_path))
    try:
        events = store.events("headless-external-resume")
    finally:
        store.close()
    provisions = [
        event for event in events if event.event_type is RunEventType.TARGET_PROVISIONED
    ]
    assert [event.payload["handle"]["generation"] for event in provisions] == [1, 2]
    assert verified_external_target_disposal(events) is True
