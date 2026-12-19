from __future__ import annotations

import base64
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3.domain_packs import build_domain_pack_registry  # noqa: E402
from netsec_agent_framework.runtime_v3.providers import LocalProcessRunner  # noqa: E402
from netsec_runtime_v3_contracts import (  # noqa: E402
    CapabilityProviderKind,
    ExecutionEnvironmentKind,
    ExecutionEnvironmentSpec,
    TaskSpec,
)


def _execute(
    registry,
    *,
    task_id: str,
    capability_id: str,
    arguments: dict[str, object],
    pack: str,
    task_type: str,
    step: int = 0,
):
    task = TaskSpec(
        task_id=task_id,
        objective=f"Exercise {capability_id}.",
        task_type=task_type,
        capability_packs=(pack,),
    )
    return registry.execute(
        run_id=f"run-{task_id}",
        step=step,
        task=task,
        environment=ExecutionEnvironmentSpec(
            environment_id="advanced-local",
            kind=ExecutionEnvironmentKind.LOCAL_VM,
            network_policy="operator_trusted",
        ),
        capability_id=capability_id,
        arguments=arguments,
    )


def test_osint_source_profile_and_correlate_are_provenance_tools() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")

    profile = _execute(
        registry,
        task_id="task-osint-profile",
        capability_id="osint.source.profile",
        arguments={"target": "HTTPS://Example.test/report?id=1&lang=en#frag"},
        pack="osint-corroboration",
        task_type="osint",
    )
    correlated = _execute(
        registry,
        task_id="task-osint-correlate",
        capability_id="osint.source.correlate",
        arguments={
            "claims": [
                {"value": "Example.test", "source": "mirror-a", "confidence": 0.6},
                {"value": "example.test", "source": "mirror-a", "confidence": 0.9},
                {"value": "example.test", "source": "mirror-b", "confidence": 0.5},
            ]
        },
        pack="osint-corroboration",
        task_type="osint",
    )

    assert profile.status == "ok"
    assert profile.payload["canonical_url"] == "https://example.test/report"
    assert profile.payload["query_keys"] == ["id", "lang"]
    assert profile.payload["source_id"].startswith("src-")
    group = correlated.payload["groups"][0]
    assert group["value"] == "example.test"
    assert group["source_count"] == 2
    assert group["source_confidences"]["mirror-a"] == 0.9
    assert group["combined_confidence"] == 0.95
    assert "not truth" in correlated.payload["note"]


def test_pwn_interactive_session_is_task_scoped_and_uses_environment_runner(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = (
        "import sys\n"
        "for line in sys.stdin.buffer:\n"
        "    sys.stdout.buffer.write(b'echo:' + line.strip() + b'\\n')\n"
        "    sys.stdout.buffer.flush()\n"
    )
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=LocalProcessRunner(timeout_seconds=5),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    task_id = "task-pwn-session"
    started = _execute(
        registry,
        task_id=task_id,
        capability_id="pwn.process.session",
        arguments={
            "operation": "start",
            "argv": [sys.executable, "-u", "-c", script],
            "timeout": 2,
        },
        pack="pwn-interactive",
        task_type="pwn",
    )
    exchanged = _execute(
        registry,
        task_id=task_id,
        capability_id="pwn.process.session",
        arguments={
            "operation": "exchange",
            "data": "hello",
            "encoding": "text",
            "newline": True,
            "timeout": 2,
        },
        pack="pwn-interactive",
        task_type="pwn",
        step=1,
    )
    closed = _execute(
        registry,
        task_id=task_id,
        capability_id="pwn.process.session",
        arguments={"operation": "close"},
        pack="pwn-interactive",
        task_type="pwn",
        step=2,
    )
    missing = _execute(
        registry,
        task_id=task_id,
        capability_id="pwn.process.session",
        arguments={"operation": "receive", "timeout": 0.1},
        pack="pwn-interactive",
        task_type="pwn",
        step=3,
    )

    assert started.payload["state"] == "running"
    assert "echo:hello" in exchanged.payload["output"]["text"]
    assert base64.b64decode(exchanged.payload["output"]["base64"]).startswith(
        b"echo:hello"
    )
    assert closed.payload["state"] == "closed"
    assert missing.status == "error"
    assert missing.payload["state"] == "missing"
    registry.cleanup_runtime()


def test_pwn_interactive_session_is_shared_by_parent_and_child_in_one_run(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = build_domain_pack_registry(
        workspace=workspace,
        process_runner=LocalProcessRunner(timeout_seconds=5),
        process_provider=CapabilityProviderKind.NATIVE_PROCESS,
    )
    environment = ExecutionEnvironmentSpec(
        environment_id="advanced-local",
        kind=ExecutionEnvironmentKind.LOCAL_VM,
        network_policy="operator_trusted",
    )
    parent = TaskSpec(
        task_id="task-parent",
        objective="Start the exploit process.",
        task_type="pwn",
        capability_packs=("pwn-interactive",),
        metadata={"session_scope_id": "shared-run"},
    )
    child = TaskSpec(
        task_id="task-child",
        objective="Interact with the parent exploit process.",
        task_type="pwn",
        capability_packs=("pwn-interactive",),
        metadata={"session_scope_id": "shared-run"},
    )
    started = registry.execute(
        run_id="shared-run",
        step=0,
        task=parent,
        environment=environment,
        capability_id="pwn.process.session",
        arguments={
            "operation": "start",
            "argv": [sys.executable, "-u", "-c", "import sys; print('ready', flush=True); sys.stdin.readline()"],
        },
    )
    received = registry.execute(
        run_id="shared-run-child",
        step=1,
        task=child,
        environment=environment,
        capability_id="pwn.process.session",
        arguments={"operation": "receive", "timeout": 2},
    )
    closed = registry.execute(
        run_id="shared-run-child",
        step=2,
        task=child,
        environment=environment,
        capability_id="pwn.process.session",
        arguments={"operation": "close"},
    )
    assert started.status == "ok"
    assert received.status == "ok"
    assert "ready" in received.payload["output"]["text"]
    assert closed.payload["state"] == "closed"
    registry.cleanup_runtime()


def test_adversarial_telemetry_and_directory_identity_analysis() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")
    telemetry = _execute(
        registry,
        task_id="task-telemetry",
        capability_id="adversarial.telemetry.jsonl",
        arguments={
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
        },
        pack="adversarial-telemetry",
        task_type="adversarial",
    )
    identities = _execute(
        registry,
        task_id="task-ad",
        capability_id="ad.identity.analyze",
        arguments={
            "data": json.dumps(
                [
                    {
                        "sAMAccountName": "svc_app",
                        "userAccountControl": 0x400000 | 0x20,
                        "servicePrincipalName": ["HTTP/app.corp"],
                        "msDS-AllowedToDelegateTo": ["cifs/db.corp"],
                        "adminCount": 1,
                    }
                ]
            )
        },
        pack="host-ad-deep",
        task_type="host",
    )

    assert telemetry.payload["event_count"] == 2
    assert telemetry.payload["providers"] == {"aws.cloudtrail": 2}
    assert telemetry.payload["outcomes"]["denied"] == 1
    assert len(telemetry.payload["notable_events"]) == 1
    identity = identities.payload["identities"][0]
    assert identity["identities"] == ["svc_app"]
    assert set(identity["flags"]) == {
        "admin_count_protected",
        "asrep_candidate",
        "constrained_delegation",
        "kerberoast_candidate",
        "password_not_required",
    }


def test_advanced_tool_schemas_do_not_expose_internal_session_ids() -> None:
    registry = build_domain_pack_registry(workspace=ROOT / "runtime" / "tmp")
    capability = registry._capabilities["pwn.process.session"]
    keys = {str(key).casefold() for key in capability.input_schema}

    assert not keys & {"session", "session_id", "obligation_id", "settlement"}
    assert "operation" in keys


