from __future__ import annotations

import json
import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))
sys.path.insert(0, str(ROOT / "services" / "agent"))

from agent.llm.base import LLMResult  # noqa: E402
from netsec_agent_framework.host_target_loop import HostTargetLoopState  # noqa: E402
from netsec_agent_framework.tool_gateway import ToolGatewayResult  # noqa: E402
from netsec_control_plane import host_target_worker  # noqa: E402


class _Client:
    def __init__(self, state: HostTargetLoopState) -> None:
        self.state = state
        self.checkpoints: list[tuple[str, dict]] = []

    def get_json(self, path: str) -> dict:
        return {"state": self.state.model_dump(mode="json")}

    def post_json(self, path: str, payload: dict) -> dict:
        self.checkpoints.append((str(payload.get("node_id") or ""), payload["state"]))
        self.state = HostTargetLoopState.model_validate(payload["state"])
        return {"event_id": f"evt-{len(self.checkpoints)}"}


class _Provider:
    def __init__(self) -> None:
        self.calls = 0

    def chat(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            return LLMResult(
                raw={},
                message={"role": "assistant", "content": "Probe the target."},
                tool_calls=(
                    {
                        "id": "call-1",
                        "function": {
                            "name": "curl_http_probe",
                            "arguments": json.dumps({"url": "http://target.test/"}),
                        },
                    },
                ),
                usage={"prompt_tokens": 100, "cached_prompt_tokens": 80},
            )
        if self.calls == 2:
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "decision": "submit_claims",
                            "claim_submissions": [
                                {
                                    "obligation_id": "obligation:hyp-1",
                                    "evidence_ref": "ev-1",
                                }
                            ],
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 80, "cached_prompt_tokens": 70},
            )
        if self.calls == 3:
            return LLMResult(
                raw={},
                message={
                    "role": "assistant",
                    "content": json.dumps(
                        {
                            "verdicts": [
                                {
                                    "obligation_id": "obligation:hyp-1",
                                    "status": "accepted",
                                    "evidence_ref": "ev-1",
                                    "evidence_refs": ["ev-1"],
                                    "reason": "target response proves the claim",
                                    "self_review": {
                                        "counter_hypothesis": "A generic response explains the bytes.",
                                        "ruled_out": True,
                                    },
                                }
                            ]
                        }
                    ),
                },
                tool_calls=(),
                usage={"prompt_tokens": 60, "cached_prompt_tokens": 50},
            )
        return LLMResult(
            raw={},
            message={"role": "assistant", "content": json.dumps({"decision": "finish"})},
            tool_calls=(),
            usage={"prompt_tokens": 40, "cached_prompt_tokens": 35},
        )


class _Gateway:
    def __init__(
        self,
        *args,
        artifact_uri: str,
        artifact_hash: str,
        **kwargs,
    ) -> None:
        self.calls = []
        self.artifact_uri = artifact_uri
        self.artifact_hash = artifact_hash

    def execute(self, tool_id: str, arguments: dict) -> ToolGatewayResult:
        self.calls.append((tool_id, arguments))
        return ToolGatewayResult(
            tool_id=tool_id,
            status="completed",
            payload={"status": 200},
            evidence_refs=("ev-1",),
            request_arguments=arguments,
            envelope={"envelope_id": "env-1"},
            evidence_records=(
                {
                    "evidence_id": "ev-1",
                    "artifact_uri": self.artifact_uri,
                    "artifact_hash": self.artifact_hash,
                    "agent_read": True,
                },
            ),
        )


class _Registry:
    def resolve(self, value: str) -> str:
        return value

    def has(self, value: str) -> bool:
        return True

    def get(self, value: str):
        return SimpleNamespace(repeatable=True, mutates_target_state=False)


def test_worker_runs_tool_claim_judge_finish_through_one_target_session(
    monkeypatch,
    tmp_path,
) -> None:
    state = HostTargetLoopState(
        engagement_id="eng-1",
        mission_id="mission-1",
        host_run_id="run-1",
        target="http://target.test/",
        obligations={
            "obligation:hyp-1": {
                "id": "obligation:hyp-1",
                "status": "pending",
            }
        },
    )
    client = _Client(state)
    provider = _Provider()
    artifact = tmp_path / "ev-1.json"
    artifact.write_bytes(b'{"status":200}')
    artifact_hash = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
    monkeypatch.setattr(
        host_target_worker,
        "ToolRuntimeCallableGateway",
        lambda *args, **kwargs: _Gateway(
            *args,
            artifact_uri=str(artifact),
            artifact_hash=artifact_hash,
            **kwargs,
        ),
    )
    runtime = SimpleNamespace(
        registry=_Registry(),
        _call_tool_runtime=lambda tool_id, arguments: None,
        _native_tool_cancellation=None,
    )

    result = host_target_worker.run_host_target_session(
        client=client,
        config=SimpleNamespace(engagement_id="eng-1"),
        task={"engagement_id": "eng-1", "host_run_id": "run-1"},
        envelope={},
        runtime=runtime,
        provider=provider,
        provider_meta={"temperature": 0.2},
        tools=(
            {
                "type": "function",
                "function": {
                    "name": "curl_http_probe",
                    "description": "Issue an HTTP request.",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ),
        max_turns=8,
    )

    assert result.status == "finished", (
        f"{result.reason}: {result.state.judge_feedback}: "
        f"{result.state.evidence_index}"
    )
    assert result.state.obligations["obligation:hyp-1"]["status"] == "accepted"
    assert result.state.evidence_refs == ["ev-1"]
    assert provider.calls == 4
    assert client.checkpoints[-1][0] == "finish"
