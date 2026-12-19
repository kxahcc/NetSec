from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_legacy_v2_runtime.agent_worker_runner import (  # noqa: E402
    _bound_persisted_turns,
    _evidence_alias_for_envelope,
    _initial_evidence_artifacts_and_reads,
    _is_run_agent_task,
    _load_persisted_evidence_aliases,
    _load_persisted_evidence_records,
    _load_bounded_node_scoped_persisted_tool_loop_turns,
    _load_persisted_tool_loop_turns,
    _persist_run_agent_transcript,
    _transcript_context_ceiling,
    _toolenv_aliases_for_evidence_ids,
)
from netsec_legacy_v2_runtime.runner_helpers import _estimate_llm_request_tokens  # noqa: E402


def _run_agent_task() -> dict:
    return {"task_id": "t", "metadata": {"target_agent_task": True}}


class _FakePersistClient:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict]] = []

    def post_json(self, path: str, payload: dict) -> dict:
        self.posts.append((path, payload))
        return {}


class _FakeConfig:
    actor_id = "worker"


def test_transcript_ceiling_does_not_follow_a_one_million_token_window() -> None:
    assert _transcript_context_ceiling(
        {"context_window_tokens": 1_000_000}
    ) == 48_000
    assert _transcript_context_ceiling(
        {"context_window_tokens": 1_000_000, "max_context_tokens": 117_964}
    ) == 29_491
    assert _transcript_context_ceiling(
        {"context_window_tokens": 65_536, "max_context_tokens": 32_768}
    ) == 12_000
    assert _transcript_context_ceiling(None) == 32_768


def test_persisted_transcript_is_bounded_even_without_a_target_phase() -> None:
    turns = [
        {
            "role": "assistant" if index % 2 == 0 else "tool",
            "tool_call_id": f"call-{index}",
            "content": " ".join(
                f"observation-{index}-{item}"
                for item in range(900)
            ),
        }
        for index in range(24)
    ]
    client = _FakePersistClient()

    _persist_run_agent_transcript(
        client,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        _run_agent_task(),
        turns,
        turn_start=0,
        max_context_tokens=1_000_000,
    )

    persisted = client.posts[0][1]["metadata"]["persisted_tool_loop_transcript"]
    assert _estimate_llm_request_tokens(
        persisted,
        [],
        max_output_tokens=0,
    ) <= 48_000
    assert "Earlier history trimmed" in persisted[0]["content"]


def test_legacy_oversized_checkpoint_is_bounded_before_claim_assembly() -> None:
    task = _run_agent_task()
    task["metadata"].update(
        {
            "target_phase": "l3_safe_validation",
            "persisted_tool_loop_target_phase": "l3_safe_validation",
            "persisted_tool_loop_transcript": [
                {
                    "role": "assistant" if index % 2 == 0 else "tool",
                    "tool_call_id": f"legacy-{index}",
                    "content": " ".join(
                        f"legacy-observation-{index}-{item}"
                        for item in range(900)
                    ),
                }
                for index in range(24)
            ],
        }
    )

    loaded = _load_bounded_node_scoped_persisted_tool_loop_turns(task)

    assert _estimate_llm_request_tokens(
        loaded,
        [],
        max_output_tokens=0,
    ) <= 32_000
    assert "Earlier history trimmed" in loaded[0]["content"]


def test_load_persisted_turns_round_trip() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_transcript"] = [
        {"role": "assistant", "content": "r1"},
        {"role": "tool", "tool_call_id": "c1", "content": "obs"},
    ]
    turns = _load_persisted_tool_loop_turns(task)
    assert turns == [
        {"role": "assistant", "content": "r1"},
        {"role": "tool", "tool_call_id": "c1", "content": "obs"},
    ]


def test_load_persisted_turns_missing_or_non_list() -> None:
    assert _load_persisted_tool_loop_turns({"metadata": {}}) == []
    assert _load_persisted_tool_loop_turns({"metadata": {"persisted_tool_loop_transcript": "x"}}) == []


def test_persist_only_for_run_agent() -> None:
    client = _FakePersistClient()
    _persist_run_agent_transcript(
        client,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        _run_agent_task(),
        [{"role": "assistant", "content": "new"}],
        turn_start=0,
        max_context_tokens=131072,
    )
    assert len(client.posts) == 1
    assert client.posts[0][1]["metadata"]["persisted_tool_loop_transcript"]

    client2 = _FakePersistClient()
    _persist_run_agent_transcript(
        client2,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        {"task_id": "t", "metadata": {}},
        [{"role": "assistant", "content": "new"}],
        turn_start=0,
        max_context_tokens=131072,
    )
    assert client2.posts == []


def test_persist_accumulates_previous_and_new_turns() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_transcript"] = [
        {"role": "assistant", "content": "prev"},
        {"role": "tool", "tool_call_id": "c0", "content": "prev-obs"},
    ]
    client = _FakePersistClient()
    _persist_run_agent_transcript(
        client,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        task,
        [
            {"role": "system", "content": "s"},
            {"role": "user", "content": "u"},
            {"role": "assistant", "content": "prev"},
            {"role": "tool", "tool_call_id": "c0", "content": "prev-obs"},
            {"role": "assistant", "content": "new"},
            {"role": "tool", "tool_call_id": "c1", "content": "new-obs"},
        ],
        turn_start=4,
        max_context_tokens=131072,
    )
    persisted = client.posts[0][1]["metadata"]["persisted_tool_loop_transcript"]
    assert len(persisted) == 4
    assert persisted[1]["tool_call_id"] == "c0"
    assert persisted[3]["tool_call_id"] == "c1"


def test_persist_starts_a_new_transcript_at_a_node_boundary() -> None:
    previous_turns = [
        {"role": "user", "content": "command primitive contract"},
        {"role": "assistant", "content": "prev"},
    ]
    task = _run_agent_task()
    task["metadata"].update(
        {
            "target_phase": "l4_control_validation",
            "persisted_tool_loop_target_phase": "command_primitive_verification",
            "persisted_tool_loop_transcript": previous_turns,
        }
    )
    new_turns = [
        {"role": "user", "content": "l4 control contract"},
        {"role": "assistant", "content": "new"},
    ]
    client = _FakePersistClient()

    _persist_run_agent_transcript(
        client,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        task,
        [{"role": "system", "content": "s"}, *previous_turns, *new_turns],
        turn_start=3,
        max_context_tokens=131072,
    )

    metadata = client.posts[0][1]["metadata"]
    assert metadata["persisted_tool_loop_transcript"] == new_turns
    assert metadata["persisted_tool_loop_target_phase"] == "l4_control_validation"


def test_context_compaction_replaces_the_persisted_baseline() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_transcript"] = [
        {"role": "assistant", "content": "old-uncompacted-turn"}
    ]
    task["metadata"]["persisted_tool_loop_evidence_records"] = {
        "ev-old": {"artifact_uri": "artifacts/old.json", "artifact_hash": "sha256:old"}
    }
    messages = [
        {"role": "system", "content": "prefix"},
        {"role": "user", "content": "compacted-baseline"},
        {"role": "assistant", "content": "new"},
    ]
    client = _FakePersistClient()

    _persist_run_agent_transcript(
        client,
        _FakeConfig(),
        "/engagements/e/tasks/t",
        task,
        messages,
        turn_start=1,
        max_context_tokens=131072,
        replace_previous=True,
        evidence_artifacts={
            "ev-new": {"artifact_uri": "artifacts/new.json", "artifact_hash": "sha256:new"}
        },
        evidence_aliases={"toolenv_old": "ev-old"},
    )

    persisted = client.posts[0][1]["metadata"]["persisted_tool_loop_transcript"]
    assert persisted == messages[1:]
    assert client.posts[0][1]["metadata"]["persisted_tool_loop_evidence_records"] == {
        "ev-old": {"artifact_uri": "artifacts/old.json", "artifact_hash": "sha256:old"},
        "ev-new": {"artifact_uri": "artifacts/new.json", "artifact_hash": "sha256:new"}
    }
    assert client.posts[0][1]["metadata"]["persisted_tool_loop_evidence_aliases"] == {
        "toolenv_old": "ev-old"
    }


def test_persisted_evidence_index_round_trip_and_validation() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_evidence_records"] = {
        "ev-good": {
            "artifact_uri": "artifacts/good.json",
            "artifact_hash": "sha256:good",
        },
        "ev-missing-hash": {"artifact_uri": "artifacts/bad.json"},
        "not-a-record": "bad",
    }

    assert _load_persisted_evidence_records(task) == {
        "ev-good": {
            "artifact_uri": "artifacts/good.json",
            "artifact_hash": "sha256:good",
        }
    }


def test_persisted_evidence_is_replayable_and_already_read() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_evidence_records"] = {
        "ev-good": {
            "artifact_uri": "artifacts/good.json",
            "artifact_hash": "sha256:good",
        }
    }

    artifacts, reads = _initial_evidence_artifacts_and_reads({}, task)

    assert artifacts["ev-good"] == {
        "artifact_uri": "artifacts/good.json",
        "artifact_hash": "sha256:good",
    }
    assert reads == {"ev-good"}


def test_persisted_evidence_aliases_survive_claim_boundaries() -> None:
    task = _run_agent_task()
    task["metadata"]["persisted_tool_loop_evidence_aliases"] = {
        "toolenv_valid": "ev_tool_valid",
        "not-a-tool-envelope": "ev_ignored",
        "toolenv_bad_target": "not-an-evidence-id",
    }

    assert _load_persisted_evidence_aliases(task) == {
        "toolenv_valid": "ev_tool_valid"
    }


def test_tool_envelope_alias_prefers_the_observation_artifact_id() -> None:
    output_hash = "a" * 64
    envelope_id, evidence_id = _evidence_alias_for_envelope(
        {
            "envelope_id": "toolenv_observation",
            "output_hash": f"sha256:{output_hash}",
            "evidence_refs": [
                {"evidence_id": "ev_parser_declared"},
                {"evidence_id": f"ev_tool_{output_hash[:24]}"},
            ],
        }
    )

    assert envelope_id == "toolenv_observation"
    assert evidence_id == f"ev_tool_{output_hash[:24]}"


def test_tool_envelope_alias_can_be_rebuilt_from_observation_evidence_ids() -> None:
    digest = "0123456789abcdef01234567"

    aliases = _toolenv_aliases_for_evidence_ids(
        (
            "evidence_web_surface_ignored",
            f"ev_tool_{digest}",
            f"ev_tool_subagent:worker:{digest}",
        )
    )

    assert aliases == {
        f"toolenv_{digest[:20]}": f"ev_tool_{digest}",
        f"toolenv_subagent:worker:{digest[:20]}": f"ev_tool_subagent:worker:{digest}",
    }


def test_bound_persisted_turns_drops_oldest_pairs() -> None:
    turns = [
        {"role": "assistant", "content": "a" * 4000},
        {"role": "tool", "tool_call_id": "c0", "content": "b" * 4000},
        {"role": "assistant", "content": "a" * 4000},
        {"role": "tool", "tool_call_id": "c1", "content": "b" * 4000},
    ]
    pair = _estimate_llm_request_tokens(turns[2:], [], max_output_tokens=0)
    bounded = _bound_persisted_turns(turns, max_tokens=pair + 1)
    # The kept tail is the newest pair, and the model is told (in one message at the front) that
    # the oldest turns were dropped and how to read them back.
    assert bounded[0]["role"] == "user"
    assert "Earlier history trimmed" in bounded[0]["content"]
    assert bounded[-2:] == turns[2:]
    assert bounded[-1]["tool_call_id"] == "c1"


def test_is_run_agent_task() -> None:
    assert _is_run_agent_task({"metadata": {"target_agent_task": True}}) is True
    assert _is_run_agent_task({"metadata": {}}) is False
    # Auto-continuing service-handler node workers ("segment N") are re-claimed
    # for the same node, so they need the durable transcript too -- without it
    # every continuation re-sent its whole prompt (measured: 52.7-65.2% of the
    # previous claim re-billed at three live boundaries).
    assert (
        _is_run_agent_task(
            {"metadata": {"source": "agent_framework_service_handler"}}
        )
        is True
    )
    assert _is_run_agent_task({"metadata": {"source": "derived_projection"}}) is False
