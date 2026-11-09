"""A judgement resting on a recorded artifact must survive the replay (r22).

What went wrong (measured on r22, 2026-09-17): the Host Evidence Judge judged the run's
own recorded request pairs, accepted two of them, and cited the tool-result evidence ids
it was shown.  The replay that guards every acceptance reported ``record_missing`` for
both, so both findings came back ``needs_evidence`` -- on a run whose evidence was fully
recorded (``host_run.evidence_synced`` carried 16 refs *including* the two cited ids, with
artifact uri and digest).

Two mechanical causes, both pinned here:

* the judging task was materialized with **no evidence index at all** (no
  ``input_evidence_refs``), so nothing could resolve; and
* the resolver asked the reference for ``content_hash``, a field the contract does not
  have (it spells it ``artifact_hash``), so even a seeded index came back hashless.

Both readings are taken through the same functions the runtime uses, not through a copy of
their logic.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for candidate in (ROOT / "services" / "api", ROOT / "services" / "agent-framework", ROOT / "packages" / "contracts"):
    if str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from netsec_agent_framework.legacy_host_stage_graph import HostPentestStageState  # noqa: E402
from netsec_control_plane.app import (  # noqa: E402
    _host_stage_recorded_evidence_ids,
    _host_stage_runtime_task_specs,
    _runtime_task_input_evidence_context,
)
from netsec_control_plane.evidence_replay import (  # noqa: E402
    artifact_index_from_records,
    verify_judgements,
)
from netsec_v2_contracts import (  # noqa: E402
    AgentEvent,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
)

BODY = b"anonymous GET /login.php -> 200 login form with user_token\n"
EVIDENCE_ID = "ev_tool_716c7347c56dd436d09656c8"


def _evidence_ref() -> EvidenceReference:
    return EvidenceReference(
        evidence_id=EVIDENCE_ID,
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(asset_id="asset_url_1", url="http://dvwa.local/login.php"),
        artifact_uri="artifacts/runs/aw-host_pentest-1/evidence/000816.curl_http_probe.stdout.txt",
        artifact_hash="sha256:" + hashlib.sha256(BODY).hexdigest(),
        evidence_type=EvidenceType.RAW_OUTPUT,
    )


class _Store:
    """The two readers the evidence context uses."""

    def __init__(self) -> None:
        self.events = [
            AgentEvent(
                engagement_id="eng-1",
                event_id="evt_tool_1",
                event_type="agent_runtime.tool_call_completed",
                actor="test",
                payload={"tool_id": "curl_http_probe"},
                evidence_refs=(_evidence_ref(),),
            )
        ]

    def list_events(self, engagement_id: str):  # noqa: ANN202, ARG002
        return list(self.events)

    def get_web_assessment(self, engagement_id: str):  # noqa: ANN202, ARG002
        return None


class _Task:
    def __init__(self, metadata: dict) -> None:
        self.metadata = metadata


def test_the_run_evidence_helper_reads_the_runs_recorded_refs() -> None:
    ids = _host_stage_recorded_evidence_ids(engagement_id="eng-1", active_store=_Store())

    assert ids == (EVIDENCE_ID,)


def test_the_resolver_hands_the_digest_the_replay_reads() -> None:
    """A hashless record is read as "our record is untrustworthy" -- so the digest must survive."""

    context = _runtime_task_input_evidence_context(
        "eng-1",
        _Task({"input_evidence_refs": [EVIDENCE_ID]}),
        active_store=_Store(),
    )

    records = context["input_evidence_records"]
    assert len(records) == 1
    assert records[0]["artifact_uri"].endswith("curl_http_probe.stdout.txt")
    assert records[0].get("artifact_hash") == "sha256:" + hashlib.sha256(BODY).hexdigest()


def test_an_acceptance_backed_by_the_run_artifact_survives_the_replay() -> None:
    """The end-to-end property the two fixes exist for: recorded evidence confirms."""

    context = _runtime_task_input_evidence_context(
        "eng-1",
        _Task({"input_evidence_refs": [EVIDENCE_ID]}),
        active_store=_Store(),
    )
    index = artifact_index_from_records(context["input_evidence_records"])
    assert index[EVIDENCE_ID]["artifact_hash"], "a seeded index must carry the digest"

    verified, report = verify_judgements(
        [
            {
                "channel_id": "candidate:dvwa-login-interface",
                "class": "login-interface",
                "status": "accepted",
                "evidence": [EVIDENCE_ID],
                "reason": "anonymous /login.php returned the login form with its CSRF field",
            }
        ],
        index,
        read_bytes=lambda uri: BODY if uri.endswith("curl_http_probe.stdout.txt") else None,
        read_evidence_ids=None,
    )

    assert report["record_intact"] == 1, report
    assert report["record_missing"] == 0 and report["record_hash_missing"] == 0, report
    assert verified[0]["status"] == "accepted"


def test_every_host_stage_task_carries_the_runs_evidence_ids() -> None:
    """The task is the seam: without the ids on it, the resolver has nothing to resolve."""

    specs = _host_stage_runtime_task_specs(
        engagement_id="eng-1",
        run_id="run-1",
        state=HostPentestStageState(engagement_id="eng-1", host_run_id="run-1"),
        root_task=None,
        include_completed=True,
        include_terminal_nodes=False,
        reason="test",
        input_evidence_refs=(EVIDENCE_ID,),
    )

    assert specs, "the host stage graph must materialize node tasks"
    for spec in specs:
        assert list(spec.metadata.get("input_evidence_refs") or ()) == [EVIDENCE_ID], spec.metadata.get(
            "host_stage_node"
        )
