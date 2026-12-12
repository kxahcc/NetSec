from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "agent-framework"))

from netsec_legacy_v2_runtime.host_target_loop import _semantic_parameter_key  # noqa: E402
from netsec_agent_framework.subject_identity import subject_key  # noqa: E402


def test_subject_identity_ignores_observation_channel_descriptors() -> None:
    assert subject_key("security") == "security"
    assert subject_key("security (cookie)") == "security"
    assert subject_key("security (cookie) with id (query)") == "security"
    assert subject_key("password_new,password_conf") == "password_conf,password_new"
    assert subject_key("cookie") == "cookie"


def test_proof_dedup_uses_the_same_subject_identity_as_the_ledger() -> None:
    assert _semantic_parameter_key("security (cookie)") == "security"
    assert _semantic_parameter_key("security (cookie) with id (query)") == "security"
