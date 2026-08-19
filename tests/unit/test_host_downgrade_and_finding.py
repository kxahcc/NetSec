import pytest

from netsec_control_plane.app import _downgrade_action_parts
from netsec_control_plane.reporting import _clean_host_validation_summary, _ref_human_label


def test_downgrade_action_parts_extracts_channel_and_reason():
    assert _downgrade_action_parts("downgrade_to_evidence_only:candidate:dvwa-sqli:reason=config-only") == (
        "candidate:dvwa-sqli",
        "config-only",
    )
    assert _downgrade_action_parts("downgrade_to_evidence_only:candidate:dvwa-sqli") == (
        "candidate:dvwa-sqli",
        "",
    )
    assert _downgrade_action_parts("skip_l5_impact:chan:reason=no impact proof") == ("chan", "no impact proof")
    assert _downgrade_action_parts("something else") == ("", "")


def test_clean_host_validation_summary_strips_thought_summary_json():
    raw = '{"thought_summary":"Command primitive verification node for http://x/","chosen_action":"..."}'
    assert _clean_host_validation_summary(raw).startswith("Command primitive verification node")
    assert _clean_host_validation_summary("plain summary") == "plain summary"


def test_ref_human_label_readable():
    assert _ref_human_label("l4_control:dvwa-login-default-credential") == "dvwa login default credential"
    assert _ref_human_label("candidate:dvwa-sqli") == "dvwa sqli"
    assert _ref_human_label("l5_impact:chan-id") == "chan id"
