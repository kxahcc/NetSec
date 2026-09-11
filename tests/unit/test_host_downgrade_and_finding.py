import pytest

from netsec_control_plane.app_helpers import _downgrade_action_parts
from netsec_control_plane.reporting import (
    _clean_host_validation_summary,
    _host_validation_poc,
    _host_validation_repro,
    _ref_human_label,
)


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


def test_clean_host_validation_summary_handles_truncated_json_and_repr():
    truncated = '{"thought_summary":"web_access_validation node complete for http://192.168.78.1:9100 (DVWA 1.10 dev, PHP). All stage-1 channels validated with request pairs and specialized tools: config backup credential disclosure, default creds, SQLi via sqlmap (id, BETU), reflected+stored XSS, command injection (uid=33 www-data), unr'
    cleaned = _clean_host_validation_summary(truncated)
    assert cleaned.startswith("web_access_validation node complete")
    assert "thought_summary" not in cleaned
    repr_text = "{'thought_summary': 'Command primitive verification node', 'chosen_action': 'emit_contract'}"
    assert _clean_host_validation_summary(repr_text).startswith("Command primitive verification node")


def test_clean_host_validation_summary_preserves_chinese_in_truncated_json():
    truncated = '{"status":"completed","thought_summary":"command_primitive_verification ??????????????????admin/password ? 302 Location: index.php ? ??? 200?cookie jar ???? artifacts/dvwa_session_verified.cookies?'
    cleaned = _clean_host_validation_summary(truncated)
    assert "????" in cleaned
    assert "cookie jar" in cleaned
    assert "thought_summary" not in cleaned


def test_host_validation_poc_and_repro_extract_command_lines_only():
    summary = (
        "web_access_validation node complete for http://192.168.78.1:9100. "
        "Login chain succeeded with admin/password (302 index.php).\n"
        "curl -sS -X POST 'http://192.168.78.1:9100/vulnerabilities/exec/' --data-urlencode 'ip=127.0.0.1;id'\n"
        "sqlmap -u http://192.168.78.1:9100/vulnerabilities/sqli/ -p id --batch --level 1 --risk 1\n"
        "final verdict: confirmed"
    )
    poc = _host_validation_poc(summary)
    assert "curl -sS" in poc
    assert "sqlmap -u" in poc
    assert "web_access_validation node complete" not in poc
    assert _host_validation_repro(summary) == (
        "curl -sS -X POST 'http://192.168.78.1:9100/vulnerabilities/exec/' --data-urlencode 'ip=127.0.0.1;id'"
    )
    assert _host_validation_poc("no command here, only prose") == ""


def test_ref_human_label_readable():
    assert _ref_human_label("l4_control:dvwa-login-default-credential") == "dvwa login default credential"
    assert _ref_human_label("candidate:dvwa-sqli") == "dvwa sqli"
    assert _ref_human_label("l5_impact:chan-id") == "chan id"
