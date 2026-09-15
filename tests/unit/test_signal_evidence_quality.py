"""Evidence-quality gate for the deterministic completion layer.

The r11 acceptance run confirmed two vulnerabilities from an Apache index page:
the blind-SQLi "evidence" was a directory listing that happens to contain the
folder name, and the command-injection "evidence" was a listing that shows a
leftover ``canary.php`` upload.  Real payload-bearing proofs existed in the same
run but were never bound to those findings.

These tests pin the generic rules that fix it: response-only matching, listing
pages may only confirm ``autoindex``, exploit classes need a payload-shaped
request, and the best envelope wins instead of the first one seen.
"""

from __future__ import annotations

import json

from netsec_control_plane.evidence_signals import collect_signal_findings


class _FakeEvent:
    def __init__(self, payload):
        self.payload = payload


def _events(*envelopes):
    return (_FakeEvent({"tool_result_envelopes": list(envelopes)}),)


def _envelope(tool_id, command, summary, evidence_id, **extra):
    envelope = {
        "tool_id": tool_id,
        "command": command,
        "summary": summary,
        "request_arguments": {},
        "evidence_refs": [{"evidence_id": evidence_id}],
        "artifact_refs": [],
        "status": "success",
    }
    envelope.update(extra)
    return envelope


_DVWA_INDEX = (
    "HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
    "<html><head><title>Index of /vulnerabilities</title></head><body>"
    '<a href="sqli_blind/">sqli_blind/</a> '
    '<a href="exec/">exec/</a> '
    '<a href="fi/">fi/</a> '
    "</body></html>"
)

_UPLOADS_INDEX = (
    "HTTP/1.1 200 OK\nContent-Type: text/html\n\n"
    "<html><head><title>Index of /hackable/uploads</title></head><body>"
    '<a href="canary.php">canary.php</a>'
    '<a href="/hackable/">Parent Directory</a>'
    "</body></html>"
)


def test_listing_page_cannot_confirm_exploit_classes():
    findings = collect_signal_findings(
        _events(
            _envelope(
                "curl_http_probe",
                ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/vulnerabilities/"],
                _DVWA_INDEX,
                "ev_index_1",
            ),
            _envelope(
                "curl_http_probe",
                ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/hackable/uploads/"],
                _UPLOADS_INDEX,
                "ev_index_2",
            ),
        )
    )
    signals = {finding["signal"] for finding in findings}
    assert "sqli_blind" not in signals
    assert "command_injection" not in signals
    assert "lfi" not in signals


def test_listing_page_confirms_autoindex():
    findings = collect_signal_findings(
        _events(
            _envelope(
                "curl_http_probe",
                ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/vulnerabilities/"],
                _DVWA_INDEX,
                "ev_index_1",
            )
        )
    )
    assert [finding["signal"] for finding in findings] == ["autoindex"]


def test_command_echo_is_not_evidence():
    """A shell command that mentions /etc/passwd proves nothing by itself."""

    summary = json.dumps(
        {
            "status": "success",
            "returncode": 0,
            "stdout": "LFI probe: no readback\n",
            "stderr": "",
            "session": {
                "last_command": "curl --data-urlencode 'page=/etc/passwd' http://10.0.0.5/fi/",
            },
        }
    )
    findings = collect_signal_findings(
        _events(
            _envelope(
                "kali_bash_exec",
                ["kali-bash", "exec", "--", "curl --data-urlencode 'page=/etc/passwd' http://10.0.0.5/fi/"],
                summary,
                "ev_bash_1",
            )
        )
    )
    assert "lfi" not in {finding["signal"] for finding in findings}


def test_payload_proof_wins_over_earlier_index_hit():
    """The winning envelope supplies target, PoC and evidence ref."""

    index_envelope = _envelope(
        "curl_http_probe",
        ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/vulnerabilities/"],
        _DVWA_INDEX,
        "ev_index_first",
    )
    bash_summary = json.dumps(
        {
            "status": "success",
            "returncode": 0,
            "stdout": "E2LEN=4653\nUID=uid=33(www-data)\nPING=bytes from\n",
            "stderr": "",
            "session": {"last_command": "curl --data 'ip=127.0.0.1;id' http://10.0.0.5/vulnerabilities/exec/"},
        }
    )
    proof_envelope = _envelope(
        "kali_bash_exec",
        [
            "kali-bash",
            "exec",
            "--",
            "curl --data 'ip=127.0.0.1;id' http://10.0.0.5/vulnerabilities/exec/",
        ],
        bash_summary,
        "ev_proof_uid",
    )

    findings = collect_signal_findings(_events(index_envelope, proof_envelope))
    command_injection = next(
        finding for finding in findings if finding["signal"] == "command_injection"
    )
    assert command_injection["evidence_refs"] == ["ev_proof_uid"]
    assert "exec" in command_injection["target"]
    assert "--data" in command_injection["test_command"]


def test_sqlmap_verdict_confirms_sqli_without_a_registry_marker():
    sqlmap_output = (
        "sqlmap identified the following injection point(s)\n"
        "    Type: boolean-based blind\n"
        "    Payload: id=1' OR NOT 6823=6823#\n"
        "    Type: error-based\n"
        "[INFO] the back-end DBMS is MySQL\n"
    )
    findings = collect_signal_findings(
        _events(
            _envelope(
                "sqlmap_safe_probe",
                ["sqlmap", "-u", "http://10.0.0.5/vulnerabilities/sqli/?id=1&Submit=Submit"],
                sqlmap_output,
                "ev_sqlmap_1",
                request_arguments={
                    "url": "http://10.0.0.5/vulnerabilities/sqli/?id=1&Submit=Submit",
                    "method": "GET",
                },
            )
        )
    )
    sqli = next(finding for finding in findings if finding["signal"] == "sqli")
    assert sqli["target"] == "http://10.0.0.5/vulnerabilities/sqli/?id=1&Submit=Submit"
    assert sqli["evidence_refs"] == ["ev_sqlmap_1"]


def test_phpinfo_requires_a_real_phpinfo_page():
    setup_page = (
        "HTTP/1.1 200 OK\n\n<html><head><title>Setup :: DVWA</title></head>"
        "<body><a href=\"phpinfo.php\">PHP Info</a> Create / Reset Database</body></html>"
    )
    findings = collect_signal_findings(
        _events(
            _envelope(
                "curl_http_probe",
                ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/setup.php"],
                setup_page,
                "ev_setup_1",
            )
        )
    )
    assert "phpinfo" not in {finding["signal"] for finding in findings}

    phpinfo_page = "HTTP/1.1 200 OK\n\n<h1>phpinfo()</h1>\nPHP Version => 8.1.0\n"
    findings = collect_signal_findings(
        _events(
            _envelope(
                "curl_http_probe",
                ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/phpinfo.php"],
                phpinfo_page,
                "ev_phpinfo_1",
            )
        )
    )
    assert "phpinfo" in {finding["signal"] for finding in findings}
