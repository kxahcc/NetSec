# -*- coding: utf-8 -*-
"""A readback hit is evidence for the judge -- never a verdict by itself.

r11 confirmed two "vulnerabilities" from an Apache index page.  The fix is not
a better keyword list: the completion layer may not confirm at all.  These
tests pin that authority boundary.
"""

import json

from netsec_control_plane.evidence_signals import (
    collect_signal_candidates,
    promote_candidates_with_accepted_evidence,
)


class _Ev:
    def __init__(self, payload):
        self.payload = payload


def _candidates(*envelopes):
    return collect_signal_candidates((_Ev({"tool_result_envelopes": list(envelopes)}),))


def _proof_envelope() -> dict:
    summary = json.dumps(
        {
            "status": "success",
            "returncode": 0,
            "stdout": "E2LEN=4653\nUID=uid=33(www-data)\n",
            "stderr": "",
            "session": {"last_command": "curl --data 'ip=127.0.0.1;id' http://10.0.0.5/vulnerabilities/exec/"},
        }
    )
    return {
        "tool_id": "kali_bash_exec",
        "command": [
            "kali-bash",
            "exec",
            "--",
            "curl --data 'ip=127.0.0.1;id' http://10.0.0.5/vulnerabilities/exec/",
        ],
        "summary": summary,
        "request_arguments": {},
        "evidence_refs": [{"evidence_id": "ev_uid_readback"}],
        "artifact_refs": [],
        "status": "success",
    }


def test_readback_hit_is_a_candidate_not_a_confirmation():
    candidates = _candidates(_proof_envelope())
    assert [c["signal"] for c in candidates] == ["command_injection"]
    candidate = candidates[0]
    assert candidate["verified"] is False
    assert candidate["status"] == "candidate"
    assert candidate["proof_refs"] == []
    assert candidate["evidence_refs"] == ["ev_uid_readback"]
    assert candidate["promotion"] == "evidence_judge"
    assert candidate["candidate_reason"] == "deterministic_readback_pending_evidence_judge"


def test_only_accepted_evidence_promotes_the_candidate():
    candidates = _candidates(_proof_envelope())

    confirmed, pending = promote_candidates_with_accepted_evidence(candidates, ())
    assert confirmed == ()
    assert [c["status"] for c in pending] == ["candidate"]
    assert pending[0]["candidate_reason"] == "readback_without_accepted_evidence"

    confirmed, pending = promote_candidates_with_accepted_evidence(
        candidates, ("ev_uid_readback",)
    )
    assert pending == ()
    assert len(confirmed) == 1
    assert confirmed[0]["status"] == "confirmed"
    assert confirmed[0]["verified"] is True
    assert confirmed[0]["promoted_by"] == "evidence_judge"

    # An unrelated accepted reference must not promote this candidate.
    confirmed, pending = promote_candidates_with_accepted_evidence(
        candidates, ("ev_someone_else",)
    )
    assert confirmed == ()
    assert len(pending) == 1


def test_listing_page_still_cannot_produce_an_exploit_candidate():
    listing = {
        "tool_id": "curl_http_probe",
        "command": ["curl", "-i", "-sS", "-L", "-X", "GET", "http://10.0.0.5/vulnerabilities/"],
        "summary": (
            "HTTP/1.1 200 OK\n\n<html><head><title>Index of /vulnerabilities</title></head>"
            '<body><a href="sqli_blind/">sqli_blind/</a></body></html>'
        ),
        "request_arguments": {},
        "evidence_refs": [{"evidence_id": "ev_index"}],
        "artifact_refs": [],
        "status": "success",
    }
    signals = {c["signal"] for c in _candidates(listing)}
    assert signals == {"autoindex"}
