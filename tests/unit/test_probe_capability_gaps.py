# -*- coding: utf-8 -*-
"""Regression tests for the three bounded capability probes.

weak_session / dom_xss / setup_unauth must be discoverable as channels and
render probe guidance.  The three probes are the only checks the control plane
runs itself, and each decides its verdict from protocol behaviour; nothing here
may depend on a target's own wording.
"""
import re

from netsec_control_plane.agent_worker_runner import _proof_channel_module_key
from netsec_control_plane.app_helpers import _observed_path_module
from netsec_control_plane.probe_specs import CLASS_PROBE_SPECS


class _FakeEvent:
    def __init__(self, payload):
        self.payload = payload


def _envelope_event(envelopes):
    return [_FakeEvent({"tool_result_envelopes": envelopes})]


def _env(summary, command, tool_id):
    return {
        "tool_id": tool_id,
        "command": command,
        "summary": summary,
        "request_arguments": {},
        "evidence_refs": [{"evidence_id": "ev_reg_1"}],
        "artifact_refs": [],
    }


def test_path_words_no_longer_classify_a_channel():
    """A path name never decides a class (review 09 P1/P4): the name-based table
    was deleted after the P4 gate measured zero effect on coverage, so the
    channel waits for the model/structural signal as `unclassified`."""

    assert _observed_path_module("/vulnerabilities/weak_id/") is None
    assert _observed_path_module("/vulnerabilities/weak_session_ids/") is None


def test_channel_keys_are_identity_not_inferred_class():
    """Keys now match a channel against its own verdicts by identity; the class
    it carries comes from its structured `category`."""

    assert _proof_channel_module_key("candidate:module-href-weak_id") == "module-href-weak_id"
    assert _proof_channel_module_key("candidate:module-href-weak-id") == "module-href-weak-id"


def test_platform_probe_specs_carry_no_method_text():
    """F37: the platform specs describe *what to execute*, not how to test a class.

    The three platform templates (weak session / DOM XSS / setup unauth) were a
    class->method table in a second place, and the hint renderer selected them by
    keyword-matching the channel text.  Both are gone: the executor reads
    ``executor``/``url_hint``/``url_source``, and the method itself is retrieved per
    class from the skill/knowledge plane.  A *model-proposed* spec may still carry
    its own ``probe_template`` (that is the model's text, passed through the
    registry); the platform does not author one.
    """

    for key, spec in CLASS_PROBE_SPECS.items():
        assert "probe_template" not in spec, key
        # The structured fields the executor and the findings display need stay.
        for field in ("category", "cwe", "risk_level", "method"):
            assert field in spec, (key, field)


def test_the_guidance_renders_no_class_hint_block():
    import json

    from netsec_control_plane.app import _host_stage_guidance

    class _Store:
        def get_web_assessment(self, _engagement_id):
            return None

        def list_host_runs(self, _engagement_id):
            return []

    class _Event:
        def __init__(self):
            self.event_type = "agent_runtime.tool_call_completed"
            self.payload = {"tool_id": "curl_http_probe", "status": "completed", "summary": "GET http://h/x -> 200"}
            self.run_id = "run-1"

    guidance = _host_stage_guidance(
        "eng-1",
        "run-1",
        "l4_control_validation",
        None,
        [_Event()],
        active_store=_Store(),
    )
    text = json.dumps(guidance, ensure_ascii=False)
    for gone in ("[weak_session]", "[dom_xss]", "[setup_unauth]", "browser_verify", "结构性提示"):
        assert gone not in text, gone


def test_setup_unauth_not_misclassified_as_auth():
    from netsec_control_plane.agent_worker_runner import _proof_channel_module_key
    assert _proof_channel_module_key("setup_unauth") == "setup_unauth"


def test_no_mangled_guidance_question_marks():
    for path in (
        "services/api/netsec_control_plane/app.py",
        "services/api/netsec_control_plane/agent_worker_runner.py",
    ):
        text = open(path, encoding="utf-8-sig").read()
        assert not re.search(r"[?]{6,}", text), path
    app_text = open("services/api/netsec_control_plane/app.py", encoding="utf-8-sig").read()
    # The guidance must point at structured verdicts + evidence, not at a
    # magic marker the system would "auto-confirm" from.
    assert "channel_verdicts" in app_text
    assert "evidence_refs" in app_text
