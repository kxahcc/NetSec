# -*- coding: utf-8 -*-
"""Regression tests for the three bounded capability probes.

weak_session / dom_xss / setup_unauth must be discoverable as channels and
render probe guidance.  The three probes are the only checks the control plane
runs itself, and each decides its verdict from protocol behaviour; nothing here
may depend on a target's own wording.
"""
import re

from netsec_control_plane.agent_worker_runner import _proof_channel_module_key
from netsec_control_plane.app_helpers import _observed_path_module, _probe_class_hints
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


def test_probe_class_hints_render_from_channels():
    hints = _probe_class_hints([
            {"title": "/vulnerabilities/weak_id/", "url": "http://x/weak_id/"},
            {"title": "/app/dom-xss/", "url": "http://x/dom-xss/"},
            {"title": "setup", "url": "http://x/setup.php"},
        ])
    # Hints render the *verification template* per class; the marker names are
    # no longer part of the model-facing contract (evidence decides, not a
    # marker), so the assertion is about the classes being present.
    assert "weak_session" in hints
    assert "dom_xss" in hints
    assert "setup_unauth" in hints


def test_probe_templates_ask_for_evidence_not_markers():
    """The probes describe how to verify; the verdict comes from evidence."""

    for key, spec in CLASS_PROBE_SPECS.items():
        template = str(spec.get("probe_template") or "")
        assert "channel_verdicts" in template or "evidence_refs" in template, key
        assert "VERDICT" not in template, key


def test_dom_probe_template_requires_authenticated_session():
    template = CLASS_PROBE_SPECS["dom_xss"]["probe_template"]
    assert "cookie" in template.lower() or "session" in template.lower()
    assert "browser_verify" in template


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
