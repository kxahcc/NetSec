"""The Host lane must be told the obligations it owes, in the ledger's own terms.

Measured on the fourth acceptance run (2026-09-21): the engagement's ledger held 232
obligations (33 sqli, 30 command-injection, ...) and 155 were left pending, while the word
"obligation" appeared nowhere in the Host node envelope.  The lane worked from the channels
the handoff carried plus whatever work orders the model invented, so the denominator and the
to-do list were different objects.
"""

from __future__ import annotations

from netsec_control_plane.app import _host_stage_obligations_for_target
from netsec_agent_framework.agent_execution import _host_node_task_prompt


class _Key:
    def __init__(self, unit: str, claim_class: str) -> None:
        self.unit_id = unit
        self.claim_class = claim_class


class _Record:
    def __init__(self, unit: str, claim_class: str) -> None:
        self.key = _Key(unit, claim_class)


class _Ledger:
    def __init__(self, records: list[_Record]) -> None:
        self._records = records

    def open_records(self):
        return tuple(self._records)


class _Store:
    def list_recent_events(self, engagement_id: str, *, limit: int):
        return ()


def test_the_prompt_names_the_obligations(monkeypatch) -> None:
    class _State:
        target = "http://127.0.0.1:9100"
        risk_mode = "open_mode"
        autonomy_mode = "lab_expansive"
        attack_channels: tuple = ()

    import netsec_control_plane.app as app_module

    monkeypatch.setattr(
        app_module,
        "_host_stage_obligations_for_target",
        lambda **kwargs: (("http://127.0.0.1:9100/vulnerabilities/sqli", "sqli"),),
        raising=False,
    )
    prompt = _host_node_task_prompt(
        node_id="l3_safe_validation",
        state=_State(),
        obligations=(("http://127.0.0.1:9100/vulnerabilities/sqli", "sqli"),),
    )

    assert "Obligations this lane owes" in prompt
    assert "http://127.0.0.1:9100/vulnerabilities/sqli|sqli" in prompt


def test_a_lane_with_no_obligations_says_so(monkeypatch) -> None:
    class _State:
        target = "http://127.0.0.1:9100"
        risk_mode = "open_mode"
        autonomy_mode = "lab_expansive"
        attack_channels: tuple = ()

    prompt = _host_node_task_prompt(node_id="l3_safe_validation", state=_State())

    assert "Obligations this lane owes (unit|class): none recorded for this target" in prompt


def test_the_prompt_uses_the_exact_channel_id_not_a_composite_label() -> None:
    class _State:
        target = "http://127.0.0.1:9100"
        risk_mode = "manual_review"
        autonomy_mode = "balanced_verification"
        attack_channels = (
            {
                "channel_id": "obligation:web:login",
                "finding_id": "finding-login",
                "category": "login-interface",
                "channel_type": "login_form",
                "method": "GET",
                "url": "http://127.0.0.1:9100/login.php",
                "param": "",
            },
        )

    prompt = _host_node_task_prompt(node_id="l3_safe_validation", state=_State())

    assert "channel_id=obligation:web:login" in prompt
    assert "finding-login|login-interface" not in prompt


def test_only_the_targets_open_obligations_are_listed(monkeypatch) -> None:
    import netsec_control_plane.obligation_runtime as runtime_module

    ledger = _Ledger(
        [
            _Record("http://127.0.0.1:9100/vulnerabilities/sqli", "sqli"),
            _Record("http://127.0.0.1:9100/vulnerabilities/exec", "command_injection"),
            _Record("http://127.0.0.1:9999/other", "sqli"),
        ]
    )
    monkeypatch.setattr(
        runtime_module, "obligation_ledger_from_events", lambda events: ledger
    )

    pairs = _host_stage_obligations_for_target(
        engagement_id="eng-x",
        target="http://127.0.0.1:9100/",
        active_store=_Store(),
    )

    assert pairs == (
        ("http://127.0.0.1:9100/vulnerabilities/sqli", "sqli"),
        ("http://127.0.0.1:9100/vulnerabilities/exec", "command_injection"),
    ), "the lane is working another target's obligations"


def test_the_run_agent_envelope_really_passes_them() -> None:
    """Wiring pin: the filter is useless if the envelope call site does not use it."""

    import inspect

    import netsec_control_plane.app as app_module

    source = inspect.getsource(app_module._runtime_task_agent_execution_envelope)
    assert "obligations=_host_stage_obligations_for_target(" in source
