"""A literal found in a response body must not, on its own, be a conclusion.

This is the failure the platform keeps re-learning: a word seen in a page becomes a
verdict the platform acts on.  The worst instance so far read the bare word ``captcha``
anywhere in a login answer as "this account is locked" -- and a target whose own
post-login navigation links a page about CAPTCHAs therefore had its *successful* login
reported as a lockout, with the session cookie it had just obtained thrown away.  The
same shape appears in report wording, in fixture selection, and in tool advice.

The class is not mechanically wrong every time: reading a scanner's own template tags, or
deciding whether a content-type is JSON, is parsing rather than concluding.  So this guard
does not delete anything.  It makes the set **visible and closed**: every site where a
literal is matched against a body-ish value is listed below, and a new one fails the
check until somebody writes down which of the two it is --

* *parsing*: the match identifies a format, a field or a scanner's own vocabulary; or
* *input to the model*: the match selects what to show, and the conclusion stays the
  model's; or
* *a verdict*: the match decides a conclusion the platform then acts on -- fix it.

The list may only shrink.  Adding an entry means adding one more place where the platform
speaks for the model.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SKIP_PARTS = frozenset({"node_modules", "dist", ".venv", "__pycache__"})

_MATCH = re.compile(
    r"""(?P<quote>["'])(?P<literal>[^"'\n]{3,60})(?P=quote)\s+in\s+"""
    r"""(?P<target>[A-Za-z_][A-Za-z0-9_.\[\]()]*(?:\.lower\(\))?)"""
)
_BODYISH = re.compile(r"body|html|haystack|text|content|page|response|payload", re.I)

#: Every site that exists today, as ``<path relative to the repo>:<line-ish fingerprint>``.
#: Each one still has to be triaged into parsing / input / verdict; until then it is
#: recorded here so that a *new* one cannot be added silently.
KNOWN: frozenset[str] = frozenset(
    {
        "services/agent-framework/netsec_agent_framework/agent_execution.py:evidence",
        "services/agent-framework/netsec_agent_framework/agent_execution.py:gate",
        "services/agent-framework/netsec_agent_framework/agent_execution.py:operator",
        "services/agent-framework/netsec_agent_framework/agent_execution.py:runtime",
        "services/api/netsec_control_plane/app.py:://",
        "services/api/netsec_control_plane/app.py:callback",
        "services/api/netsec_control_plane/app.py:command",
        "services/api/netsec_control_plane/app.py:control",
        "services/api/netsec_control_plane/app.py:impact",
        "services/api/netsec_control_plane/app.py:prepare_host_runs",
        "services/api/netsec_control_plane/app.py:readback",
        "services/api/netsec_control_plane/app.py:session",
        "services/api/netsec_control_plane/app_helpers.py:://",
        "services/api/netsec_control_plane/app_helpers.py:dom",
        "services/api/netsec_control_plane/app_helpers.py:install",
        "services/api/netsec_control_plane/app_helpers.py:session",
        "services/api/netsec_control_plane/app_helpers.py:setup",
        "services/api/netsec_control_plane/app_helpers.py:weak",
        "services/api/netsec_control_plane/app_helpers.py:xss",
        "services/api/netsec_control_plane/benchmark_oracle.py:key",
        "services/api/netsec_control_plane/benchmark_oracle.py:method not allowed",
        "services/api/netsec_control_plane/endpoint_coverage.py:://",
        "services/api/netsec_control_plane/intel_obligations.py:://",
        "services/api/netsec_control_plane/judgement_ledger.py:insufficient",
        "services/api/netsec_control_plane/mcp_probe.py:error",
        "services/api/netsec_control_plane/obligation_prove.py:://",
        "services/api/netsec_control_plane/operator_intake.py:://",
        "services/api/netsec_control_plane/recon_obligations.py:://",
        "services/api/netsec_control_plane/reporting.py: observation",
        "services/api/netsec_control_plane/reporting.py:AV:",
        "services/api/netsec_control_plane/roe.py:://",
        "services/api/netsec_control_plane/route_engagements_web_traffic.py:challenge",
        "services/api/netsec_control_plane/route_knowledge.py:html",
        "services/api/netsec_control_plane/runner_tool_mixins.py:unknown agent",
        "services/api/netsec_control_plane/web_traffic.py:://",
        "services/api/netsec_control_plane/web_traffic.py:{payload}",
        "services/knowledge-service/netsec_knowledge_service/refresh.py:html",
        "services/web-intel-agent/netsec_web_intel_agent/browser_verify.py:playwright",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:://",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:cors",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:dangling",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:header",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:json",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:misconfig",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:missing",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:open-redirect",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:redirect",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:security",
        "services/web-intel-agent/netsec_web_intel_agent/web_surface.py:takeover",
    }
)
_FROM_TESTS = "tests/guard/test_body_text_does_not_decide.py"


def _sites(root: Path = REPO_ROOT) -> set[str]:
    found: set[str] = set()
    for path in (root / "services").rglob("*.py"):
        if SKIP_PARTS.intersection(path.parts):
            continue
        relative = path.relative_to(root).as_posix()
        if relative == _FROM_TESTS:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for line in lines:
            if line.lstrip().startswith("#"):
                continue
            for match in _MATCH.finditer(line):
                if not _BODYISH.search(match.group("target")):
                    continue
                found.add(f"{relative}:{match.group('literal')[:40]}")
    return found


def test_no_new_place_makes_a_body_word_a_conclusion() -> None:
    added = sorted(_sites() - KNOWN)
    assert added == [], (
        "these sites match a literal against a body-ish value and are not on the known "
        "list; say which of parsing / input-to-the-model / verdict each one is, and if it "
        "is a verdict, let the model make the call instead: "
        + ", ".join(added)
    )


def test_the_list_has_not_drifted_into_a_stale_superset() -> None:
    """A site that has been fixed or deleted should leave the list with it."""

    missing = sorted(KNOWN - _sites())
    assert missing == [], (
        "these known sites no longer exist -- remove them from the list so it keeps "
        "meaning something: " + ", ".join(missing)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "api" / "planted.py"
    planted.parent.mkdir(parents=True)
    planted.write_text('def f(page_text):\n    return "captcha" in page_text.lower()\n', encoding="utf-8")

    assert _sites(tmp_path) == {"services/api/planted.py:captcha"}
