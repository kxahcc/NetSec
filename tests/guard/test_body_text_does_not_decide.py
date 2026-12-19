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

#: Every remaining site, with the reading that put it here.  ``<path>:<literal>`` -> bucket,
#: where the bucket is one of:
#:
#: ``parse``
#:     the match identifies a format, a field, or a vocabulary the *platform or its tool*
#:     wrote -- a URL scheme, a content type, a CVSS vector, a scanner's own template tag,
#:     the platform's own blocker token.  It concludes nothing about the target.
#:
#:     The two that looked closest to a verdict were checked all the way to their inputs
#:     and are parsing: ``web_surface._web_finding_family`` is fed nuclei's own JSONL
#:     ``template-id`` / ``info.name`` / ``info.tags`` (the scanner declaring its own
#:     template), and ``agent_execution._failure_category_from_status`` is fed the node's
#:     own blocker tokens, with a node-declared ``failure_category`` taking precedence.
#: ``input``
#:     the match selects what to show the model or which bounded probe to seed.  The words
#:     come from data the operator wrote (a lab profile) or from machine ids; the reading
#:     it drives is a choice of *work*, never a verdict, and a wrong pick costs a request
#:     rather than a false conclusion.
#: ``oracle``
#:     benchmark mode, where the operator has declared the platform to be the oracle.
#:
#: A site that decides a conclusion about the target from *target-controlled* text is not
#: in this table: it is fixed.  Two were: the login answer read "captcha" anywhere in the
#: page as an account lockout, and a manual replay read "challenge" as a WAF block.
TRIAGED: dict[str, str] = {
    # the platform's own blocker tokens -> a coarse category for the reading
    "services/control_plane/netsec_agent_framework/agent_execution.py:evidence": "parse",
    "services/control_plane/netsec_agent_framework/agent_execution.py:gate": "parse",
    "services/control_plane/netsec_agent_framework/agent_execution.py:operator": "parse",
    "services/control_plane/netsec_agent_framework/agent_execution.py:runtime": "parse",
    # CVSS is the report's own structured notation, not a conclusion inferred
    # from target-controlled page text.
    "services/control_plane/netsec_control_plane/report_writer_projection.py:CVSS:": "parse",
    # Which host a unit or an asset value stands for: the same "is this a URI" reading the
    # other `://` sites are triaged as, not a conclusion about the target.
    "services/control_plane/netsec_control_plane/agent_framework_asset_resolution.py:://": "parse",
    "services/control_plane/netsec_control_plane/asset_graph_projection.py:://": "parse",
    "services/control_plane/netsec_control_plane/asm_depth.py:://": "parse",
    "services/control_plane/netsec_legacy_v2_runtime/runner_helpers.py:://": "parse",
    # proof-shape vocabulary and the platform's own contract blocker token
    "services/control_plane/netsec_legacy_v2_runtime/runner_helpers.py:callback": "parse",
    "services/control_plane/netsec_legacy_v2_runtime/runner_helpers.py:oob": "parse",
    "services/control_plane/netsec_legacy_v2_runtime/runner_helpers.py:stage1_prioritisation_missing": "parse",
    # the operator's own lab profile: which bounded probe to seed for a named module
    "services/control_plane/netsec_control_plane/benchmark_oracle.py:key": "oracle",
    "services/control_plane/netsec_control_plane/benchmark_oracle.py:method not allowed": "parse",
    "services/control_plane/netsec_control_plane/endpoint_coverage.py:://": "parse",
    # the same reading: deciding whether a string is a URI at all
    "services/control_plane/netsec_control_plane/evidence_replay.py:://": "parse",
    "services/control_plane/netsec_control_plane/intel_obligations.py:://": "parse",
    # the judge's own wording mapped onto the ledger's statuses
    "services/control_plane/netsec_control_plane/judgement_ledger.py:insufficient": "parse",
    "services/control_plane/netsec_control_plane/mcp_probe.py:error": "parse",
    "services/control_plane/netsec_control_plane/obligation_prove.py:://": "parse",
    "services/control_plane/netsec_control_plane/operator_intake.py:://": "parse",
    "services/control_plane/netsec_control_plane/recon_obligations.py:://": "parse",
    "services/control_plane/netsec_control_plane/report_findings.py: observation": "parse",
    "services/control_plane/netsec_control_plane/roe.py:://": "parse",
    "services/control_plane/netsec_control_plane/route_knowledge.py:html": "parse",
    "services/control_plane/netsec_legacy_v2_runtime/runner_tool_mixins.py:unknown agent": "parse",
    # HTML detection selects which parser receives a copy of the response.  The
    # parser extracts endpoints and controls; the literal is not a verdict.
    "services/control_plane/netsec_control_plane/surface_discovery.py:<form": "parse",
    # Cookie names are extracted from the HTTP response header vocabulary; the
    # parser identifies a field and does not decide that the target is safe or
    # vulnerable.
    "services/control_plane/netsec_control_plane/surface_discovery.py:set-cookie:": "parse",
    # ``.git/HEAD`` is a defined repository file format; matching its ref line
    # identifies the artifact format, not a verdict inferred from prose.
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:ref: refs/heads/": "parse",
    # A passwd marker promotes a candidate for Judge review; it does not accept
    # the path-traversal claim on its own.
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:root:x:0:0:": "input",
    # A setup/installer title plus a non-login form is structural parsing used
    # only to create a claim-ready evidence opportunity. It neither selects a
    # vulnerability class verdict nor accepts the disclosure; the independent
    # Judge still decides the claim scope.
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:<form": "input",
    # ``baseline_transport_status`` is a field emitted by the platform's own
    # transaction record. Reading whether that field is present is contract
    # parsing, not a conclusion drawn from target-controlled prose.
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:baseline_transport_status": "parse",
    # These are the platform's own claim-contract blocker tokens. The match
    # chooses a repair instruction; it does not infer a target verdict.
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:submit_claims requires at least one clai": "parse",
    "services/control_plane/netsec_legacy_v2_runtime/host_target_loop.py:submit_claims_requires_non_empty_claim_s": "parse",
    # ``source -> landed artifact`` is a platform-owned endpoint identity
    # format. Splitting it parses the binding; it concludes nothing about the
    # target from body prose.
    "services/control_plane/netsec_agent_framework/domain_ledger.py: -> ": "parse",
    "services/control_plane/netsec_control_plane/web_traffic.py:://": "parse",
    "services/control_plane/netsec_control_plane/web_traffic.py:{payload}": "parse",
    "services/knowledge/netsec_knowledge_service/refresh.py:html": "parse",
    "services/web_intel/netsec_web_intel_agent/browser_verify.py:playwright": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:://": "parse",
    # a scanner's own template id/title/tags -> the family the scanner declared
    "services/web_intel/netsec_web_intel_agent/web_surface.py:cors": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:dangling": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:header": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:json": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:misconfig": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:missing": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:open-redirect": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:redirect": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:security": "parse",
    "services/web_intel/netsec_web_intel_agent/web_surface.py:takeover": "parse",
    # Dependency-lock format markers select a structural parser (TOML, JSON or
    # Yarn metadata). They never decide a vulnerability or target outcome.
    "agent/tools/dependency_lock_pack.py:[[package]]": "parse",
    "agent/tools/dependency_lock_pack.py:[metadata]": "parse",
    "agent/tools/dependency_lock_pack.py:__metadata:": "parse",
    "agent/tools/dependency_lock_pack.py:lock-version": "parse",
    "agent/tools/dependency_lock_pack.py:lockfileVersion": "parse",
    "agent/tools/dependency_lock_pack.py:requires-python": "parse",
    "agent/tools/dependency_lock_pack.py:resolution-markers": "parse",
}
_BUCKETS = frozenset({"parse", "input", "oracle"})
_FROM_TESTS = "tests/guard/test_body_text_does_not_decide.py"


def _sites(root: Path = REPO_ROOT) -> set[str]:
    found: set[str] = set()
    scan_paths = [
        *(root / "services").rglob("*.py"),
        *(p for pkg in ("kernel", "harness", "runtime", "providers", "tools", "verification") for p in (root / "agent" / pkg).rglob("*.py")),
        *(root / "tests" / "fixtures" / "netsec_legacy_v2_runtime").rglob("*.py"),
    ]
    for path in scan_paths:
        if SKIP_PARTS.intersection(path.parts):
            continue
        relative = path.relative_to(root).as_posix()
        if relative.startswith("tests/fixtures/netsec_legacy_v2_runtime/"):
            relative = "services/control_plane/netsec_legacy_v2_runtime/" + relative.removeprefix(
                "tests/fixtures/netsec_legacy_v2_runtime/"
            )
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
    added = sorted(_sites() - set(TRIAGED))
    assert added == [], (
        "these sites match a literal against a body-ish value and are not triaged; say "
        "which of parse / input / oracle each one is, and if it decides a conclusion about "
        "the target from text the target controls, let the model make that call instead: "
        + ", ".join(added)
    )


def test_the_list_has_not_drifted_into_a_stale_superset() -> None:
    """A site that has been fixed or deleted should leave the list with it."""

    missing = sorted(set(TRIAGED) - _sites())
    assert missing == [], (
        "these known sites no longer exist -- remove them from the list so it keeps "
        "meaning something: " + ", ".join(missing)
    )


def test_every_entry_says_which_kind_of_match_it_is() -> None:
    unknown = sorted(bucket for bucket in set(TRIAGED.values()) if bucket not in _BUCKETS)
    assert unknown == [], (
        "a triage bucket has to be one of " + ", ".join(sorted(_BUCKETS)) + "; found: " + ", ".join(unknown)
    )


def test_the_guard_is_not_vacuous(tmp_path: Path) -> None:
    planted = tmp_path / "services" / "control_plane" / "planted.py"
    planted.parent.mkdir(parents=True)
    planted.write_text('def f(page_text):\n    return "captcha" in page_text.lower()\n', encoding="utf-8")

    assert _sites(tmp_path) == {"services/control_plane/planted.py:captcha"}
