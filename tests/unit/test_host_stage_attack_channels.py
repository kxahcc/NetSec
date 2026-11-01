from __future__ import annotations

import io
import json
import re
import sys
import tokenize
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
for sub in ("packages/contracts", "services/agent-framework", "services/web-intel-agent", "services/skill-service", "services/knowledge-service", "services/api"):
    sys.path.insert(0, str(ROOT / sub))

from netsec_control_plane import app_helpers  # noqa: E402
from netsec_control_plane.app_helpers import (  # noqa: E402
    _filter_host_stage_refs_to_objective_channels,
    _host_stage_filter_poc_strategy_refs_for_channels,
    _host_stage_attack_channels,
    _host_stage_hypothesis_refs,
    _observed_path_module,
)
from netsec_v2_contracts import CandidateFinding, Hypothesis  # noqa: E402


def _host_run(lab_profile_ref: str = "") -> SimpleNamespace:
    return SimpleNamespace(
        engagement_id="eng-modules",
        run_id="run-modules",
        handoff=SimpleNamespace(
            hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=lab_profile_ref),
        ),
    )


def _store(observed_paths: tuple[str, ...]) -> SimpleNamespace:
    return SimpleNamespace(
        get_web_assessment=lambda eid: SimpleNamespace(
            web_surface=SimpleNamespace(observed_paths=observed_paths),
        ),
    )


def _asm_hypothesis(
    *,
    hypothesis_id: str = "asm-hyp-candidate-1",
    source_finding_id: str = "candidate-1",
    target_binding: str = "http://target.test/search?q=1",
    claim_code: str = "sqli",
) -> Hypothesis:
    return Hypothesis(
        hypothesis_id=hypothesis_id,
        origin="asm",
        target_binding=target_binding,
        claim="the search parameter is injectable",
        claim_code=claim_code,
        claim_detail="search parameter",
        evidence_criteria=("a bounded request pair returns a database-specific difference",),
        falsification_criteria=("the bounded request pair returns identical responses",),
        suggested_probes=("sqlmap_safe_probe",),
        tools=("sqlmap_safe_probe",),
        evidence_level="l3_fingerprinted",
        evidence_level_cap="l4_hypothesis",
        provenance={"source_finding_id": source_finding_id},
    )


def _channels(host_run, store) -> list[dict]:
    return list(_host_stage_attack_channels(host_run, (), store=store))


def _channels_with_candidates(host_run, store) -> list[dict]:
    return list(
        _host_stage_attack_channels(
            host_run,
            (),
            store=store,
            include_classification_candidates=True,
        )
    )


def _channels_with_events(host_run, store, events) -> list[dict]:
    return list(
        _host_stage_attack_channels(
            host_run,
            events,
            store=store,
            include_classification_candidates=True,
        )
    )


def test_explicit_objective_filters_executable_channels() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-objective",
        run_id="run-objective",
        handoff=SimpleNamespace(
            hypotheses=(
                CandidateFinding(
                    finding_id="candidate-auth",
                    title="Login form",
                    category="auth",
                    channel_type="form",
                    url="http://target.test/login.php",
                    param="username",
                    method="POST",
                ),
                CandidateFinding(
                    finding_id="candidate-sqli",
                    title="Search parameter",
                    category="sqli",
                    channel_type="query_param",
                    url="http://target.test/search",
                    param="q",
                    method="GET",
                ),
                CandidateFinding(
                    finding_id="candidate-xss",
                    title="Comment field",
                    category="xss",
                    channel_type="form",
                    url="http://target.test/comment",
                    param="body",
                    method="POST",
                ),
            ),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="",
                objectives=(
                    "Prove SQL injection on the target. Authentication is a prerequisite. "
                    "Do not test XSS or other unrelated classes."
                ),
            ),
        ),
    )

    channels = _channels(host_run, _store(()))

    assert {channel["category"] for channel in channels} == {"auth", "sqli"}
    assert all(channel["category"] != "xss" for channel in channels)


def test_explicit_objective_filters_later_unclassified_surface_and_work_orders() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-objective-surface",
        run_id="run-objective-surface",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="",
                objectives=(
                    "Prove SQL injection. Authentication is a prerequisite. "
                    "Do not test XSS, CSRF, file upload, or other unrelated classes."
                ),
            ),
        ),
    )

    store = _store(
        ("/admin/", "/vulnerabilities/xss_r/", "/vulnerabilities/exec/")
    )
    channels = _channels(
        host_run,
        store,
    )

    assert channels == []
    with_candidates = list(
        _host_stage_attack_channels(
            host_run,
            (),
            store=store,
            include_classification_candidates=True,
        )
    )
    assert with_candidates
    assert {channel["category"] for channel in with_candidates} == {
        "unclassified"
    }


def test_historical_out_of_scope_refs_are_removed_from_the_host_state() -> None:
    channels = (
        {
            "channel_id": "obligation:sqli",
            "finding_id": "work_order:sqli",
            "hypothesis_id": "hypothesis:sqli",
            "category": "sqli",
        },
    )

    work_orders, hypotheses = _filter_host_stage_refs_to_objective_channels(
        ("work_order:sqli", "work_order:xss"),
        ("hypothesis:sqli", "hypothesis:xss"),
        channels,
    )

    assert work_orders == ("work_order:sqli",)
    assert hypotheses == ("hypothesis:sqli",)


def test_historical_poc_strategies_are_filtered_by_structured_lane_ownership() -> None:
    channels = (
        {
            "channel_id": "obligation:auth",
            "finding_id": "candidate:auth",
            "category": "auth",
            "proof_lane_id": "web.auth",
        },
        {
            "channel_id": "obligation:sqli",
            "finding_id": "candidate:sqli",
            "category": "sqli",
            "proof_lane_id": "web.sqli",
        },
    )
    event = SimpleNamespace(
        run_id="run-poc-filter",
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "llm_message": {
                "content": json.dumps(
                    {
                        "poc_strategies": [
                            {
                                "id": "poc_strategy:auth",
                                "proof_lane_id": "web.auth",
                                "channel_refs": ["obligation:auth"],
                            },
                            {
                                "id": "poc_strategy:sqli",
                                "proof_lane_id": "web.sqli",
                                "channel_refs": ["obligation:sqli"],
                            },
                            {
                                "id": "poc_strategy:xss",
                                "proof_lane_id": "web.xss",
                                "channel_refs": ["obligation:xss"],
                            },
                            {
                                "id": "poc_strategy:csrf",
                                "proof_lane_id": "web.csrf",
                                "channel_refs": ["obligation:csrf"],
                            },
                        ]
                    }
                )
            }
        },
    )

    filtered = _host_stage_filter_poc_strategy_refs_for_channels(
        (
            "poc_strategy:auth",
            "poc_strategy:sqli",
            "poc_strategy:xss",
            "poc_strategy:csrf",
        ),
        events=(event,),
        run_id="run-poc-filter",
        channels=channels,
    )

    assert filtered == ("poc_strategy:auth", "poc_strategy:sqli")


def test_unowned_legacy_poc_strategy_refs_do_not_remain_active() -> None:
    channels = (
        {
            "channel_id": "obligation:sqli",
            "finding_id": "candidate:sqli",
            "category": "sqli",
            "proof_lane_id": "web.sqli",
        },
    )

    filtered = _host_stage_filter_poc_strategy_refs_for_channels(
        ("poc_strategy:legacy-xss", "poc_strategy:legacy-sqli"),
        events=(),
        run_id="run-legacy-poc",
        channels=channels,
    )

    assert filtered == ()


def test_l3_candidate_becomes_a_proof_channel_from_structured_facts() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-structured-candidate",
        run_id="run-structured-candidate",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            target=SimpleNamespace(url="http://target.test/login.php"),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="",
                objectives="Prove SQL injection. Authentication is a prerequisite.",
            ),
        ),
    )
    event = SimpleNamespace(
        run_id=host_run.run_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "metadata": {
                "l3_candidate_refs": ["candidate:sqli-id"],
                "declared_claim_objects": [
                    {
                        "id": "candidate:sqli-id",
                        "class": "sqli",
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "parameter": "id",
                        "evidence_refs": ["ev_tool_sqli"],
                        "reason": "single quote changes the database response",
                    }
                ],
            }
        },
    )

    channels = _channels_with_events(
        host_run,
        _store(()),
        (event,),
    )

    assert len(channels) == 1
    channel = channels[0]
    assert channel["finding_id"] == "candidate:sqli-id"
    assert channel["category"] == "sqli"
    assert channel["url"] == "http://target.test/item"
    assert channel["param"] == "id"
    assert channel["method"] == "GET"
    assert channel["evidence_refs"] == ["ev_tool_sqli"]
    assert channel["source"] == "l3_candidate"


def test_l3_candidate_evidence_merges_into_its_governed_work_order() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-candidate-merge",
        run_id="run-candidate-merge",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            target=SimpleNamespace(url="http://target.test/login.php"),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="",
                objectives="Prove SQL injection.",
            ),
        ),
    )
    event = SimpleNamespace(
        run_id=host_run.run_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "metadata": {
                "l3_candidate_refs": ["candidate:sqli-id"],
                "declared_claim_objects": [
                    {
                        "id": "candidate:sqli-id",
                        "class": "sqli",
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "parameter": "id",
                        "evidence_ref": "ev_l3_proof",
                    }
                ],
                "agent_work_orders": [
                    {
                        "id": "obligation:sqli-id",
                        "channel_url": "http://target.test/item",
                        "method": "GET",
                        "param": "id",
                        "category": "sqli",
                        "observation_refs": ["ev_surface"],
                    }
                ],
            }
        },
    )

    channels = _channels_with_events(host_run, _store(()), (event,))

    assert len(channels) == 1
    channel = channels[0]
    assert channel["source"] == "l2_work_order"
    assert channel["l3_candidate_ref"] == "candidate:sqli-id"
    assert channel["evidence_refs"] == ["ev_surface", "ev_l3_proof"]


def test_refuted_l3_candidate_does_not_reopen_as_an_active_proof_channel() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-refuted-candidate",
        run_id="run-refuted-candidate",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            target=SimpleNamespace(url="http://target.test/"),
            scope_snapshot=SimpleNamespace(
                lab_profile_ref="",
                objectives="Prove SQL injection.",
            ),
        ),
    )
    event = SimpleNamespace(
        run_id=host_run.run_id,
        event_type="agent_runtime.tool_loop_turn_recorded",
        payload={
            "metadata": {
                "l3_candidate_refs": ["candidate:sqli-refuted"],
                "declared_claim_objects": [
                    {
                        "id": "candidate:sqli-refuted",
                        "class": "sqli",
                        "endpoint": "http://target.test/item",
                        "method": "GET",
                        "parameter": "id",
                        "status": "refuted",
                        "evidence_ref": "ev_negative",
                    }
                ],
            }
        },
    )

    channels = _channels_with_events(host_run, _store(()), (event,))

    assert channels == []


def test_a_target_with_its_own_layout_yields_candidates_without_a_lab_profile():
    """Proof of non-dependence, end to end: no lab profile, no conventional index
    path name, no framework vocabulary in play. The candidates come only from the
    links the target itself advertises, read from a real bounded stdout artifact.

    This is the counterpart to the unit-level vocabulary tests: it drives the
    real href extractor and the real index-root detection, so it proves the
    generic path stands on its own rather than merely asserting that a fallback
    branch exists.
    """

    index_url = "http://target.example/app"
    artifact = Path("artifacts") / "pytest-index-href-proof" / "app.stdout.txt"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(
        "<html><body>"
        '<a href="sql-injection/">SQL</a>'
        '<a href="path-traversal/">Traversal</a>'
        '<a href="checkout-reviews/">Reviews</a>'
        "</body></html>",
        encoding="utf-8",
    )
    try:
        events = [
            SimpleNamespace(
                event_type="agent_runtime.tool_result_recorded",
                run_id="run-modules",
                payload={
                    "tool_result_envelopes": [
                        {
                            "command": f"curl -sS -L {index_url}/",
                            "artifact_refs": [{"artifact_uri": str(artifact)}],
                        }
                    ]
                }
            )
        ]
        channels = _channels_with_events(_host_run(lab_profile_ref=""), _store(()), events)
    finally:
        artifact.unlink()
        artifact.parent.rmdir()

    href = {
        ch["finding_id"]: ch
        for ch in channels
        if ch.get("source") == "module_index_href"
    }
    # Every child the index links is a candidate.  Its category is NOT inferred
    # from the name (that layer was deleted: P4 measured zero effect and naming
    # is not evidence), so all three are `unclassified` until the model or a
    # structural signal says otherwise.
    assert href["candidate:module-href-sql-injection"]["category"] == "unclassified"
    assert href["candidate:module-href-path-traversal"]["category"] == "unclassified"
    assert href["candidate:module-href-checkout-reviews"]["category"] == "unclassified"


def test_path_names_no_longer_classify_anything():
    """The name-based classification layer is deleted (review 09 P1/P4): a path
    word never decides a class, so every name maps to `unclassified` and the
    decision waits for the model or a structural signal."""

    assert _observed_path_module("/shop/sql-injection/") is None
    assert _observed_path_module("/api/xss/") is None


def test_host_stage_hypothesis_refs_include_asm_hypotheses() -> None:
    host_run = SimpleNamespace(
        run_id="run-asm-hypothesis",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(_asm_hypothesis(),),
        ),
    )

    refs = _host_stage_hypothesis_refs(host_run, ())

    assert refs == ("asm-hyp-candidate-1",)


def test_host_stage_attack_channels_carry_the_asm_hypothesis_contract() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-asm-hypothesis",
        run_id="run-asm-hypothesis",
        handoff=SimpleNamespace(
            hypotheses=(
                CandidateFinding(
                    finding_id="candidate-1",
                    title="Search parameter is injectable",
                    category="sqli",
                    channel_type="query_param",
                    url="http://target.test/search?q=1",
                    param="q",
                    method="GET",
                ),
            ),
            asm_hypotheses=(_asm_hypothesis(),),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )

    channels = _host_stage_attack_channels(host_run, (), store=_store(()))

    assert len(channels) == 1
    channel = channels[0]
    assert channel["hypothesis_id"] == "asm-hyp-candidate-1"
    assert channel["category"] == "sqli"
    assert channel["url"] == "http://target.test/search?q=1"
    assert channel["evidence_criteria"] == [
        "a bounded request pair returns a database-specific difference"
    ]
    assert channel["falsification_criteria"] == [
        "the bounded request pair returns identical responses"
    ]
    assert channel["evidence_level"] == "l3_fingerprinted"
    assert channel["evidence_level_cap"] == "l4_hypothesis"
    assert channel["proof_lane_id"] == "web.sqli"
    assert channel["required_evidence_shapes"] == ["other:target-specific-effect"]
    assert "run_bounded_capability_directed_experiment" in channel["proof_steps"]
    assert channel["requires_poc_strategy"] is False
    assert channel["requires_command_primitive"] is False
    assert channel["requires_l4"] is False
    assert channel["requires_l5"] is False


def test_context_hypotheses_do_not_invent_attack_channels() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-context-hypothesis",
        run_id="run-context-hypothesis",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(
                _asm_hypothesis(
                    hypothesis_id="asm-hyp-context",
                    source_finding_id="",
                    target_binding="http://target.test/",
                    claim_code="admin_interface",
                ),
            ),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )

    channels = _host_stage_attack_channels(host_run, (), store=_store(()))

    assert not channels


def test_technology_handoff_stays_context_not_a_proof_channel() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-technology-context",
        run_id="run-technology-context",
        handoff=SimpleNamespace(
            target=SimpleNamespace(url="http://target.test/"),
            hypotheses=(
                CandidateFinding(
                    finding_id="candidate:asm-technology-1",
                    title="Apache version disclosure",
                    category="technology",
                    channel_type="http",
                    url="http://target.test/",
                ),
            ),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )

    channels = _host_stage_attack_channels(host_run, (), store=_store(()))

    assert channels == ()


def test_login_interface_requires_the_model_to_declare_the_auth_class() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-login-channel",
        run_id="run-login-channel",
        handoff=SimpleNamespace(
            target=SimpleNamespace(url="http://target.test/login.php"),
            hypotheses=(
                CandidateFinding(
                    finding_id="candidate:asm-login",
                    title="Login interface discovered",
                    category="login-interface",
                    channel_type="login_form",
                    url="http://target.test/login.php",
                    method="GET",
                ),
            ),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )

    channels = _host_stage_attack_channels(
        host_run,
        (),
        store=_store(()),
        include_classification_candidates=True,
    )

    assert len(channels) == 1
    assert channels[0]["channel_type"] == "login_form"
    assert channels[0]["category"] == "login_interface"
    assert "candidate_tools" not in channels[0]
    assert channels[0]["requires_poc_strategy"] is False


def test_l2_work_orders_preserve_the_shared_hypothesis_contract() -> None:
    host_run = SimpleNamespace(
        engagement_id="eng-l2-hypothesis",
        run_id="run-l2-hypothesis",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )
    events = (
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            run_id="run-l2-hypothesis",
            payload={
                "metadata": {
                    "agent_work_orders": [
                        {
                            "id": "wo-sqli",
                            "category": "sqli",
                            "channel_url": "http://target.test/search?q=1",
                            "method": "GET",
                            "param": "q",
                            "validation_strategy": "request pair",
                            "hypothesis_id": "asm-hyp-sqli",
                            "evidence_level": "l3_fingerprinted",
                            "evidence_level_cap": "l4_hypothesis",
                            "evidence_criteria": ("database-specific response delta",),
                            "falsification_criteria": ("identical request-pair responses",),
                        }
                    ]
                }
            },
        ),
    )

    channels = _host_stage_attack_channels(host_run, events, store=_store(()))

    channel = next(item for item in channels if item["source"] == "l2_work_order")
    assert channel["hypothesis_id"] == "asm-hyp-sqli"
    assert channel["evidence_level"] == "l3_fingerprinted"
    assert channel["evidence_level_cap"] == "l4_hypothesis"
    assert channel["evidence_criteria"] == ["database-specific response delta"]
    assert channel["falsification_criteria"] == ["identical request-pair responses"]


def test_l2_work_order_recovers_input_identity_from_obligation_id() -> None:
    """An L2 order must not lose the input point encoded in its own identity.

    Measured on the P8 targeted run: the order id said
    ``POST /login.php query username sqli``, but the order body carried no
    method/param fields.  The old projection defaulted those to ``GET`` and an
    empty parameter, so the SQLi lane received an endpoint identity instead of
    the input obligation it was supposed to prove.
    """

    order_id = (
        "obligation:web:input:http://127.0.0.1:19100/login.php:"
        "POST:query:username:sqli"
    )
    host_run = SimpleNamespace(
        engagement_id="eng-l2-input-identity",
        run_id="run-l2-input-identity",
        handoff=SimpleNamespace(
            hypotheses=(),
            asm_hypotheses=(),
            scope_snapshot=SimpleNamespace(lab_profile_ref=""),
        ),
    )
    events = (
        SimpleNamespace(
            event_type="agent_runtime.tool_loop_turn_recorded",
            run_id="run-l2-input-identity",
            payload={
                "metadata": {
                    "agent_work_orders": [
                        {
                            "id": order_id,
                            # The referenced auth channel must not override the
                            # sqli obligation carried by the work-order identity.
                            "channel_id": (
                                "obligation:web:input:http://127.0.0.1:19100/login.php:"
                                "POST:query:username:auth"
                            ),
                            "category": "sqli",
                            "channel_url": "http://127.0.0.1:19100/login.php",
                            "channel_type": "form",
                            "validation_strategy": "sqlmap_safe_probe",
                        }
                    ]
                }
            },
        ),
    )

    channels = _host_stage_attack_channels(host_run, events, store=_store(()))

    channel = next(item for item in channels if item["source"] == "l2_work_order")
    assert channel["channel_id"] == order_id
    assert channel["method"] == "POST"
    assert channel["param"] == "username"
    assert channel["location"] == "query"
    assert channel["proof_lane_id"] == "web.sqli"
    assert _observed_path_module("/api/upload/") is None
    assert _observed_path_module("/admin/remote-command/") is None
    assert _observed_path_module("/totally-unknown-thing/") is None


def test_no_module_names_are_fabricated_without_a_lab_profile():
    """A target with no lab profile must not inherit one framework's module
    names: a hardcoded wordlist put DVWA module names on every target that
    happened to expose an index, which is noise on a real engagement and hides
    the coverage gap instead of exposing it."""

    channels = _channels_with_candidates(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/sqli/",)),
    )
    sources = {ch.get("source") for ch in channels}
    assert "observed_surface" in sources
    assert "module_index_enum" not in sources


def test_index_links_are_kept_even_when_the_vocabulary_does_not_know_them(
    monkeypatch,
):
    """A module the target itself links from its index is a real candidate even
    when the vocabulary does not recognise the name. Dropping it is what made
    coverage depend on knowing a framework's module names in advance."""

    monkeypatch.setattr(
        app_helpers,
        "_module_index_href_names",
        lambda index_url, events: ["sqli", "totally-unknown-module"],
    )
    channels = _channels_with_candidates(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/",)),
    )
    href = {
        ch["finding_id"]: ch
        for ch in channels
        if ch.get("source") == "module_index_href"
    }
    assert href["candidate:module-href-sqli"]["category"] == "unclassified"
    assert href["candidate:module-href-totally-unknown-module"]["category"] == "unclassified"


def test_lab_profile_still_seeds_module_names_as_data():
    channels = _channels(
        _host_run(lab_profile_ref="configs/lab-module-profiles.yaml"),
        _store(("http://x/vulnerabilities/",)),
    )
    seeded = {ch["finding_id"] for ch in channels if ch.get("source") == "module_index_enum"}
    assert "candidate:module-index-sqli" in seeded
    assert "candidate:module-index-upload" in seeded
    assert "candidate:module-index-sqli_blind" in seeded


def test_a_module_page_is_not_treated_as_an_index_root():
    """A lab profile may expand an index, not every observed module page."""

    channels = _channels_with_candidates(
        _host_run(lab_profile_ref="configs/lab-module-profiles.yaml"),
        _store(("http://x/vulnerabilities/csrf/",)),
    )
    urls = [str(ch.get("url") or "") for ch in channels]

    assert "http://x/vulnerabilities/csrf/" in urls
    assert not any(
        url.startswith("http://x/vulnerabilities/csrf/") and url != "http://x/vulnerabilities/csrf/"
        for url in urls
    )


def test_without_a_profile_the_system_starts_empty_handed():
    """G2: no ``lab_profile_ref`` means no module picture and no seeded names.

    The profile is a per-engagement *optional* input (design L7): when an
    engagement does not select one, the module-index lane must contribute
    nothing -- otherwise the system would carry a target's module list by
    default, which is the lab-shaped behaviour the de-lab effort removes.
    """

    channels = _channels(
        _host_run(lab_profile_ref=""),
        _store(("http://x/vulnerabilities/",)),
    )
    seeded = [ch for ch in channels if ch.get("source") == "module_index_enum"]
    assert seeded == [], f"no profile must seed nothing, got {seeded}"

    from netsec_control_plane.app_helpers import _load_module_index_profile

    assert _load_module_index_profile("") == {}
    assert _load_module_index_profile("   ") == {}


def test_control_plane_source_has_no_framework_module_names():
    """Guard the D1 generalisation: lab-framework module names belong in
    per-project data (configs/lab-module-profiles.yaml), never in the code."""

    def _code_and_literals(path: Path) -> str:
        """Source with ``#`` comments stripped.

        String literals are kept on purpose: a framework module name hiding in a
        literal is exactly the defect being guarded against, whereas a comment
        may name a lab path as an example without reintroducing the coupling.
        """

        text = path.read_text(encoding="utf-8-sig")
        keep: list[str] = []
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                continue
            keep.append(token.string)
        return "\n".join(keep)

    source = _code_and_literals(ROOT / "services/api/netsec_control_plane/app_helpers.py")
    for name in (
        "commandi",
        "sqli_blind",
        "xss_r",
        "xss_s",
        "xss_d",
        "weak_id",
        "weak_session_ids",
    ):
        # Match the name as a whole string literal: "xss_d" inside "xss_dom"
        # is an internal canonical hint, not a reintroduced framework alias.
        assert not re.search(rf'"{name}"|\'{name}\'', source), name
    assert "_DEFAULT_MODULE_INDEX_WORDLIST" not in source
