"""Re-describing a candidate must enrich one claim, not add another (A5).

The r11 acceptance run committed 61 candidate findings that were really 37
claims: 13 identities appeared more than once and produced 24 extra rows (+39%),
because the merge keyed on the ``finding_id`` the producer mints *per
assessment*.  Every downstream count -- coverage, risk summary, report rows --
inherited that inflation.

The merge now keys on claim identity (target + input + class, the same tuple the
judgement ledger keys on), keeps the already-committed row and its id, and folds
the new row's evidence into it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "api"))

from netsec_control_plane.app_helpers import (  # noqa: E402
    _candidate_claim_identity,
    _host_stage_attack_channels,
    _merge_candidate_findings,
)
from netsec_v2_contracts import (  # noqa: E402
    CandidateFinding,
    EvidenceReference,
    EvidenceStage,
    EvidenceType,
    TargetBinding,
    WebSurface,
)


def _evidence(evidence_id: str) -> EvidenceReference:
    return EvidenceReference(
        evidence_id=evidence_id,
        stage=EvidenceStage.HOST_PENTEST,
        target_binding=TargetBinding(url="http://target.test/module/?id=1"),
        artifact_uri=f"artifacts/runs/{evidence_id}.txt",
        evidence_type=EvidenceType.RAW_OUTPUT,
    )


def _finding(
    finding_id: str,
    *,
    url: str = "http://target.test/module/?id=1",
    param: str = "id",
    category: str = "sqli",
    evidence_refs: tuple[EvidenceReference, ...] = (),
    title: str = "candidate",
) -> CandidateFinding:
    return CandidateFinding(
        finding_id=finding_id,
        title=title,
        category=category,
        channel_type="query_param",
        url=url,
        param=param,
        method="GET",
        evidence_refs=evidence_refs,
    )


def test_the_same_claim_restated_keeps_one_row_and_its_id() -> None:
    merged = _merge_candidate_findings(
        (_finding("candidate:asm-sqli-aaaa", evidence_refs=(_evidence("ev_1"),)),),
        (
            _finding("candidate:asm-sqli-bbbb", evidence_refs=(_evidence("ev_2"),)),
            _finding("candidate:asm-sqli-cccc"),
        ),
    )
    assert len(merged) == 1
    assert merged[0].finding_id == "candidate:asm-sqli-aaaa"
    assert {ref.evidence_id for ref in merged[0].evidence_refs} == {"ev_1", "ev_2"}


def test_distinct_claims_are_not_collapsed() -> None:
    merged = _merge_candidate_findings(
        (_finding("candidate:1"),),
        (
            _finding("candidate:2", param="name"),
            _finding("candidate:3", category="xss"),
            _finding("candidate:4", url="http://target.test/other/?id=1"),
        ),
    )
    assert len(merged) == 4


def test_login_surface_and_auth_claim_merge_into_one_obligation() -> None:
    url = "http://target.test/login"
    merged = _merge_candidate_findings(
        (),
        (
            _finding("finding_httpx_login", url=url, param="", category="login-interface"),
            _finding("candidate:asm-auth", url=url, param="", category="auth"),
        ),
    )
    assert len(merged) == 1


def test_bare_host_and_full_url_for_the_same_endpoint_merge() -> None:
    merged = _merge_candidate_findings(
        (),
        (
            _finding(
                "finding_bare_host",
                url="127.0.0.1:9100",
                param="",
                category="exposed-config",
            ),
            _finding(
                "finding_full_url",
                url="http://127.0.0.1:9100/",
                param="",
                category="exposed-config",
            ),
        ),
    )
    assert len(merged) == 1


def test_observed_root_does_not_duplicate_the_target_boundary() -> None:
    from types import SimpleNamespace

    host_run = SimpleNamespace(
        engagement_id="eng-root",
        run_id="host-root",
        handoff=SimpleNamespace(
            target=SimpleNamespace(url="http://127.0.0.1:9100/"),
            hypotheses=(
                CandidateFinding(
                    finding_id="root-exposure",
                    title="Root exposure",
                    category="exposed-config",
                    url="http://127.0.0.1:9100/",
                ),
                CandidateFinding(
                    finding_id="login-exposure",
                    title="Login surface",
                    category="login-interface",
                    url="http://127.0.0.1:9100/login.php",
                ),
            ),
            scope_snapshot=None,
        ),
    )
    store = SimpleNamespace(
        get_web_assessment=lambda engagement_id: SimpleNamespace(
            web_surface=WebSurface(observed_paths=("/", "/login.php", "/admin/"))
        )
    )

    channels = _host_stage_attack_channels(
        host_run,
        (),
        store=store,
        include_classification_candidates=True,
    )

    assert [channel["url"] for channel in channels if channel["url"] in {"/", "http://127.0.0.1:9100/"}] == [
        "http://127.0.0.1:9100/"
    ]
    assert [channel["url"] for channel in channels if "login.php" in channel["url"]] == [
        "http://127.0.0.1:9100/login.php"
    ]
    assert any(channel["url"] == "http://127.0.0.1:9100/admin/" for channel in channels)


def test_identity_ignores_the_generated_id_and_trailing_slash() -> None:
    assert _candidate_claim_identity(_finding("candidate:one")) == _candidate_claim_identity(
        _finding("candidate:two")
    )
    assert _candidate_claim_identity(
        _finding("candidate:one", url="http://target.test/module/")
    ) == _candidate_claim_identity(
        _finding("candidate:two", url="http://target.test/module")
    )


def test_a_row_without_a_target_falls_back_to_its_own_id() -> None:
    row = _finding("candidate:tech-1", url="", param="", category="technology")
    assert _candidate_claim_identity(row) == "candidate:tech-1"
    merged = _merge_candidate_findings((), (row, _finding("candidate:tech-2", url="", param="", category="technology")))
    assert len(merged) == 2, "two id-less observations stay two rows"


def test_a_worker_assessment_records_input_points() -> None:
    """A6/A7 wiring: the production commit path must feed the coverage read model.

    ``build_input_coverage`` / ``build_class_coverage`` / ``applicability`` all
    read ``input_points`` from the ``web_surface.assessed`` payload, and only the
    deterministic probe path wrote them -- so the worker path (the one every real
    run takes) recorded none and coverage read 0.
    """

    from netsec_control_plane.app_helpers import (
        _input_points_from_web_surface,
        _serialized_input_points,
    )
    from netsec_v2_contracts import WebSurface

    surface = WebSurface(
        urls=("http://target.test/search?q=test&page=1",),
        api_endpoints=("http://target.test/api/items?id=7",),
        upload_endpoints=("http://target.test/upload",),
    )

    points = _input_points_from_web_surface(surface)
    rows = _serialized_input_points(points)

    assert rows, "a worker surface with parameters must yield input points"
    names = {(row["endpoint"], row["location"], row["name"]) for row in rows}
    assert any(name == "q" or name == "page" for _endpoint, _location, name in names)
    assert all(row["endpoint"].startswith("http://target.test") for row in rows)
    # Every row carries where it came from, so coverage stays auditable.
    assert all(row["source_ref"] for row in rows)


def test_a_declared_candidate_parameter_is_an_input_point() -> None:
    """The model naming ``url`` + ``param`` is a declaration, not a guess.

    A worker report has no HTML, so query strings/object ids alone are usually
    empty (measured: r11's recorded surface yields 0 input points).  The
    candidate findings themselves say where a value can be supplied.
    """

    from netsec_control_plane.app_helpers import (
        _input_points_from_candidates,
        _merge_input_points,
        _serialized_input_points,
    )

    get_row = _finding("candidate:sqli-1", param="id", category="sqli")
    post_row = _finding(
        "candidate:xss-1",
        url="http://target.test/comment.php",
        param="body",
        category="xss",
    )
    post_row = post_row.model_copy(update={"method": "POST"})

    rows = _serialized_input_points(
        _merge_input_points(_input_points_from_candidates((get_row, post_row)))
    )

    by_name = {row["name"]: row for row in rows}
    assert by_name["id"]["location"] == "query"
    assert by_name["id"]["method"] == "GET"
    assert by_name["body"]["location"] == "body"
    assert by_name["body"]["method"] == "POST"
    assert by_name["id"]["source_ref"] == "candidate:sqli-1"

    # A repeated declaration does not add a second unit.
    again = _merge_input_points(_input_points_from_candidates((get_row,)), _input_points_from_candidates((get_row,)))
    assert len(again) == 1


def test_the_report_does_not_call_a_healthy_merge_a_duplicate() -> None:
    """Shared canonical keys are the merge working, not a defect (A3).

    Measured on r11: the first version of this metric counted rows sharing a key
    and reported 3 "duplicates" -- but those were an asset row plus two HTTP
    service rows for one endpoint, and two protocol names for one port.  Those
    are exactly the merges the identity work performs.  The defect is the
    opposite shape (one identity, two *keys*), which only the merged graph can
    answer and which ``asset_graph_probe.py`` already checks (duplicates 0).
    """

    import inspect

    from netsec_control_plane.reporting import build_engagement_report

    source = inspect.getsource(build_engagement_report)
    assert "asset_graph_distinct_key_count" in source
    assert "asset_graph_key_alias_row_count" in source
    assert "asset_graph_duplicate_key_count" not in source


def test_class_knowledge_lives_in_one_module() -> None:
    """Vocabulary, aliases and de-duplication families come from one place.

    The report used to carry its own copies: a private alias table for the risk
    band and a local one inside the findings section, so "rce" counted as a
    command injection for the risk column and for nothing else.
    """

    from netsec_control_plane import reporting
    from netsec_control_plane.class_vocabulary import (
        class_alias,
        class_family,
        dedupe_family,
        is_known_class,
    )

    assert class_alias("rce") == class_family("rce") == "command_injection"
    assert class_alias("blind_sqli") == "sqli"
    assert class_alias("weak_credentials") == "default_credentials"
    assert class_alias("xss_reflected") == "xss"
    assert class_alias("unrestricted_file_upload") == "file_upload"
    assert class_alias("unrestricted_file_upload_to_webroot") == "file_upload"
    assert class_alias("sensitive_file_exposure") == "info_disclosure"
    assert class_alias("weak_authentication") == "auth"
    assert class_alias("weak_password_policy") == "default_credentials"
    assert class_alias("sensitive_interface_exposure") == "info_disclosure"
    assert class_alias("exposed_sensitive_file") == "info_disclosure"
    assert class_alias("other:known_cve") == "known_cve"
    assert class_alias("other:apache_detect") == "other:apache_detect"
    # A product's module name is not a generic spelling of a class and must not
    # be carried in the vocabulary (the generality guard fails the build for it).
    assert class_alias("xss_r") == "xss_r"
    assert dedupe_family("upload") == frozenset({"file_upload", "upload"})
    assert is_known_class("dom_xss") and not is_known_class("readme-md")
    # The report module must not define its own alias/family tables any more.
    source = Path(reporting.__file__).read_text(encoding="utf-8")
    assert "_RISK_REFERENCE_ALIASES" not in source
    assert "cross_site_request_forgery" not in source


def test_a_non_class_category_is_not_printed_as_a_class() -> None:
    """A template id or CWE number is not a class label.

    Measured on the r11 live report: rows carried `category: "readme-md"` (a
    nuclei template id) and `category: "cwe_284"`, and the label printed them
    verbatim -- as if the platform had classes by those names.
    """

    from netsec_control_plane.reporting import _zh_category_label

    assert _zh_category_label("readme-md") == "未分类"
    assert _zh_category_label("cwe_284") == "未分类"
    assert _zh_category_label("sqli") == "SQL 注入"
    assert _zh_category_label("sensitive_data_exposure") == "敏感信息泄露"
    assert _zh_category_label("exposure_of_sensitive_information") == "敏感信息泄露"
    assert _zh_category_label("exposed_config") == "敏感信息泄露"
    assert _zh_category_label("insecure_file_storage_directory_listing") == (
        "不安全文件目录列举"
    )
    assert _zh_category_label("exposure_of_administrative_interface") == "管理界面暴露"
    # A known class is *labelled*, not echoed as a token: r21's report printed
    # "类别/CWE: upload" / "dom_xss" and the user could not tell what they meant.
    # (CWE ids stay 未分类 above: they give a risk baseline, not a class name.)
    assert _zh_category_label("dom_xss") == "跨站脚本"
    assert _zh_category_label("upload") == "文件上传"
    assert _zh_category_label("unrestricted_file_upload_to_webroot") == "文件上传"


def test_a_model_named_upload_variant_survives_the_finding_row() -> None:
    from netsec_control_plane.reporting import _host_finding_row

    row = _host_finding_row(
        {
            "finding_id": "finding-upload-webroot",
            "title": "Executable file upload to webroot",
            "category": "unrestricted_file_upload_to_webroot",
            "evidence_refs": (),
        },
        "zh-CN",
    )

    assert row["category"] == "unrestricted_file_upload_to_webroot"
    assert row["category_label"] == "文件上传"


def test_a_cwe_only_claim_keeps_its_cwe_without_inventing_a_rating() -> None:
    """A CWE resolves to a class for *identity*, and no longer for a rating (I6.1)."""

    from netsec_control_plane.class_vocabulary import class_alias, is_known_class
    from netsec_control_plane.reporting import _risk_level_for_finding

    assert class_alias("cwe_78") == "command_injection"
    assert class_alias("cwe_284") == "access_control"
    assert is_known_class("cwe_284") is False, "a CWE is not one of our class names"
    assert class_alias("cwe_9999") == "cwe_9999", "an unknown CWE keeps its own spelling"

    # The class a CWE maps to is protocol identity, and the rating is not the
    # platform's to supply: a row that stated no severity is published as unstated
    # rather than filled in from the class (this assertion used to require the
    # opposite -- the r8/r9 "never info" fix that I6.1 reverses).
    assert _risk_level_for_finding("cwe_78", "") == ("unstated", "severity_unstated")
    assert _risk_level_for_finding("cwe_9999", "") == ("unstated", "severity_unstated")
