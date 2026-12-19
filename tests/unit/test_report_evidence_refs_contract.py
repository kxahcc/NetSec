import ast
import pathlib

APP = pathlib.Path("services/control_plane/netsec_control_plane/app.py")


def _report_evidence_ref_accesses():
    try:
        text = APP.read_text(encoding="utf-8-sig")
        tree = ast.parse(text)
    except (SyntaxError, ValueError, UnicodeDecodeError):
        return []
    problems = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Attribute):
            continue
        # report.evidence_refs / live_report.evidence_refs / persisted_report.evidence_refs
        if node.attr != "evidence_refs":
            continue
        obj = node.value
        if isinstance(obj, ast.Name) and obj.id in {"report", "live_report", "persisted_report"}:
            problems.append(node.lineno)
    return problems


def test_no_evidence_refs_access_on_report_objects():
    # EngagementReportResponse has no evidence_refs field. Accessing it on a
    # report object raised AttributeError during host_report_recovery.
    lines = _report_evidence_ref_accesses()
    assert not lines, f"report.evidence_refs access at lines {lines}"
