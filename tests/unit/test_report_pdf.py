"""Server-rendered PDF: a deliverable, not a browser print dialog.

The converter only has to cover what the report template produces, but two
properties are non-negotiable: everything is HTML-escaped (the prose is model
output derived from a target), and the document never references a remote
resource -- rendering a report must not make the control plane fetch a target
or third-party URL.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packages" / "contracts"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))

from netsec_control_plane.report_pdf import (  # noqa: E402
    available_renderer,
    markdown_to_html,
    report_html_document,
)


def test_markdown_to_html_covers_the_report_constructs() -> None:
    html = markdown_to_html(
        "# Title\n\n"
        "Text with **bold**, `code` and [a link](https://example.test/x).\n\n"
        "## Findings\n\n"
        "| a | b |\n| --- | --- |\n| 1 | 2 |\n\n"
        "- one\n- two\n\n"
        "1. first\n2. second\n\n"
        "```\nraw <code>\n```\n\n"
        "> quoted\n\n---\n"
    )
    assert "<h1>Title</h1>" in html
    assert "<strong>bold</strong>" in html
    assert "<code>code</code>" in html
    assert '<a href="https://example.test/x">a link</a>' in html
    assert "<h2>Findings</h2>" in html
    assert "<table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>" in html
    assert "<ul><li>one</li><li>two</li></ul>" in html
    assert "<ol><li>first</li><li>second</li></ol>" in html
    assert "<pre><code>raw &lt;code&gt;</code></pre>" in html
    assert "<blockquote>quoted</blockquote>" in html
    assert "<hr />" in html


def test_markdown_to_html_escapes_untrusted_prose() -> None:
    html = markdown_to_html('Report body <script>alert(1)</script> & "quotes"\n')
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "&amp;" in html


def test_images_become_alt_text_so_rendering_never_fetches_a_url() -> None:
    html = markdown_to_html("![beacon](http://evil.test/beacon.png)\n")
    assert "<img" not in html
    assert "evil.test" not in html
    assert "beacon" in html


def test_html_document_carries_the_report_identity() -> None:
    report = SimpleNamespace(
        report_id="rpt_abc",
        report_level="project",
        revision=4,
        lifecycle_status="draft",
        generated_at="2026-09-14T00:00:00+00:00",
        source_sha256="f" * 64,
        title="Demo Test Report",
    )
    document = report_html_document(
        report,
        body_markdown="# Demo\n\nbody\n",
        language="zh-CN",
        scope_label="project",
    )
    assert document.startswith("<!doctype html>")
    assert "rpt_abc" in document
    assert "r4" in document
    assert "Demo Test Report" in document
    # A4 page with a footer page counter, and no external resource references.
    assert "@page" in document and "counter(page)" in document
    assert "<script" not in document
    assert "http://" not in document and "https://" not in document


def test_renderer_detection_is_explicit() -> None:
    # On this machine it is either a known renderer or an empty string; the
    # endpoint turns the empty case into a clear error instead of an empty file.
    assert available_renderer() in {"", "weasyprint", "chromium", "chromium-browser", "google-chrome"}
