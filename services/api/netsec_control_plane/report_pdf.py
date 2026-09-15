"""Server-rendered PDF for a report (one document, three formats).

The console can print the page, but a deliverable needs a file: same content,
same layout, no dependency on the operator's browser and printer settings.
This module turns the report's own Markdown into a self-contained HTML document
and renders it with a renderer that is already on the host (WeasyPrint, with
Chromium as the fallback).

Two deliberate properties:

* **No remote resources.**  Markdown images are rendered as their alt text and
  no external stylesheet/script is referenced, so rendering a report can never
  make the control plane fetch a target or third-party URL (a report is data
  from an untrusted session, and the renderer must not become an SSRF client).
* **Honest failure.**  When no renderer is installed the caller gets a typed
  error naming what is missing, never an empty or half-written file.
"""

from __future__ import annotations

import html as html_module
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

PDF_RENDERER_TIMEOUT_SECONDS = 120


class ReportPdfUnavailable(RuntimeError):
    """No HTML→PDF renderer is installed on this host."""


# --------------------------------------------------------------------------- #
# Markdown → HTML (only the constructs a report uses)
# --------------------------------------------------------------------------- #

_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
_ITALIC_RE = re.compile(r"(?<!\*)\*([^*\n]+)\*(?!\*)")
_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_ULIST_RE = re.compile(r"^\s*[-*+]\s+(.*)$")
_OLIST_RE = re.compile(r"^\s*(\d+)[.)]\s+(.*)$")
_HR_RE = re.compile(r"^\s*(-{3,}|\*{3,}|_{3,})\s*$")
_TABLE_SEPARATOR_RE = re.compile(r"^\s*\|?[\s:|-]+\|[\s:|-]*$")


def _inline(text: str) -> str:
    """HTML-escape then re-apply the inline markdown a report actually uses."""

    escaped = html_module.escape(text, quote=False)
    # Images: keep the caption only (never emit an <img>, so no remote fetch).
    escaped = _IMAGE_RE.sub(lambda m: m.group(1), escaped)
    escaped = _INLINE_CODE_RE.sub(r"<code>\1</code>", escaped)
    escaped = _BOLD_RE.sub(r"<strong>\1</strong>", escaped)
    escaped = _ITALIC_RE.sub(r"<em>\1</em>", escaped)
    escaped = _LINK_RE.sub(lambda m: f'<a href="{html_module.escape(m.group(2), quote=True)}">{m.group(1)}</a>', escaped)
    return escaped


def _table_row(line: str) -> list[str]:
    stripped = line.strip().strip("|")
    return [cell.strip() for cell in stripped.split("|")]


def markdown_to_html(markdown: str) -> str:
    """Convert the report markdown into an HTML fragment.

    Covers exactly what the report template produces: ATX headings, paragraphs,
    unordered/ordered lists, GFM tables, fenced code blocks, blockquotes and
    horizontal rules.  Everything else is escaped text, which is the safe
    default for untrusted model output.
    """

    lines = str(markdown or "").replace("\r\n", "\n").split("\n")
    out: list[str] = []
    paragraph: list[str] = []
    list_items: list[str] = []
    list_kind = ""
    quote_lines: list[str] = []
    code_lines: list[str] = []
    in_code = False
    index = 0

    def flush_paragraph() -> None:
        if paragraph:
            out.append("<p>" + " ".join(_inline(line) for line in paragraph).strip() + "</p>")
            paragraph.clear()

    def flush_list() -> None:
        nonlocal list_kind
        if list_items:
            tag = "ol" if list_kind == "ol" else "ul"
            out.append(f"<{tag}>" + "".join(f"<li>{item}</li>" for item in list_items) + f"</{tag}>")
            list_items.clear()
        list_kind = ""

    def flush_quote() -> None:
        if quote_lines:
            out.append("<blockquote>" + " ".join(_inline(line) for line in quote_lines) + "</blockquote>")
            quote_lines.clear()

    while index < len(lines):
        line = lines[index]
        if in_code:
            if line.strip().startswith("```"):
                out.append("<pre><code>" + html_module.escape("\n".join(code_lines)) + "</code></pre>")
                code_lines.clear()
                in_code = False
            else:
                code_lines.append(line)
            index += 1
            continue
        if line.strip().startswith("```"):
            flush_paragraph()
            flush_list()
            flush_quote()
            in_code = True
            index += 1
            continue
        heading = _HEADING_RE.match(line)
        if heading:
            flush_paragraph()
            flush_list()
            flush_quote()
            level = min(len(heading.group(1)), 6)
            out.append(f"<h{level}>{_inline(heading.group(2).strip())}</h{level}>")
            index += 1
            continue
        if _HR_RE.match(line):
            flush_paragraph()
            flush_list()
            flush_quote()
            out.append("<hr />")
            index += 1
            continue
        if line.strip().startswith("|") and index + 1 < len(lines) and _TABLE_SEPARATOR_RE.match(lines[index + 1]):
            flush_paragraph()
            flush_list()
            flush_quote()
            header = _table_row(line)
            rows: list[list[str]] = []
            index += 2
            while index < len(lines) and lines[index].strip().startswith("|"):
                rows.append(_table_row(lines[index]))
                index += 1
            head_html = "".join(f"<th>{_inline(cell)}</th>" for cell in header)
            body_html = "".join(
                "<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in row) + "</tr>" for row in rows
            )
            out.append(
                f"<table><thead><tr>{head_html}</tr></thead><tbody>{body_html}</tbody></table>"
            )
            continue
        ulist = _ULIST_RE.match(line)
        olist = _OLIST_RE.match(line)
        if ulist or olist:
            flush_paragraph()
            flush_quote()
            kind = "ol" if olist else "ul"
            if list_kind and list_kind != kind:
                flush_list()
            list_kind = kind
            # `_OLIST_RE` puts the ordinal in group 1 and the text in group 2.
            item_text = olist.group(2) if olist else ulist.group(1)
            list_items.append(_inline(item_text.strip()))
            index += 1
            continue
        if line.strip().startswith(">"):
            flush_paragraph()
            flush_list()
            quote_lines.append(line.strip().lstrip(">").strip())
            index += 1
            continue
        if not line.strip():
            flush_paragraph()
            flush_list()
            flush_quote()
            index += 1
            continue
        flush_list()
        flush_quote()
        paragraph.append(line.strip())
        index += 1

    flush_paragraph()
    flush_list()
    flush_quote()
    if code_lines:
        out.append("<pre><code>" + html_module.escape("\n".join(code_lines)) + "</code></pre>")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Document shell + renderer
# --------------------------------------------------------------------------- #

_DOCUMENT_STYLE = """
@page {
  size: A4;
  margin: 16mm 14mm 18mm;
  @bottom-center {
    content: counter(page) " / " counter(pages);
    font-size: 8pt;
    color: #6b7280;
  }
}
body {
  font-family: "DejaVu Sans", "Droid Sans Fallback", "Noto Sans CJK SC", sans-serif;
  font-size: 10.5pt;
  line-height: 1.6;
  color: #111827;
}
h1 { font-size: 19pt; border-bottom: 2px solid #1f2937; padding-bottom: 4px; }
h2 { font-size: 14pt; margin-top: 22px; border-bottom: 1px solid #d1d5db; padding-bottom: 3px; }
h3 { font-size: 12pt; margin-top: 16px; }
h4 { font-size: 11pt; margin-top: 14px; }
h1, h2, h3, h4 { break-after: avoid-page; page-break-after: avoid; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 9.5pt; }
th, td { border: 1px solid #d1d5db; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #f3f4f6; font-weight: 600; }
tr { break-inside: avoid-page; page-break-inside: avoid; }
code { background: #f3f4f6; padding: 0 3px; border-radius: 3px; font-size: 9pt; }
pre { background: #f8fafc; border: 1px solid #e5e7eb; padding: 8px; white-space: pre-wrap; word-break: break-word; }
pre code { background: transparent; padding: 0; }
blockquote { margin: 8px 0; padding: 4px 10px; border-left: 3px solid #9ca3af; color: #374151; }
hr { border: none; border-top: 1px solid #e5e7eb; margin: 14px 0; }
a { color: #1d4ed8; }
.doc-meta {
  margin: 0 0 16px;
  padding: 10px 12px;
  border: 1px solid #d1d5db;
  border-radius: 6px;
  background: #f9fafb;
  font-size: 9pt;
}
.doc-meta dl { margin: 0; display: grid; grid-template-columns: 34mm 1fr; row-gap: 2px; }
.doc-meta dt { color: #6b7280; }
.doc-meta dd { margin: 0; word-break: break-all; }
.doc-scope-note { color: #6b7280; }
"""


def report_html_document(
    report: Any,
    *,
    body_markdown: str,
    language: str = "en-US",
    scope_label: str = "",
) -> str:
    """Wrap the rendered report body into a print-ready HTML document."""

    zh = str(language).lower().startswith("zh")
    generated_at = getattr(report, "generated_at", None)
    meta_rows = [
        ("报告范围 / Scope" if zh else "Scope", scope_label or str(getattr(report, "report_level", "") or "")),
        ("报告 ID / Report ID" if zh else "Report ID", str(getattr(report, "report_id", "") or "")),
        ("版本 / Revision" if zh else "Revision", f"r{int(getattr(report, 'revision', 0) or 0)}"),
        ("状态 / Lifecycle" if zh else "Lifecycle", str(getattr(report, "lifecycle_status", "") or "")),
        ("生成时间 / Generated at" if zh else "Generated at", str(generated_at or "")),
        ("源指纹 / Source SHA-256" if zh else "Source SHA-256", str(getattr(report, "source_sha256", "") or "")),
    ]
    meta_html = "".join(
        f"<dt>{html_module.escape(label)}</dt><dd>{html_module.escape(value)}</dd>"
        for label, value in meta_rows
        if value
    )
    title = html_module.escape(str(getattr(report, "title", "") or "Report"))
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\" />"
        f"<title>{title}</title><style>{_DOCUMENT_STYLE}</style></head><body>"
        f'<div class="doc-meta"><dl>{meta_html}</dl></div>'
        f"{markdown_to_html(body_markdown)}"
        "</body></html>"
    )


def _run(command: list[str], *, stdin: bytes | None = None) -> bytes:
    completed = subprocess.run(
        command,
        # ``input=None`` means "inherit our stdin", and a renderer invoked without
        # a file argument reads stdin -- which hung the PDF export.  Pass an empty
        # stream instead, so "no input" is stated rather than inherited.
        input=stdin if stdin is not None else b"",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=PDF_RENDERER_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[:600]
        raise RuntimeError(f"{Path(command[0]).name} failed ({completed.returncode}): {detail}")
    return completed.stdout


def available_renderer() -> str:
    """Return the renderer that will be used, or ``""`` when none is installed."""

    if shutil.which("weasyprint"):
        return "weasyprint"
    for candidate in ("chromium", "chromium-browser", "google-chrome"):
        if shutil.which(candidate):
            return candidate
    return ""


def render_pdf(html_document: str) -> bytes:
    """Render a self-contained HTML document to PDF bytes."""

    renderer = available_renderer()
    if not renderer:
        raise ReportPdfUnavailable(
            "no HTML-to-PDF renderer is installed (install weasyprint or chromium); "
            "use the browser print export instead"
        )
    if renderer == "weasyprint":
        with tempfile.TemporaryDirectory(prefix="netsec-report-pdf-") as tmp:
            output = Path(tmp) / "report.pdf"
            _run(
                ["weasyprint", "-", str(output)],
                stdin=html_document.encode("utf-8"),
            )
            return output.read_bytes()
    with tempfile.TemporaryDirectory(prefix="netsec-report-pdf-") as tmp:
        source = Path(tmp) / "report.html"
        output = Path(tmp) / "report.pdf"
        source.write_text(html_document, encoding="utf-8")
        _run(
            [
                renderer,
                "--headless",
                "--disable-gpu",
                "--no-sandbox",
                f"--print-to-pdf={output}",
                "--no-pdf-header-footer",
                source.as_uri(),
            ]
        )
        return output.read_bytes()


def pdf_for_report(
    report: Any,
    *,
    body_markdown: str,
    language: str = "en-US",
    scope_label: str = "",
) -> bytes:
    document = report_html_document(
        report,
        body_markdown=body_markdown,
        language=language,
        scope_label=scope_label,
    )
    return render_pdf(document)
