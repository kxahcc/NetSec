from __future__ import annotations

import importlib.metadata
import mimetypes
import re
import tempfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ParsedKnowledgeDocument:
    markdown: str
    parser: str
    parser_version: str | None
    page_count: int
    warnings: tuple[str, ...]
    metadata: dict[str, str | int | float | bool]


class KnowledgeDocumentParser:
    """MarkItDown-first parser with format-specific production fallbacks."""

    def parse(self, data: bytes, *, filename: str, content_type: str | None = None) -> ParsedKnowledgeDocument:
        if not data:
            raise ValueError("knowledge document is empty")
        resolved_type = content_type or mimetypes.guess_type(filename)[0] or "application/octet-stream"
        warnings: list[str] = []
        try:
            result = self._parse_markitdown(data, filename=filename)
            if result.markdown.strip():
                return result
            warnings.append("markitdown_returned_empty_content")
        except Exception as exc:
            warnings.append(f"markitdown_failed:{type(exc).__name__}")

        suffix = Path(filename).suffix.lower()
        if resolved_type == "application/pdf" or suffix == ".pdf":
            result = self._parse_pdf(data)
        elif resolved_type in {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/msword",
        } or suffix in {".docx", ".doc"}:
            result = self._parse_word(data, suffix=suffix)
        elif resolved_type in {"text/html", "application/xhtml+xml"} or suffix in {".html", ".htm"}:
            result = self._parse_html(data)
        elif resolved_type.startswith("text/") or suffix in {
            ".md", ".markdown", ".txt", ".csv", ".json", ".yaml", ".yml",
            ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs",
            ".c", ".h", ".cc", ".cpp", ".cxx", ".cs", ".php", ".rb", ".sh", ".bash", ".ps1",
        }:
            result = self._parse_text(data, suffix=suffix)
        else:
            raise ValueError(f"unsupported knowledge document type {resolved_type!r} ({suffix or 'no extension'})")
        return ParsedKnowledgeDocument(
            markdown=result.markdown,
            parser=result.parser,
            parser_version=result.parser_version,
            page_count=result.page_count,
            warnings=tuple(dict.fromkeys((*warnings, *result.warnings))),
            metadata={**result.metadata, "content_type": resolved_type},
        )

    def _parse_markitdown(self, data: bytes, *, filename: str) -> ParsedKnowledgeDocument:
        from markitdown import MarkItDown

        suffix = Path(filename).suffix or ".bin"
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as temporary:
            temporary.write(data)
            temporary.flush()
            converted = MarkItDown().convert(temporary.name)
        text = str(getattr(converted, "text_content", "") or "")
        markdown, cleanup_warnings = _clean_extracted_text(text)
        return ParsedKnowledgeDocument(
            markdown=markdown,
            parser="markitdown",
            parser_version=_package_version("markitdown"),
            page_count=0,
            warnings=cleanup_warnings,
            metadata={"source_filename": filename},
        )

    def _parse_pdf(self, data: bytes) -> ParsedKnowledgeDocument:
        try:
            import pdfplumber
        except ImportError as exc:
            raise RuntimeError("pdfplumber is required for PDF knowledge ingestion") from exc
        pages: list[str] = []
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=True) as temporary:
            temporary.write(data)
            temporary.flush()
            with pdfplumber.open(temporary.name) as document:
                for page in document.pages:
                    pages.append(str(page.extract_text(x_tolerance=2, y_tolerance=3) or ""))
        cleaned_pages, page_warnings = _remove_repeated_page_margins(pages)
        markdown, cleanup_warnings = _clean_extracted_text("\n\n".join(cleaned_pages))
        return ParsedKnowledgeDocument(
            markdown=markdown,
            parser="pdfplumber",
            parser_version=_package_version("pdfplumber"),
            page_count=len(pages),
            warnings=tuple(dict.fromkeys((*page_warnings, *cleanup_warnings))),
            metadata={"page_count": len(pages)},
        )

    def _parse_word(self, data: bytes, *, suffix: str) -> ParsedKnowledgeDocument:
        if suffix == ".doc":
            raise ValueError("legacy .doc ingestion requires MarkItDown/LibreOffice conversion; upload .docx when unavailable")
        try:
            from docx import Document
        except ImportError as exc:
            raise RuntimeError("python-docx is required for Word knowledge ingestion") from exc
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=True) as temporary:
            temporary.write(data)
            temporary.flush()
            document = Document(temporary.name)
        lines: list[str] = []
        for paragraph in document.paragraphs:
            text = paragraph.text.strip()
            if not text:
                continue
            style = str(getattr(paragraph.style, "name", "") or "").lower()
            heading_match = re.search(r"heading\s*(\d+)", style)
            if heading_match:
                level = max(1, min(6, int(heading_match.group(1))))
                lines.append(f"{'#' * level} {text}")
            else:
                lines.append(text)
        for table in document.tables:
            rows = [[cell.text.strip().replace("|", "\\|") for cell in row.cells] for row in table.rows]
            if not rows:
                continue
            lines.append("| " + " | ".join(rows[0]) + " |")
            lines.append("| " + " | ".join("---" for _ in rows[0]) + " |")
            lines.extend("| " + " | ".join(row) + " |" for row in rows[1:])
        markdown, cleanup_warnings = _clean_extracted_text("\n\n".join(lines))
        return ParsedKnowledgeDocument(
            markdown=markdown,
            parser="python-docx",
            parser_version=_package_version("python-docx"),
            page_count=0,
            warnings=cleanup_warnings,
            metadata={"paragraph_count": len(document.paragraphs), "table_count": len(document.tables)},
        )

    def _parse_html(self, data: bytes) -> ParsedKnowledgeDocument:
        parser = _TextHTMLParser()
        parser.feed(_decode_text(data))
        markdown, cleanup_warnings = _clean_extracted_text(parser.text())
        return ParsedKnowledgeDocument(
            markdown=markdown,
            parser="stdlib-html",
            parser_version=None,
            page_count=0,
            warnings=cleanup_warnings,
            metadata={},
        )

    def _parse_text(self, data: bytes, *, suffix: str) -> ParsedKnowledgeDocument:
        markdown, cleanup_warnings = _clean_extracted_text(_decode_text(data))
        return ParsedKnowledgeDocument(
            markdown=markdown,
            parser=(
                "native-markdown"
                if suffix in {".md", ".markdown"}
                else "native-code"
                if suffix in {
                    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs",
                    ".c", ".h", ".cc", ".cpp", ".cxx", ".cs", ".php", ".rb", ".sh", ".bash", ".ps1",
                }
                else "native-text"
            ),
            parser_version=None,
            page_count=0,
            warnings=cleanup_warnings,
            metadata={},
        )


class _TextHTMLParser(HTMLParser):
    _BLOCK_TAGS = frozenset({"article", "br", "div", "h1", "h2", "h3", "h4", "h5", "h6", "li", "p", "section", "tr"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.ignored_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        _ = attrs
        if tag in {"script", "style", "noscript"}:
            self.ignored_depth += 1
        elif not self.ignored_depth and tag in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"} and self.ignored_depth:
            self.ignored_depth -= 1
        elif not self.ignored_depth and tag in self._BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.ignored_depth:
            self.parts.append(data)

    def text(self) -> str:
        return "".join(self.parts)


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gb18030", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _clean_extracted_text(value: str) -> tuple[str, tuple[str, ...]]:
    warnings: list[str] = []
    text = value.replace("\x00", "")
    repaired = _repair_mojibake(text)
    if repaired != text:
        warnings.append("text_encoding_repaired")
        text = repaired
    replacement_count = text.count("\ufffd")
    if replacement_count:
        warnings.append(f"replacement_characters_removed:{replacement_count}")
        text = text.replace("\ufffd", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = "\n".join(line.rstrip() for line in text.splitlines())
    text = re.sub(r"[ \t]{3,}", "  ", text)
    text = re.sub(r"\n{4,}", "\n\n\n", text).strip()
    if not text:
        raise ValueError("knowledge parser produced no readable text")
    return text, tuple(warnings)


def _repair_mojibake(value: str) -> str:
    try:
        from ftfy import fix_text
    except ImportError:
        # Keep the local smoke-test path dependency-light. Full installations
        # include ftfy and use its conservative multi-encoding repair model.
        markers = ("Ã", "Â", "鈥", "鈩", "â€")
        if not any(marker in value for marker in markers):
            return value
        try:
            return value.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            return value
    return fix_text(value)


def _remove_repeated_page_margins(pages: list[str]) -> tuple[list[str], tuple[str, ...]]:
    if len(pages) < 3:
        return pages, ()
    first_lines = [_edge_line(page, first=True) for page in pages]
    last_lines = [_edge_line(page, first=False) for page in pages]
    repeated = {
        line
        for line in set((*first_lines, *last_lines))
        if line and sum(candidate == line for candidate in (*first_lines, *last_lines)) >= max(3, len(pages) // 2)
    }
    if not repeated:
        return pages, ()
    cleaned: list[str] = []
    for page in pages:
        lines = page.splitlines()
        if lines and lines[0].strip() in repeated:
            lines = lines[1:]
        if lines and lines[-1].strip() in repeated:
            lines = lines[:-1]
        cleaned.append("\n".join(lines))
    return cleaned, (f"repeated_page_margins_removed:{len(repeated)}",)


def _edge_line(page: str, *, first: bool) -> str:
    lines = [line.strip() for line in page.splitlines() if line.strip()]
    if not lines:
        return ""
    return lines[0] if first else lines[-1]


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None
