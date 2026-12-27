from __future__ import annotations

import hashlib
import importlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import KnowledgeChunk, KnowledgeSource


@dataclass(frozen=True, slots=True)
class KnowledgeChunkingConfig:
    child_chunk_size: int = 700
    child_chunk_overlap: int = 90
    semantic_min_tokens: int = 900
    semantic_breakpoint_percentile: int = 92


@dataclass(frozen=True, slots=True)
class _Section:
    text: str
    heading_path: str
    chunker: str
    metadata: dict[str, str | int | float | bool] = field(default_factory=dict)


_CODE_LANGUAGE_BY_SUFFIX = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".cs": "c_sharp",
    ".php": "php",
    ".rb": "ruby",
    ".sh": "bash",
    ".bash": "bash",
    ".ps1": "powershell",
}

_DECLARATION_TYPES = frozenset(
    {
        "function_definition",
        "class_definition",
        "method_definition",
        "function_declaration",
        "class_declaration",
        "interface_declaration",
        "method_declaration",
        "constructor_declaration",
        "function_item",
        "struct_item",
        "enum_item",
        "trait_item",
        "impl_item",
        "function_definition_item",
        "method_definition_item",
    }
)


def chunk_knowledge_markdown(
    source: KnowledgeSource,
    body: str,
    *,
    config: KnowledgeChunkingConfig | None = None,
    filename: str | None = None,
    content_type: str | None = None,
    embedding_provider: Any | None = None,
) -> tuple[KnowledgeChunk, ...]:
    """Route content through structure-aware splitters, then enforce a token ceiling.

    Child chunks are the searchable unit. ``parent_section_id`` groups them
    into a reconstructable section without indexing a second vector copy of
    the same content.
    """

    resolved = config or KnowledgeChunkingConfig()
    document_kind = _document_kind(filename=filename, content_type=content_type, body=body)
    sections = _route_sections(
        body,
        document_kind=document_kind,
        filename=filename,
        config=resolved,
        embedding_provider=embedding_provider,
    )
    chunks: list[KnowledgeChunk] = []
    search_cursor = 0
    for section_ordinal, section in enumerate(sections):
        text = section.text.strip()
        if not text:
            continue
        start, end, text = _locate_original_slice(body, text, search_cursor=search_cursor)
        search_cursor = max(search_cursor, end - resolved.child_chunk_overlap * 3)
        heading_path = section.heading_path or source.title
        parent_seed = f"{source.source_id}|{source.version}|{heading_path}"
        parent_section_id = f"section:{hashlib.sha256(parent_seed.encode('utf-8')).hexdigest()[:32]}"
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        chunks.append(
            KnowledgeChunk(
                chunk_id=f"{source.source_id}:{len(chunks)}:{digest[:16]}",
                source_id=source.source_id,
                ordinal=len(chunks),
                title=heading_path,
                text=text,
                text_sha256=digest,
                tags=source.tags,
                metadata={
                    "source_version": source.version,
                    "heading_path": heading_path,
                    "parent_section_id": parent_section_id,
                    "section_ordinal": section_ordinal,
                    "chunk_level": "child",
                    "document_kind": document_kind,
                    "char_start": max(0, start),
                    "char_end": max(0, end),
                    "chunker": section.chunker,
                    **section.metadata,
                },
            )
        )
    if not chunks and body.strip():
        text = body.strip()
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        chunks.append(
            KnowledgeChunk(
                chunk_id=f"{source.source_id}:0:{digest[:16]}",
                source_id=source.source_id,
                ordinal=0,
                title=source.title,
                text=text,
                text_sha256=digest,
                tags=source.tags,
                metadata={
                    "source_version": source.version,
                    "heading_path": source.title,
                    "parent_section_id": f"section:{digest[:32]}",
                    "section_ordinal": 0,
                    "chunk_level": "child",
                    "document_kind": document_kind,
                    "char_start": 0,
                    "char_end": len(text),
                    "chunker": "single_document_fallback",
                },
            )
        )
    return tuple(chunks)


def _route_sections(
    body: str,
    *,
    document_kind: str,
    filename: str | None,
    config: KnowledgeChunkingConfig,
    embedding_provider: Any | None,
) -> tuple[_Section, ...]:
    if document_kind == "code":
        code_sections = _tree_sitter_sections(body, filename=filename, config=config)
        if code_sections:
            return code_sections
    if document_kind in {"markdown", "structured"} or re.search(r"(?m)^#{1,6}\s+\S", body):
        return _langchain_markdown_sections(body, config)
    semantic_sections = _semantic_sections(body, config=config, embedding_provider=embedding_provider)
    if semantic_sections:
        return semantic_sections
    return _fallback_sections(body, config)


def _document_kind(*, filename: str | None, content_type: str | None, body: str) -> str:
    suffix = Path(filename or "").suffix.lower()
    if suffix in _CODE_LANGUAGE_BY_SUFFIX:
        return "code"
    if suffix in {".md", ".markdown"} or (content_type or "").startswith("text/markdown"):
        return "markdown"
    if suffix in {".docx", ".html", ".htm"} or re.search(r"(?m)^#{1,6}\s+\S", body):
        return "structured"
    return "text"


def _langchain_markdown_sections(body: str, config: KnowledgeChunkingConfig) -> tuple[_Section, ...]:
    try:
        from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter
    except ImportError:
        return _fallback_sections(body, config)
    header_splitter = MarkdownHeaderTextSplitter(
        headers_to_split_on=[
            ("#", "h1"),
            ("##", "h2"),
            ("###", "h3"),
            ("####", "h4"),
            ("#####", "h5"),
            ("######", "h6"),
        ],
        strip_headers=False,
    )
    recursive = RecursiveCharacterTextSplitter(
        chunk_size=config.child_chunk_size,
        chunk_overlap=config.child_chunk_overlap,
        length_function=_estimated_tokens,
        separators=["\n```", "\n| ", "\n## ", "\n### ", "\n\n", "\n", ". ", " ", ""],
        keep_separator=True,
        add_start_index=True,
    )
    split_documents = recursive.split_documents(header_splitter.split_text(body))
    sections: list[_Section] = []
    for document in split_documents:
        metadata = dict(document.metadata or {})
        heading_path = " / ".join(
            str(metadata[key]).strip()
            for key in ("h1", "h2", "h3", "h4", "h5", "h6")
            if str(metadata.get(key) or "").strip()
        )
        sections.append(
            _Section(
                text=str(document.page_content or ""),
                heading_path=heading_path,
                chunker="langchain_markdown_parent_child",
            )
        )
    return tuple(sections)


def _semantic_sections(
    body: str,
    *,
    config: KnowledgeChunkingConfig,
    embedding_provider: Any | None,
) -> tuple[_Section, ...]:
    if _estimated_tokens(body) < config.semantic_min_tokens or embedding_provider is None:
        return ()
    if str(getattr(embedding_provider, "provider_name", "")) == "hash":
        return ()
    try:
        from langchain_core.embeddings import Embeddings
        from langchain_experimental.text_splitter import SemanticChunker
    except ImportError:
        return ()

    class _EmbeddingAdapter(Embeddings):
        def embed_documents(self, texts: list[str]) -> list[list[float]]:
            return [list(vector) for vector in embedding_provider.embed_texts(texts)]

        def embed_query(self, text: str) -> list[float]:
            return list(embedding_provider.embed_texts([text])[0])

    splitter = SemanticChunker(
        _EmbeddingAdapter(),
        breakpoint_threshold_type="percentile",
        breakpoint_threshold_amount=config.semantic_breakpoint_percentile,
    )
    try:
        semantic_documents = splitter.create_documents([body])
    except Exception:  # noqa: BLE001 - semantic splitter is optional; fall back to recursive splitting.
        return ()
    recursive = _recursive_text_splitter(config)
    output: list[_Section] = []
    for semantic_ordinal, document in enumerate(semantic_documents):
        text = str(document.page_content or "").strip()
        if not text:
            continue
        for child in recursive.split_text(text):
            output.append(
                _Section(
                    text=child,
                    heading_path=f"Semantic section {semantic_ordinal + 1}",
                    chunker="langchain_semantic_parent_child",
                    metadata={"semantic_section": semantic_ordinal},
                )
            )
    return tuple(output)


def _tree_sitter_sections(
    body: str,
    *,
    filename: str | None,
    config: KnowledgeChunkingConfig,
) -> tuple[_Section, ...]:
    language = _CODE_LANGUAGE_BY_SUFFIX.get(Path(filename or "").suffix.lower())
    if not language:
        return ()
    try:
        language_pack = importlib.import_module("tree_sitter_language_pack")
    except (ImportError, ModuleNotFoundError):
        return _langchain_code_sections(body, language=language, config=config)
    try:
        get_parser = getattr(language_pack, "get_parser", None)
        if callable(get_parser):
            parser = get_parser(language)
        else:
            get_language = getattr(language_pack, "get_language", None)
            if not callable(get_language):
                raise AttributeError(
                    "tree_sitter_language_pack exposes neither get_parser nor get_language"
                )
            tree_sitter = importlib.import_module("tree_sitter")
            parser = tree_sitter.Parser(get_language(language))
        tree = parser.parse(body.encode("utf-8"))
    except Exception:
        return _langchain_code_sections(body, language=language, config=config)
    source_bytes = body.encode("utf-8")
    declarations = []
    stack = list(reversed(tree.root_node.named_children))
    while stack:
        node = stack.pop()
        if node.type in _DECLARATION_TYPES:
            declarations.append(node)
            continue
        stack.extend(reversed(node.named_children))
    if not declarations:
        return _langchain_code_sections(body, language=language, config=config)
    sections: list[_Section] = []
    first_start = min(node.start_byte for node in declarations)
    preamble = source_bytes[:first_start].decode("utf-8", errors="replace").strip()
    if preamble:
        sections.extend(_bounded_code_section(preamble, heading="module preamble", language=language, config=config))
    for node in declarations:
        text = source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace").strip()
        if not text:
            continue
        name_node = node.child_by_field_name("name")
        symbol = (
            source_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace")
            if name_node is not None
            else node.type
        )
        sections.extend(
            _bounded_code_section(
                text,
                heading=symbol,
                language=language,
                config=config,
                metadata={"symbol": symbol, "syntax_node": node.type},
            )
        )
    return tuple(sections)


def _bounded_code_section(
    text: str,
    *,
    heading: str,
    language: str,
    config: KnowledgeChunkingConfig,
    metadata: dict[str, str | int | float | bool] | None = None,
) -> list[_Section]:
    if _estimated_tokens(text) <= config.child_chunk_size:
        return [_Section(text=text, heading_path=heading, chunker="tree_sitter_symbol", metadata=metadata or {})]
    return [
        _Section(
            text=part,
            heading_path=heading,
            chunker="tree_sitter_symbol_recursive",
            metadata=metadata or {},
        )
        for part in _langchain_code_split(text, language=language, config=config)
    ]


def _langchain_code_sections(body: str, *, language: str, config: KnowledgeChunkingConfig) -> tuple[_Section, ...]:
    return tuple(
        _Section(text=part, heading_path=language, chunker="langchain_code_recursive", metadata={"language": language})
        for part in _langchain_code_split(body, language=language, config=config)
    )


def _langchain_code_split(text: str, *, language: str, config: KnowledgeChunkingConfig) -> list[str]:
    try:
        from langchain_text_splitters import Language, RecursiveCharacterTextSplitter

        aliases = {"c_sharp": "csharp", "tsx": "ts"}
        language_value = Language(aliases.get(language, language))
        splitter = RecursiveCharacterTextSplitter.from_language(
            language=language_value,
            chunk_size=config.child_chunk_size,
            chunk_overlap=config.child_chunk_overlap,
            length_function=_estimated_tokens,
        )
        return [part for part in splitter.split_text(text) if part.strip()]
    except Exception:
        return [part.text for part in _split_section(text, [language], config)]


def _recursive_text_splitter(config: KnowledgeChunkingConfig):
    from langchain_text_splitters import RecursiveCharacterTextSplitter

    return RecursiveCharacterTextSplitter(
        chunk_size=config.child_chunk_size,
        chunk_overlap=config.child_chunk_overlap,
        length_function=_estimated_tokens,
        separators=["\n\n", "\n", ". ", " ", ""],
        keep_separator=True,
    )


def _fallback_sections(body: str, config: KnowledgeChunkingConfig) -> tuple[_Section, ...]:
    sections: list[_Section] = []
    headings: list[str] = []
    current: list[str] = []
    for line in body.splitlines():
        heading = re.match(r"^(#{1,6})\s+(.+?)\s*$", line)
        if heading and current:
            sections.extend(_split_section("\n".join(current), headings, config))
            current = []
        if heading:
            level = len(heading.group(1))
            headings = headings[: level - 1] + [heading.group(2).strip()]
        current.append(line)
    if current:
        sections.extend(_split_section("\n".join(current), headings, config))
    return tuple(sections)


def _split_section(text: str, headings: list[str], config: KnowledgeChunkingConfig) -> list[_Section]:
    if _estimated_tokens(text) <= config.child_chunk_size:
        return [_Section(text=text, heading_path=" / ".join(headings), chunker="structured_fallback")]
    paragraphs = [paragraph.strip() for paragraph in re.split(r"\n\s*\n", text) if paragraph.strip()]
    output: list[_Section] = []
    current = ""
    for paragraph in paragraphs:
        candidate = f"{current}\n\n{paragraph}".strip()
        if current and _estimated_tokens(candidate) > config.child_chunk_size:
            output.append(_Section(text=current, heading_path=" / ".join(headings), chunker="structured_fallback"))
            overlap_chars = min(len(current), config.child_chunk_overlap * 3)
            current = f"{current[-overlap_chars:]}\n\n{paragraph}".strip()
        else:
            current = candidate
    if current:
        output.append(_Section(text=current, heading_path=" / ".join(headings), chunker="structured_fallback"))
    return output


def _estimated_tokens(value: str) -> int:
    if not value:
        return 0
    ascii_chars = sum(ord(char) < 128 for char in value)
    return max(1, (ascii_chars + 3) // 4 + len(value) - ascii_chars)


def _locate_original_slice(body: str, transformed_text: str, *, search_cursor: int) -> tuple[int, int, str]:
    """Map splitter-normalized whitespace back to the parsed source text for exact citations."""

    exact_start = body.find(transformed_text, search_cursor)
    if exact_start < 0:
        exact_start = body.find(transformed_text)
    if exact_start >= 0:
        exact_end = exact_start + len(transformed_text)
        return exact_start, exact_end, body[exact_start:exact_end]

    tokens = re.findall(r"\S+", transformed_text)
    if tokens:
        pattern = re.compile(r"\s+".join(re.escape(token) for token in tokens), re.MULTILINE)
        match = pattern.search(body, max(0, search_cursor)) or pattern.search(body)
        if match is not None:
            return match.start(), match.end(), body[match.start():match.end()]

    fallback_start = max(0, min(search_cursor, len(body)))
    fallback_end = max(fallback_start, min(len(body), fallback_start + len(transformed_text)))
    return fallback_start, fallback_end, body[fallback_start:fallback_end] or transformed_text
