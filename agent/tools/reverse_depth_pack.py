"""Structured decompilation and libc/heap inspection providers for Reverse/Pwn."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityDescriptor,
    CapabilityPackDefinition,
    CapabilityProviderKind,
    EffectClass,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.execution_limits import raise_if_deadline_expired
from agent.tools.capability_output_files import (
    capability_output_path,
    write_bounded_zip,
    write_text_output,
)
from agent.tools.capability_pack_support import bounded_int, workspace_path
from agent.tools.capability_packs import CapabilityPack


GHIDRA_FUNCTION_LIMIT = 200
GHIDRA_PSEUDOCODE_CHARS = 12_000
GHIDRA_EXPORT_BYTES = 4 * 1024 * 1024
JADX_FILE_LIMIT = 500
JADX_SOURCE_CHARS = 12_000
JADX_ARCHIVE_MAX_BYTES = 64 * 1024 * 1024
JADX_ARCHIVE_MAX_FILES = 1000
LIBC_READ_LIMIT = 64 * 1024 * 1024
_SHA256_INPUT_LIMIT = 256 * 1024 * 1024
_LIBC_SYMBOL_NAMES = (
    "malloc",
    "free",
    "calloc",
    "realloc",
    "memalign",
    "posix_memalign",
    "__libc_malloc",
    "__libc_free",
    "__free_hook",
    "__malloc_hook",
    "__realloc_hook",
    "__memalign_hook",
    "system",
    "execve",
    "setcontext",
    "environ",
    "mmap",
    "munmap",
    "brk",
)
_JADX_CLASS = re.compile(
    r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][A-Za-z0-9_$]*)"
)
_JADX_PACKAGE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", re.MULTILINE)
_JADX_METHOD = re.compile(
    r"^[\t ]*(?:(?:public|protected|private|static|final|abstract|synchronized|native|default|strictfp)\s+)*"
    r"(?:<[^>]+>\s+)?[A-Za-z_$][A-Za-z0-9_$.<>\[\], ?]*\s+"
    r"([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^;{}]*\)\s*"
    r"(?:throws\s+[^;{]+)?(?:\{|;)",
    re.MULTILINE,
)
_JAVA_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "new",
        "try",
        "synchronized",
        "do",
        "else",
        "throw",
        "case",
    }
)
_GHIDRA_DECOMPILE_SCRIPT = r"""
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;

public class NetSecDecompileExport extends GhidraScript {
    public void run() throws Exception {
        String[] scriptArgs = getScriptArgs();
        if (scriptArgs.length < 2) {
            throw new IllegalArgumentException("output path and function limit are required");
        }
        String outputPath = scriptArgs[0];
        int maximum = Math.max(1, Math.min(200, Integer.parseInt(scriptArgs[1])));
        String filter = scriptArgs.length > 2 ? scriptArgs[2].toLowerCase() : "";
        FunctionManager functions = currentProgram.getFunctionManager();
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        int exported = 0;
        boolean truncated = false;
        try (PrintWriter output = new PrintWriter(
                new OutputStreamWriter(new FileOutputStream(outputPath), "UTF-8"))) {
            for (Function function : functions.getFunctions(true)) {
                if (function.isExternal()) {
                    continue;
                }
                String name = function.getName();
                String entry = function.getEntryPoint().toString();
                if (!filter.isEmpty()
                        && !name.toLowerCase().contains(filter)
                        && !entry.toLowerCase().contains(filter)) {
                    continue;
                }
                if (exported >= maximum) {
                    truncated = true;
                    break;
                }
                DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
                if (result == null || !result.decompileCompleted()
                        || result.getDecompiledFunction() == null) {
                    continue;
                }
                output.println("NETSEC_GHIDRA_BEGIN\t" + entry + "\t" + name);
                output.println(result.getDecompiledFunction().getC());
                output.println("NETSEC_GHIDRA_END");
                exported++;
            }
            if (truncated) {
                output.println("NETSEC_GHIDRA_TRUNCATED");
            }
        } finally {
            decompiler.dispose();
        }
    }
}
""".strip()


def _digest_file(path: Path) -> tuple[str, int, bool]:
    if path.stat().st_size > _SHA256_INPUT_LIMIT:
        raise CapabilityArgumentError(
            f"artifact exceeds {_SHA256_INPUT_LIMIT} byte analysis limit"
        )
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            raise_if_deadline_expired()
            total += len(chunk)
            digest.update(chunk)
    return digest.hexdigest(), total, False


def _bounded_file(
    workspace: Path,
    value: Any,
    *,
    label: str,
) -> tuple[Path, str]:
    path = workspace_path(workspace, value, required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError(f"{label} must be a regular workspace file")
    return path, path.relative_to(workspace.resolve()).as_posix()


def _ghidra_headless() -> str:
    configured = os.environ.get("NETSEC_GHIDRA_ANALYZE_HEADLESS", "").strip()
    if configured and Path(configured).is_file():
        return configured
    direct = shutil.which("analyzeHeadless")
    if direct:
        return direct
    ghidra = shutil.which("ghidra")
    candidates: list[Path] = []
    if ghidra:
        binary = Path(ghidra).resolve()
        candidates.extend(
            (
                binary.parent / "support" / "analyzeHeadless",
                binary.parent.parent / "support" / "analyzeHeadless",
            )
        )
    candidates.extend(
        (
            Path("/usr/share/ghidra/support/analyzeHeadless"),
            Path("/opt/ghidra/support/analyzeHeadless"),
        )
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return "analyzeHeadless"


def _ghidra_error(
    *,
    summary: str,
    source: str,
    detail: str = "",
    exit_code: int | None = None,
) -> Mapping[str, Any]:
    return {
        "kind": "binary_decompilation",
        "status": "error",
        "summary": summary[:1000],
        "payload": {
            "backend": "ghidra",
            "source": source,
            **({"exit_code": exit_code} if exit_code is not None else {}),
            **({"stderr": detail[:2000]} if detail else {}),
        },
    }


def _parse_ghidra_export(text: str) -> tuple[list[dict[str, Any]], bool]:
    functions: list[dict[str, Any]] = []
    truncated = "NETSEC_GHIDRA_TRUNCATED" in text
    start_marker = "NETSEC_GHIDRA_BEGIN\t"
    end_marker = "NETSEC_GHIDRA_END"
    cursor = 0
    while len(functions) < GHIDRA_FUNCTION_LIMIT:
        start = text.find(start_marker, cursor)
        if start < 0:
            break
        header_end = text.find("\n", start)
        if header_end < 0:
            truncated = True
            break
        header = text[start + len(start_marker) : header_end]
        parts = header.split("\t", 1)
        if len(parts) != 2:
            cursor = header_end + 1
            continue
        end = text.find(end_marker, header_end + 1)
        if end < 0:
            truncated = True
            pseudocode = text[header_end + 1 : header_end + 1 + GHIDRA_PSEUDOCODE_CHARS]
            next_cursor = len(text)
            block_truncated = True
        else:
            raw_code = text[header_end + 1 : end].strip("\r\n")
            pseudocode = raw_code[:GHIDRA_PSEUDOCODE_CHARS]
            block_truncated = len(raw_code) > len(pseudocode)
            next_cursor = end + len(end_marker)
        functions.append(
            {
                "entry_point": parts[0].strip()[:128],
                "name": parts[1].strip()[:512],
                "pseudocode": pseudocode,
                "pseudocode_truncated": block_truncated,
            }
        )
        truncated = truncated or block_truncated
        cursor = next_cursor
    return functions, truncated


def decompile_with_ghidra(
    arguments: Mapping[str, Any],
    workspace: Path,
    runner: Any,
) -> Mapping[str, Any]:
    target, source = _bounded_file(workspace, arguments.get("path"), label="binary path")
    maximum = bounded_int(
        arguments,
        "max_functions",
        default=32,
        minimum=1,
        maximum=GHIDRA_FUNCTION_LIMIT,
    )
    analysis_timeout = bounded_int(
        arguments,
        "analysis_timeout_seconds",
        default=120,
        minimum=10,
        maximum=600,
    )
    function_filter = str(arguments.get("function_filter") or "").strip()[:256]
    if function_filter.startswith("-") or any(
        ord(char) < 32 or ord(char) == 127 for char in function_filter
    ):
        raise CapabilityArgumentError(
            "function_filter must not start with '-' or contain control characters"
        )
    digest, size, _ = _digest_file(target)
    executable = _ghidra_headless()
    with tempfile.TemporaryDirectory(prefix="netsec-ghidra-") as raw_temp:
        temporary = Path(raw_temp)
        script_dir = temporary / "scripts"
        project_dir = temporary / "project"
        script_dir.mkdir()
        project_dir.mkdir()
        script = script_dir / "NetSecDecompileExport.java"
        script.write_text(_GHIDRA_DECOMPILE_SCRIPT, encoding="utf-8")
        export_path = temporary / "decompile.txt"
        project_name = f"netsec-{digest[:12]}"
        argv = [
            executable,
            str(project_dir),
            project_name,
            "-import",
            str(target),
            "-analysisTimeoutPerFile",
            str(analysis_timeout),
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "NetSecDecompileExport.java",
            str(export_path),
            str(maximum),
            function_filter,
            "-deleteProject",
        ]
        try:
            result = runner.run(argv, cwd=str(workspace))
        except OSError as exc:
            return _ghidra_error(
                summary=f"Ghidra headless is unavailable: {type(exc).__name__}",
                source=source,
                detail=str(exc),
            )
        exit_code = int(getattr(result, "exit_code", 1))
        stderr = str(getattr(result, "stderr", "") or "")
        stdout = str(getattr(result, "stdout", "") or "")
        if exit_code != 0:
            return _ghidra_error(
                summary=f"Ghidra headless failed with exit code {exit_code}",
                source=source,
                detail=(
                    f"stdout:\n{stdout[-1400:]}\n"
                    f"stderr:\n{stderr[-600:]}"
                ),
                exit_code=exit_code,
            )
        if not export_path.is_file():
            return _ghidra_error(
                summary="Ghidra headless completed without a decompilation export",
                source=source,
                detail=(
                    f"stdout:\n{stdout[-1400:]}\n"
                    f"stderr:\n{stderr[-600:]}"
                ),
                exit_code=exit_code,
            )
        if export_path.stat().st_size > GHIDRA_EXPORT_BYTES:
            raw = export_path.read_bytes()[:GHIDRA_EXPORT_BYTES].decode(
                "utf-8", errors="replace"
            )
            export_truncated = True
        else:
            raw = export_path.read_text(encoding="utf-8", errors="replace")
            export_truncated = False
    functions, parser_truncated = _parse_ghidra_export(raw)
    output = capability_output_path(
        workspace,
        "reverse.ghidra.decompile",
        arguments,
        suffix=".txt",
        label="decompile-output",
    )
    output_sha256, output_bytes, output_truncated = write_text_output(
        output,
        raw,
        maximum_bytes=GHIDRA_EXPORT_BYTES,
    )
    output_relative = output.relative_to(workspace.resolve()).as_posix()
    return {
        "kind": "binary_decompilation",
        "status": "ok",
        "summary": (
            f"Ghidra decompiled {len(functions)} function(s) from {source}; "
            f"analysis_timeout={analysis_timeout}s"
        ),
        "payload": {
            "backend": "ghidra",
            "source": source,
            "sha256": digest,
            "size": size,
            "functions": functions,
            "function_count": len(functions),
            "function_filter": function_filter,
            "analysis_timeout_seconds": analysis_timeout,
            "truncated": bool(export_truncated or parser_truncated),
            "output_path": output_relative,
            "output_sha256": output_sha256,
            "output_bytes": output_bytes,
            "output_truncated": output_truncated,
            "exit_code": exit_code,
            "stderr": stderr[-1000:],
        },
    }


def _java_declarations(text: str) -> tuple[list[str], list[dict[str, Any]]]:
    classes = sorted(dict.fromkeys(_JADX_CLASS.findall(text)))[:128]
    methods: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for match in _JADX_METHOD.finditer(text):
        name = match.group(1)
        if name in _JAVA_KEYWORDS:
            continue
        line = text.count("\n", 0, match.start()) + 1
        key = (name, line)
        if key in seen:
            continue
        seen.add(key)
        methods.append({"name": name[:256], "line": line})
        if len(methods) >= 256:
            break
    return classes, methods


def decompile_apk_with_jadx(
    arguments: Mapping[str, Any],
    workspace: Path,
    runner: Any,
) -> Mapping[str, Any]:
    target, source = _bounded_file(workspace, arguments.get("path"), label="APK/DEX path")
    maximum = bounded_int(
        arguments,
        "max_files",
        default=100,
        minimum=1,
        maximum=JADX_FILE_LIMIT,
    )
    include_resources = bool(arguments.get("include_resources", False))
    class_filter = str(arguments.get("class_filter") or "").strip().casefold()[:256]
    digest, size, _ = _digest_file(target)
    with tempfile.TemporaryDirectory(prefix="netsec-jadx-", dir=workspace) as raw_temp:
        output_dir = Path(raw_temp) / "out"
        argv = [shutil.which("jadx") or "jadx", "-d", str(output_dir), "--show-bad-code"]
        if not include_resources:
            argv.append("--no-res")
        argv.append(str(target))
        try:
            result = runner.run(argv, cwd=str(workspace))
        except OSError as exc:
            return {
                "kind": "mobile_decompilation",
                "status": "error",
                "summary": f"JADX is unavailable: {type(exc).__name__}",
                "payload": {"backend": "jadx", "source": source, "error": str(exc)[:1200]},
            }
        exit_code = int(getattr(result, "exit_code", 1))
        stdout = str(getattr(result, "stdout", "") or "")
        stderr = str(getattr(result, "stderr", "") or "")
        if exit_code != 0:
            return {
                "kind": "mobile_decompilation",
                "status": "error",
                "summary": f"JADX failed with exit code {exit_code}",
                "payload": {
                    "backend": "jadx",
                    "source": source,
                    "exit_code": exit_code,
                    "stderr": (stderr or stdout)[-2000:],
                },
            }
        sources: list[dict[str, Any]] = []
        resources: list[str] = []
        archive_entries: list[tuple[Path, str]] = []
        truncated = False
        if output_dir.exists():
            files = sorted(
                path
                for path in output_dir.rglob("*")
                if path.is_file()
            )
            for path in files:
                raise_if_deadline_expired()
                relative = path.relative_to(output_dir).as_posix()
                if path.suffix.casefold() == ".java":
                    if class_filter and class_filter not in relative.casefold():
                        continue
                    if len(sources) >= maximum:
                        truncated = True
                        continue
                    try:
                        text = path.read_text(encoding="utf-8", errors="replace")
                    except OSError as exc:
                        sources.append(
                            {
                                "path": relative,
                                "package": "",
                                "classes": [],
                                "methods": [],
                                "source": "",
                                "source_truncated": False,
                                "error": str(exc)[:400],
                            }
                        )
                        archive_entries.append(
                            (
                                path,
                                relative
                                if relative.startswith("sources/")
                                else f"sources/{relative}",
                            )
                        )
                        continue
                    package_match = _JADX_PACKAGE.search(text)
                    classes, methods = _java_declarations(text)
                    sources.append(
                        {
                            "path": relative,
                            "package": (
                                package_match.group(1)[:256]
                                if package_match
                                else ""
                            ),
                            "classes": classes,
                            "methods": methods,
                            "source": text[:JADX_SOURCE_CHARS],
                            "source_truncated": len(text) > JADX_SOURCE_CHARS,
                        }
                    )
                    archive_entries.append(
                        (
                            path,
                            relative
                            if relative.startswith("sources/")
                            else f"sources/{relative}",
                        )
                    )
                    truncated = truncated or len(text) > JADX_SOURCE_CHARS
                elif include_resources and len(resources) < maximum:
                    resources.append(relative)
                    archive_entries.append(
                        (
                            path,
                            relative
                            if relative.startswith("resources/")
                            else f"resources/{relative}",
                        )
                    )
        output = capability_output_path(
            workspace,
            "mobile.apk.decompile",
            arguments,
            suffix=".zip",
            label="apk-resources",
        )
        archive = write_bounded_zip(
            output,
            archive_entries,
            manifest={
                "backend": "jadx",
                "source": source,
                "sha256": digest,
                "size": size,
                "class_filter": class_filter,
                "include_resources": include_resources,
            },
            maximum_bytes=JADX_ARCHIVE_MAX_BYTES,
            maximum_files=JADX_ARCHIVE_MAX_FILES,
        )
        output_relative = output.relative_to(workspace.resolve()).as_posix()
        truncated = truncated or bool(archive.get("truncated"))
    class_count = sum(len(item.get("classes") or ()) for item in sources)
    method_count = sum(len(item.get("methods") or ()) for item in sources)
    return {
        "kind": "mobile_decompilation",
        "status": "ok",
        "summary": (
            f"JADX decompiled {len(sources)} source file(s), {class_count} class(es) "
            f"and {method_count} method declaration(s) from {source}"
        ),
        "payload": {
            "backend": "jadx",
            "source": source,
            "sha256": digest,
            "size": size,
            "files": sources,
            "resources": resources,
            "file_count": len(sources),
            "class_count": class_count,
            "method_count": method_count,
            "class_filter": class_filter,
            "include_resources": include_resources,
            "truncated": truncated,
            "output_path": output_relative,
            "output_archive": archive,
            "exit_code": exit_code,
            "stderr": stderr[-1000:],
        },
    }


def inspect_libc_heap_surface(
    arguments: Mapping[str, Any],
    workspace: Path,
    runner: Any,
) -> Mapping[str, Any]:
    target, source = _bounded_file(workspace, arguments.get("path"), label="ELF path")
    digest, size, _ = _digest_file(target)
    with target.open("rb") as stream:
        raw = stream.read(LIBC_READ_LIMIT)
    truncated = size > LIBC_READ_LIMIT
    latin = raw.decode("latin1", errors="ignore")
    versions = sorted(
        {
            match
            for match in re.findall(r"GLIBC_(\d+\.\d+(?:\.\d+)?)", latin)
        },
        key=lambda item: tuple(int(part) for part in item.split(".")),
    )[:64]
    latest = versions[-1] if versions else ""
    notes_text = ""
    symbols_text = ""
    tool_error = ""
    tool_output_truncated = False
    for command, label in ((["readelf", "-n", str(target)], "notes"), (["readelf", "-Ws", str(target)], "symbols")):
        try:
            result = runner.run(command, cwd=str(workspace))
        except OSError as exc:
            tool_error = f"{type(exc).__name__}: {exc}"
            break
        if int(getattr(result, "exit_code", 1)) != 0:
            tool_error = str(getattr(result, "stderr", "") or getattr(result, "stdout", ""))[:1000]
            continue
        tool_output_truncated = tool_output_truncated or bool(
            getattr(result, "stdout_truncated", False)
        )
        if label == "notes":
            notes_text = str(getattr(result, "stdout", "") or "")[:256_000]
        else:
            symbols_text = str(getattr(result, "stdout", "") or "")[:2_000_000]
    build_match = re.search(r"Build ID:\s*([0-9a-fA-F]+)", notes_text)
    build_id = build_match.group(1).casefold() if build_match else ""
    heap_symbols: dict[str, str] = {}
    for name in _LIBC_SYMBOL_NAMES:
        match = re.search(
            rf"\b{re.escape(name)}(?:@@[^\s]+)?\b",
            symbols_text,
        )
        if match:
            heap_symbols[name] = match.group(0)[:128]
    selected_fields = [
        line.strip()[:500]
        for line in symbols_text.splitlines()
        if any(re.search(rf"\b{re.escape(name)}(?:@|\b)", line) for name in _LIBC_SYMBOL_NAMES)
    ][:64]
    return {
        "kind": "pwn_heap_surface",
        "status": "ok" if not tool_error or heap_symbols or versions else "error",
        "summary": (
            f"inspected {source}: glibc={latest or 'unknown'}, "
            f"heap/control-flow symbols={len(heap_symbols)}"
        ),
        "payload": {
            "source": source,
            "sha256": digest,
            "size": size,
            "build_id": build_id,
            "glibc_version": latest,
            "glibc_versions": versions,
            "heap_symbols": heap_symbols,
            "symbol_declarations": selected_fields,
            "tool_error": tool_error,
            "tool_output_truncated": tool_output_truncated,
            "truncated": truncated,
        },
    }


def build_reverse_depth_pack(workspace: Path, *, process_runner: Any) -> CapabilityPack:
    def ghidra_handler(arguments, task, provider):
        del task, provider
        return decompile_with_ghidra(arguments, workspace, process_runner)

    def jadx_handler(arguments, task, provider):
        del task, provider
        return decompile_apk_with_jadx(arguments, workspace, process_runner)

    def libc_handler(arguments, task, provider):
        del task, provider
        return inspect_libc_heap_surface(arguments, workspace, process_runner)

    capabilities = (
        CapabilityDescriptor(
            capability_id="reverse.ghidra.decompile",
            domains=("reverse", "binary", "decompile"),
            description=(
                "Run bounded Ghidra headless analysis and return structured function "
                "pseudocode with entry points, truncation and backend provenance."
            ),
            input_schema={
                "path": {"type": "string", "required": True},
                "max_functions": {"type": "integer", "required": False, "minimum": 1, "maximum": GHIDRA_FUNCTION_LIMIT},
                "function_filter": {"type": "string", "required": False},
                "analysis_timeout_seconds": {"type": "integer", "required": False, "minimum": 10, "maximum": 600},
            },
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            supports_cleanup=False,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={"binary": "analyzeHeadless", "execution_timeout_seconds": 660},
        ),
        CapabilityDescriptor(
            capability_id="mobile.apk.decompile",
            domains=("reverse", "mobile", "android", "decompile"),
            description=(
                "Decompile APK, DEX, JAR or class inputs with JADX into bounded source "
                "files, package/class/method declarations and optional resource inventory."
            ),
            input_schema={
                "path": {"type": "string", "required": True},
                "max_files": {"type": "integer", "required": False, "minimum": 1, "maximum": JADX_FILE_LIMIT},
                "class_filter": {"type": "string", "required": False},
                "include_resources": {"type": "boolean", "required": False},
            },
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            supports_cleanup=False,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={"binary": "jadx", "execution_timeout_seconds": 180},
        ),
        CapabilityDescriptor(
            capability_id="pwn.libc.inspect",
            domains=("pwn", "binary", "heap", "libc"),
            description=(
                "Inspect an ELF libc/binary for glibc versions, build ID and heap, hook "
                "or control-flow symbols relevant to model-led exploit development."
            ),
            input_schema={"path": {"type": "string", "required": True}},
            scope_type="workspace",
            effect_class=EffectClass.READ_ONLY,
            supports_cleanup=False,
            risk="low",
            provider_chain=(CapabilityProviderKind.PYTHON_RUNTIME,),
            metadata={"binary": "readelf"},
        ),
    )
    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="reverse-depth",
            domains=("reverse", "pwn", "binary", "decompile", "mobile"),
            description="High-fidelity structured decompilation and libc/heap inspection providers.",
            capabilities=capabilities,
        ),
        {},
        capability_handlers={
            "reverse.ghidra.decompile": {
                CapabilityProviderKind.PYTHON_RUNTIME: ghidra_handler,
            },
            "mobile.apk.decompile": {
                CapabilityProviderKind.PYTHON_RUNTIME: jadx_handler,
            },
            "pwn.libc.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: libc_handler,
            },
        },
    )


__all__ = [
    "build_reverse_depth_pack",
    "decompile_apk_with_jadx",
    "decompile_with_ghidra",
    "inspect_libc_heap_surface",
]
