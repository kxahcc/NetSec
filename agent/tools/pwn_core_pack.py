from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import bounded_text, descriptor, workspace_path
from agent.tools.capability_packs import CapabilityPack
from agent.kernel.execution_limits import raise_if_deadline_expired


CORE_NOTE_BYTES_LIMIT = 8 * 1024 * 1024
CORE_PROGRAM_HEADER_LIMIT = 1024
CORE_SEGMENT_LIMIT = 512
CORE_THREAD_LIMIT = 32
CORE_MAPPING_LIMIT = 512
CORE_NOTE_TYPE_LIMIT = 128
_NT_PRSTATUS = 1
_NT_SIGINFO = 0x53494749
_NT_FILE = 0x46494C45
_PT_LOAD = 1
_PT_NOTE = 4
_MACHINES = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64"}
_SIGNALS = {
    2: "SIGINT",
    3: "SIGQUIT",
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    11: "SIGSEGV",
    13: "SIGPIPE",
    14: "SIGALRM",
    15: "SIGTERM",
}
_X86_64_REGISTERS = (
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
    "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags",
    "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs", "gs",
)
_X86_REGISTERS = (
    "ebx", "ecx", "edx", "esi", "edi", "ebp", "eax", "xds", "xes", "xfs",
    "xgs", "orig_eax", "eip", "xcs", "eflags", "esp", "xss",
)


def _read_at(handle, offset: int, size: int, file_size: int) -> bytes:
    if offset < 0 or size <= 0 or offset + size > file_size:
        return b""
    handle.seek(offset)
    return handle.read(size)


def _hex(value: int) -> str:
    return f"0x{value:x}"


def _decode_registers(
    architecture: str,
    desc: bytes,
    *,
    is_64bit: bool,
) -> dict[str, str]:
    registers: dict[str, str] = {}
    if architecture == "x86_64" and len(desc) >= 112 + len(_X86_64_REGISTERS) * 8:
        values = struct.unpack_from("<27Q", desc, 112)
        registers = {name: _hex(value) for name, value in zip(_X86_64_REGISTERS, values, strict=True)}
    elif architecture == "aarch64" and len(desc) >= 112 + 34 * 8:
        values = struct.unpack_from("<34Q", desc, 112)
        registers = {f"x{index}": _hex(values[index]) for index in range(31)}
        registers.update({"sp": _hex(values[31]), "pc": _hex(values[32]), "pstate": _hex(values[33])})
    elif architecture == "x86" and len(desc) >= 72 + len(_X86_REGISTERS) * 4:
        values = struct.unpack_from("<17I", desc, 72)
        registers = {name: _hex(value) for name, value in zip(_X86_REGISTERS, values, strict=True)}
    elif not is_64bit:
        registers = {}
    return registers


def _register_bytes_required(architecture: str, *, is_64bit: bool) -> int | None:
    if architecture == "x86_64" and is_64bit:
        return 112 + len(_X86_64_REGISTERS) * 8
    if architecture == "aarch64" and is_64bit:
        return 112 + 34 * 8
    if architecture == "x86" and not is_64bit:
        return 72 + len(_X86_REGISTERS) * 4
    return None


def _parse_prstatus(
    desc: bytes,
    *,
    architecture: str,
    is_64bit: bool,
) -> dict[str, Any]:
    word = 8 if is_64bit else 4
    current_signal = struct.unpack_from("<h", desc, 12)[0] if len(desc) >= 14 else 0
    pid_offset = 32 if is_64bit else 24
    pid = struct.unpack_from("<i", desc, pid_offset)[0] if len(desc) >= pid_offset + 4 else 0
    registers = _decode_registers(architecture, desc, is_64bit=is_64bit)
    required = _register_bytes_required(architecture, is_64bit=is_64bit)
    malformed = required is not None and len(desc) < required
    if registers:
        register_decoder = "supported"
    elif malformed:
        register_decoder = "malformed_prstatus"
    else:
        register_decoder = "unsupported_architecture"
    return {
        "pid": pid,
        "current_signal": current_signal,
        "current_signal_name": _SIGNALS.get(current_signal, f"SIG{current_signal}"),
        "registers": registers,
        "register_decoder": register_decoder,
        "malformed": malformed,
        "description_bytes": len(desc),
        "word_size": word,
    }


def _parse_siginfo(desc: bytes, *, is_64bit: bool) -> tuple[dict[str, Any] | None, bool]:
    if len(desc) < 16:
        return None, True
    signo, errno, code = struct.unpack_from("<iii", desc, 0)
    address_offset = 16 if is_64bit else 12
    if len(desc) >= address_offset + (8 if is_64bit else 4):
        fault = struct.unpack_from("<Q" if is_64bit else "<I", desc, address_offset)[0]
    else:
        fault = None
    return (
        {
            "signal": signo,
            "signal_name": _SIGNALS.get(signo, f"SIG{signo}"),
            "errno": errno,
            "code": code,
            "fault_address": _hex(fault) if fault is not None else "",
            "fault_address_value": fault,
        },
        False,
    )


def _parse_nt_file(desc: bytes, *, is_64bit: bool) -> tuple[list[dict[str, Any]], bool]:
    word_format = "Q" if is_64bit else "I"
    word_size = 8 if is_64bit else 4
    if len(desc) < word_size * 2:
        return [], True
    count, page_size = struct.unpack_from(f"<{word_format * 2}", desc, 0)
    if count > CORE_MAPPING_LIMIT * 4:
        return [], True
    table_end = word_size * (2 + count * 3)
    if table_end > len(desc):
        return [], True
    raw_names = desc[table_end:].split(b"\x00", count)
    names = [
        bounded_text(item.decode("utf-8", "replace"), 1024)
        for item in raw_names[:count]
    ]
    missing_names = len(raw_names) < count or any(
        not item for item in raw_names[:count]
    )
    mappings: list[dict[str, Any]] = []
    for index in range(min(count, CORE_MAPPING_LIMIT)):
        start, end, file_offset = struct.unpack_from(
            f"<{word_format * 3}", desc, word_size * 2 + index * word_size * 3
        )
        mappings.append(
            {
                "start": _hex(start),
                "end": _hex(end),
                "start_value": start,
                "end_value": end,
                "file_offset": _hex(file_offset),
                "page_size": page_size,
                "path": names[index] if index < len(names) else "",
            }
        )
    return mappings, bool(count > CORE_MAPPING_LIMIT or missing_names)


def _parse_notes(
    data: bytes,
    *,
    endian: str,
    architecture: str,
    is_64bit: bool,
) -> dict[str, Any]:
    threads: list[dict[str, Any]] = []
    signal_info: dict[str, Any] | None = None
    mappings: list[dict[str, Any]] = []
    note_counts: Counter[str] = Counter()
    truncated = False
    position = 0
    while position + 12 <= len(data):
        if position % 4096 == 0:
            raise_if_deadline_expired()
        namesz, descsz, note_type = struct.unpack_from(endian + "III", data, position)
        name_start = position + 12
        name_end = name_start + namesz
        desc_start = (name_end + 3) & ~3
        desc_end = desc_start + descsz
        if desc_end > len(data):
            truncated = True
            break
        name = data[name_start:name_end].split(b"\x00", 1)[0].decode("ascii", "replace")
        desc = data[desc_start:desc_end]
        if name.upper() == "CORE" or name.upper() == "LINUX":
            note_key = str(note_type)
            if note_key in note_counts or len(note_counts) < CORE_NOTE_TYPE_LIMIT:
                note_counts[note_key] += 1
            else:
                truncated = True
            if note_type == _NT_PRSTATUS:
                if len(threads) < CORE_THREAD_LIMIT:
                    thread = _parse_prstatus(
                        desc,
                        architecture=architecture,
                        is_64bit=is_64bit,
                    )
                    threads.append(thread)
                    truncated = truncated or bool(thread["malformed"])
                else:
                    truncated = True
            elif note_type == _NT_SIGINFO:
                signal_info, malformed = _parse_siginfo(desc, is_64bit=is_64bit)
                truncated = truncated or malformed
            elif note_type == _NT_FILE:
                parsed_mappings, mapping_truncated = _parse_nt_file(desc, is_64bit=is_64bit)
                remaining = max(0, CORE_MAPPING_LIMIT - len(mappings))
                mappings.extend(parsed_mappings[:remaining])
                if len(parsed_mappings) > remaining:
                    mapping_truncated = True
                truncated = truncated or mapping_truncated
        position = (desc_end + 3) & ~3
    return {
        "threads": threads,
        "siginfo": signal_info,
        "file_mappings": mappings,
        "note_counts": dict(note_counts),
        "truncated": truncated,
    }


def inspect_core(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    path = workspace_path(workspace, arguments.get("path"), required=True)
    assert path is not None
    if not path.is_file():
        raise CapabilityArgumentError("core path must be a workspace file")
    file_size = path.stat().st_size
    with path.open("rb") as header_handle:
        header = _read_at(header_handle, 0, 64, file_size)
    if len(header) < 52 or header[:4] != b"\x7fELF":
        raise CapabilityArgumentError("core input is not an ELF file")
    elf_class = header[4]
    encoding = header[5]
    if elf_class not in {1, 2} or encoding not in {1, 2}:
        raise CapabilityArgumentError("ELF class or endianness is unsupported")
    is_64bit = elf_class == 2
    endian = "<" if encoding == 1 else ">"
    if is_64bit:
        if len(header) < 64:
            raise CapabilityArgumentError("ELF64 header is truncated")
        elf_type, machine, version, entry, program_offset, _section_offset, _flags, _ehsize, program_entry_size, program_count, *_rest = struct.unpack_from(endian + "HHIQQQIHHHHHH", header, 16)
    else:
        elf_type, machine, version, entry, program_offset, _section_offset, _flags, _ehsize, program_entry_size, program_count, *_rest = struct.unpack_from(endian + "HHIIIIIHHHHHH", header, 16)
    if elf_type != 4:
        raise CapabilityArgumentError("ELF file is not a core dump (ET_CORE)")
    architecture = _MACHINES.get(machine, f"machine_{machine}")
    required_program_size = 56 if is_64bit else 32
    if program_count and (
        program_entry_size < required_program_size
        or program_offset + program_count * program_entry_size > file_size
    ):
        raise CapabilityArgumentError("ELF program header table is truncated or invalid")
    if program_count > CORE_PROGRAM_HEADER_LIMIT:
        program_count = CORE_PROGRAM_HEADER_LIMIT
        truncated_headers = True
    else:
        truncated_headers = False
    segments: list[dict[str, Any]] = []
    note_blobs: list[bytes] = []
    note_bytes_used = 0
    note_truncated = False
    segment_truncated = False
    with path.open("rb") as handle:
        for index in range(program_count):
            raise_if_deadline_expired()
            offset = program_offset + index * program_entry_size
            raw = _read_at(handle, offset, program_entry_size, file_size)
            if len(raw) < program_entry_size:
                raise CapabilityArgumentError("ELF program header table is truncated")
            if is_64bit:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = struct.unpack(endian + "IIQQQQQQ", raw)
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack(endian + "IIIIIIII", raw)
            if p_type == _PT_LOAD:
                if len(segments) < CORE_SEGMENT_LIMIT:
                    segments.append(
                        {
                            "index": index,
                            "vaddr": _hex(p_vaddr),
                            "memsz": p_memsz,
                            "filesz": p_filesz,
                            "offset": p_offset,
                            "flags": p_flags,
                            "permissions": ("r" if p_flags & 4 else "-") + ("w" if p_flags & 2 else "-") + ("x" if p_flags & 1 else "-"),
                        }
                    )
                else:
                    segment_truncated = True
            elif p_type == _PT_NOTE:
                remaining = max(0, CORE_NOTE_BYTES_LIMIT - note_bytes_used)
                if p_filesz > remaining or p_filesz > 2 * 1024 * 1024:
                    note_truncated = True
                    size_to_read = min(remaining, 2 * 1024 * 1024)
                else:
                    size_to_read = p_filesz
                blob = _read_at(handle, p_offset, size_to_read, file_size)
                if len(blob) != size_to_read or p_offset + size_to_read > file_size:
                    note_truncated = True
                note_blobs.append(blob)
                note_bytes_used += len(blob)
    notes_combined = b"".join(note_blobs)
    notes = _parse_notes(
        notes_combined,
        endian=endian,
        architecture=architecture,
        is_64bit=is_64bit,
    )
    primary = notes["threads"][0] if notes["threads"] else None
    fault_address = (notes["siginfo"] or {}).get("fault_address_value")
    stack_value = None
    if primary:
        stack_key = "sp" if architecture == "aarch64" else "rsp" if is_64bit else "esp"
        stack_hex = primary["registers"].get(stack_key)
        stack_value = int(stack_hex, 16) if stack_hex else None
    def in_mapping(value: int | None) -> bool:
        return value is not None and any(
            mapping["start_value"] <= value < mapping["end_value"]
            for mapping in notes["file_mappings"]
        )
    return {
        "kind": "pwn_elf_core",
        "status": "ok",
        "summary": (
            f"{architecture} ELF core with {len(notes['threads'])} thread note(s), "
            f"{len(notes['file_mappings'])} mapped file(s) and signal "
            f"{(notes['siginfo'] or {}).get('signal_name', 'unknown')}"
        ),
        "payload": {
            "source": f"workspace:{path.relative_to(workspace.resolve()).as_posix()}",
            "size": file_size,
            "elf_class": "ELF64" if is_64bit else "ELF32",
            "endianness": "little" if endian == "<" else "big",
            "architecture": architecture,
            "entry": _hex(entry),
            "segments": segments,
            "threads": notes["threads"],
            "siginfo": notes["siginfo"],
            "file_mappings": notes["file_mappings"],
            "note_counts": notes["note_counts"],
            "facts": {
                "signal": (notes["siginfo"] or {}).get("signal_name", ""),
                "fault_address_in_file_mapping": in_mapping(fault_address),
                "stack_pointer_in_file_mapping": in_mapping(stack_value),
                "register_decoder": primary["register_decoder"] if primary else "no_prstatus",
            },
            "limits": {
                "note_bytes": CORE_NOTE_BYTES_LIMIT,
                "program_headers": CORE_PROGRAM_HEADER_LIMIT,
                "segments": CORE_SEGMENT_LIMIT,
                "threads": CORE_THREAD_LIMIT,
                "file_mappings": CORE_MAPPING_LIMIT,
            },
            "truncated": bool(
                truncated_headers
                or segment_truncated
                or note_truncated
                or notes["truncated"]
            ),
        },
    }


def build_pwn_core_pack(workspace: Path) -> CapabilityPack:
    def handler(arguments, task, provider):
        del task, provider
        return inspect_core(arguments, workspace)

    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="pwn-core",
            domains=("binary", "pwn", "crash", "elf", "core-dump"),
            description="Read-only ELF core-dump notes, registers, signal and file mapping inspection.",
            capabilities=(
                descriptor(
                    "pwn.core.inspect",
                    ("binary", "pwn", "crash", "elf", "core-dump"),
                    "Inspect ELF core PT_LOAD/PT_NOTE data for PRSTATUS registers, SIGINFO fault details and NT_FILE mappings without declaring exploitability.",
                    input_schema={
                        "path": {"type": "string", "required": True},
                    },
                ),
            ),
        ),
        {},
        capability_handlers={
            "pwn.core.inspect": {CapabilityProviderKind.PYTHON_RUNTIME: handler},
        },
    )
