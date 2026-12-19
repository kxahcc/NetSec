from __future__ import annotations

import math
import struct
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.tools.capability_pack_support import descriptor, load_binary_input
from agent.tools.capability_packs import CapabilityPack


_COFF_CHARACTERISTICS = {
    0x0001: "relocs_stripped",
    0x0002: "executable_image",
    0x0004: "line_nums_stripped",
    0x0008: "local_syms_stripped",
    0x0020: "large_address_aware",
    0x0100: "32bit_machine",
    0x0200: "debug_stripped",
    0x1000: "system",
    0x2000: "dll",
}
_DLL_CHARACTERISTICS = {
    0x0020: "high_entropy_va",
    0x0040: "dynamic_base",
    0x0080: "force_integrity",
    0x0100: "nx_compat",
    0x0200: "no_isolation",
    0x0400: "no_seh",
    0x0800: "no_bind",
    0x1000: "appcontainer",
    0x2000: "wdm_driver",
    0x4000: "guard_cf",
    0x8000: "terminal_server_aware",
}
_SECTION_CHARACTERISTICS = {
    0x00000020: "contains_code",
    0x00000040: "contains_initialized_data",
    0x00000080: "contains_uninitialized_data",
    0x02000000: "discardable",
    0x20000000: "execute",
    0x40000000: "read",
    0x80000000: "write",
}
_PE_MACHINES = {
    0x014C: "x86",
    0x0166: "mips_r4000",
    0x01A2: "sh3",
    0x01C0: "arm",
    0x01C4: "armnt",
    0x01F0: "powerpc",
    0x0200: "ia64",
    0x8664: "x86_64",
    0xAA64: "arm64",
    0x5032: "riscv32",
    0x5064: "riscv64",
}
_PE_DIRECTORIES = (
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "base_relocation",
    "debug",
    "architecture",
    "global_pointer",
    "tls",
    "load_config",
    "bound_import",
    "import_address_table",
    "delay_import",
    "clr_runtime",
    "reserved",
)
_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    18: "powerpc",
    0x01000012: "powerpc64",
}
_MACHO_FILETYPES = {
    1: "object",
    2: "execute",
    3: "fvmlib",
    4: "core",
    5: "preload",
    6: "dylib",
    7: "dylinker",
    8: "bundle",
    9: "dylib_stub",
    10: "dsym",
    11: "kext_bundle",
    12: "fileset",
}
_MACHO_FLAGS = {
    0x1: "no_undefs",
    0x2: "incrlink",
    0x4: "dyldlink",
    0x8: "bindatload",
    0x10: "prebind",
    0x20: "split_segs",
    0x40: "lazy_init",
    0x80: "twolevel",
    0x100: "force_flat",
    0x200: "nomultidefs",
    0x400: "nofixprebinding",
    0x800: "prebindable",
    0x1000: "allmodsbound",
    0x2000: "subsections_via_symbols",
    0x4000: "canonical",
    0x8000: "weak_defines",
    0x10000: "forces_weak_defines",
    0x200000: "pie",
    0x400000: "dead_strippable_dylib",
    0x800000: "has_tlv_descriptors",
}
_MACHO_LOAD_DYLIBS = {
    0x0000000C: "load_dylib",
    0x0000000D: "id_dylib",
    0x80000018: "load_weak_dylib",
    0x8000001F: "reexport_dylib",
    0x80000023: "load_upward_dylib",
}
MACHO_SEGMENT_LIMIT = 128
MACHO_SECTION_LIMIT = 1024
MACHO_DYLIB_LIMIT = 512
MACHO_RPATH_LIMIT = 256


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    size = len(data)
    return round(
        -sum((count / size) * math.log2(count / size) for count in counts.values()),
        4,
    )


def _flags(value: int, mapping: Mapping[int, str]) -> list[str]:
    return [name for bit, name in mapping.items() if value & bit]


def _read(fmt: str, data: bytes, offset: int) -> tuple[Any, ...] | None:
    size = struct.calcsize(fmt)
    if offset < 0 or offset + size > len(data):
        return None
    return struct.unpack_from(fmt, data, offset)


def _timestamp_utc(timestamp: int) -> str:
    if not timestamp:
        return ""
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _decode_c_string(data: bytes, start: int, limit: int) -> str:
    if start < 0 or start >= len(data) or limit <= start:
        return ""
    end = min(len(data), limit, start + 4096)
    raw = data[start:end].split(b"\x00", 1)[0]
    return raw.decode("utf-8", "replace")


def _parse_pe(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "format": "pe",
        "recognized": data.startswith(b"MZ"),
        "valid": False,
        "errors": [],
        "truncated": False,
    }
    if not result["recognized"]:
        result["errors"].append("missing MZ DOS signature")
        return result
    if len(data) < 0x40:
        result["errors"].append("truncated DOS header")
        return result
    e_lfanew = _read("<I", data, 0x3C)
    if e_lfanew is None:
        result["errors"].append("missing PE header offset")
        return result
    pe_offset = int(e_lfanew[0])
    if pe_offset < 0 or pe_offset + 24 > len(data):
        result["errors"].append("PE header offset is outside the file")
        return result
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        result["errors"].append("missing PE signature")
        return result
    machine, sections_count, timestamp, pointer_symbols, symbol_count, optional_size, characteristics = _read(
        "<HHIIIHH", data, pe_offset + 4
    ) or (0, 0, 0, 0, 0, 0, 0)
    result.update(
        {
            "pe_offset": pe_offset,
            "machine": _PE_MACHINES.get(machine, f"0x{machine:04x}"),
            "section_count": sections_count,
            "timestamp": timestamp,
            "timestamp_utc": _timestamp_utc(timestamp),
            "symbol_table_offset": pointer_symbols,
            "symbol_count": symbol_count,
            "optional_header_size": optional_size,
            "characteristics": _flags(characteristics, _COFF_CHARACTERISTICS),
        }
    )
    optional_offset = pe_offset + 24
    if optional_size and optional_offset + min(optional_size, 2) <= len(data):
        magic_values = _read("<H", data, optional_offset)
        magic = int(magic_values[0]) if magic_values else 0
        pe64 = magic == 0x20B
        pe32 = magic == 0x10B
        result["optional_header_magic"] = {
            0x10B: "pe32",
            0x20B: "pe32_plus",
            0x107: "rom",
        }.get(magic, f"0x{magic:04x}")
        if pe32 or pe64:
            entry = _read("<I", data, optional_offset + 16)
            image_base = _read(
                "<I" if pe32 else "<Q",
                data,
                optional_offset + (28 if pe32 else 24),
            )
            image_size = _read("<I", data, optional_offset + 56)
            headers_size = _read("<I", data, optional_offset + 60)
            subsystem = _read("<H", data, optional_offset + 68)
            dll_characteristics = _read("<H", data, optional_offset + 70)
            directory_count = _read(
                "<I", data, optional_offset + (92 if pe32 else 108)
            )
            directory_offset = optional_offset + (96 if pe32 else 112)
            result.update(
                {
                    "entry_point_rva": int(entry[0]) if entry else None,
                    "image_base": int(image_base[0]) if image_base else None,
                    "image_size": int(image_size[0]) if image_size else None,
                    "headers_size": int(headers_size[0]) if headers_size else None,
                    "subsystem": int(subsystem[0]) if subsystem else None,
                    "dll_characteristics": _flags(
                        int(dll_characteristics[0]) if dll_characteristics else 0,
                        _DLL_CHARACTERISTICS,
                    ),
                }
            )
            directories: list[dict[str, Any]] = []
            raw_directory_count = int(directory_count[0]) if directory_count else 0
            if raw_directory_count > 16:
                result["truncated"] = True
            count = min(raw_directory_count, 16)
            for index in range(count):
                entry_values = _read("<II", data, directory_offset + index * 8)
                if entry_values is None:
                    result["errors"].append("truncated PE data directory table")
                    break
                rva, size = entry_values
                if rva or size:
                    directories.append(
                        {
                            "name": (
                                _PE_DIRECTORIES[index]
                                if index < len(_PE_DIRECTORIES)
                                else f"directory_{index}"
                            ),
                            "rva": rva,
                            "size": size,
                        }
                    )
            result["data_directories"] = directories
            result["is_dotnet"] = any(item["name"] == "clr_runtime" for item in directories)
    else:
        result["errors"].append("PE optional header is missing or truncated")

    section_offset = optional_offset + optional_size
    section_entries: list[dict[str, Any]] = []
    if sections_count > 96:
        result["truncated"] = True
    if section_offset + min(sections_count, 96) * 40 > len(data):
        result["errors"].append("PE section table is truncated")
    for index in range(min(sections_count, 96)):
        entry_offset = section_offset + index * 40
        name_values = _read("<8s", data, entry_offset)
        values = _read("<IIIIIIHHI", data, entry_offset + 8)
        if name_values is None or values is None:
            break
        name = name_values[0].split(b"\x00", 1)[0].decode("utf-8", "replace")
        virtual_size, virtual_address, raw_size, raw_pointer, reloc_pointer, line_pointer, reloc_count, line_count, flags = values
        del line_pointer, reloc_count, line_count
        raw = b""
        if raw_size:
            if raw_pointer >= len(data) or raw_pointer + raw_size > len(data):
                message = "PE section raw data exceeds file bounds"
                if message not in result["errors"]:
                    result["errors"].append(message)
            else:
                raw = data[raw_pointer : raw_pointer + raw_size]
        section_entries.append(
            {
                "name": name,
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "raw_pointer": raw_pointer,
                "relocation_pointer": reloc_pointer,
                "entropy": _entropy(raw[: min(len(raw), 1024 * 1024)]),
                "flags": _flags(flags, _SECTION_CHARACTERISTICS),
            }
        )
    result["sections"] = section_entries
    result["valid"] = not result["errors"]
    return result


def _version(value: int) -> str:
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _parse_macho_thin(data: bytes, *, base_offset: int = 0, depth: int = 0) -> dict[str, Any]:
    magic = data[:4]
    formats = {
        b"\xfe\xed\xfa\xce": (">", False),
        b"\xce\xfa\xed\xfe": ("<", False),
        b"\xfe\xed\xfa\xcf": (">", True),
        b"\xcf\xfa\xed\xfe": ("<", True),
    }
    if magic not in formats:
        return {
            "format": "mach-o",
            "recognized": False,
            "valid": False,
            "errors": ["unknown Mach-O magic"],
        }
    endian, is64 = formats[magic]
    header_size = 32 if is64 else 28
    header_format = endian + "IIIIIII" + ("I" if is64 else "")
    header = _read(header_format, data, 0)
    if header is None:
        return {
            "format": "mach-o",
            "recognized": True,
            "valid": False,
            "errors": ["truncated Mach-O header"],
        }
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = header[1:7]
    result: dict[str, Any] = {
        "format": "mach-o",
        "recognized": True,
        "valid": False,
        "endianness": "little" if endian == "<" else "big",
        "bits": 64 if is64 else 32,
        "cputype": _MACHO_CPUS.get(cputype, f"0x{cputype:08x}"),
        "cpusubtype": cpusubtype,
        "filetype": _MACHO_FILETYPES.get(filetype, str(filetype)),
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "flags": _flags(flags, _MACHO_FLAGS),
        "segments": [],
        "sections": [],
        "dylibs": [],
        "rpaths": [],
        "errors": [],
        "truncated": False,
        "file_offset": base_offset,
    }
    if depth > 1:
        result["errors"].append("Mach-O nesting is too deep")
        return result
    command_offset = header_size
    command_end = min(len(data), header_size + sizeofcmds)
    parsed_commands = 0
    for _ in range(min(ncmds, 4096)):
        command = _read(endian + "II", data, command_offset)
        if command is None:
            result["errors"].append("truncated Mach-O load command header")
            break
        command_type, command_size = command
        if command_size < 8 or command_offset + command_size > command_end:
            result["errors"].append("invalid Mach-O load command size")
            break
        parsed_commands += 1
        command_slice = data[command_offset : command_offset + command_size]
        if command_type in {0x1, 0x19}:
            is_segment64 = command_type == 0x19
            if command_size < (72 if is_segment64 else 56):
                result["errors"].append("truncated Mach-O segment command")
            else:
                segment_name = command_slice[8:24].split(b"\x00", 1)[0].decode("utf-8", "replace")
                if is_segment64:
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = _read(
                        endian + "QQQQIIII", data, command_offset + 24
                    ) or (0, 0, 0, 0, 0, 0, 0, 0)
                    sections_offset = command_offset + 72
                    section_size = 80
                    section_format = endian + "16s16sQQIIIIIIII"
                else:
                    vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = _read(
                        endian + "IIIIIIII", data, command_offset + 24
                    ) or (0, 0, 0, 0, 0, 0, 0, 0)
                    sections_offset = command_offset + 56
                    section_size = 68
                    section_format = endian + "16s16sIIIIIIIII"
                if len(result["segments"]) >= MACHO_SEGMENT_LIMIT:
                    result["truncated"] = True
                else:
                    result["segments"].append(
                        {
                            "name": segment_name,
                            "vmaddr": vmaddr,
                            "vmsize": vmsize,
                            "fileoff": fileoff,
                            "filesize": filesize,
                            "maxprot": maxprot,
                            "initprot": initprot,
                            "nsects": nsects,
                            "flags": segflags,
                        }
                    )
                if nsects > 256:
                    result["truncated"] = True
                for index in range(min(nsects, 256)):
                    if len(result["sections"]) >= MACHO_SECTION_LIMIT:
                        result["truncated"] = True
                        break
                    section_offset = sections_offset + index * section_size
                    section = _read(section_format, data, section_offset)
                    if section is None or section_offset + section_size > command_offset + command_size:
                        result["errors"].append("truncated Mach-O section entry")
                        break
                    sectname = section[0].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    segname = section[1].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    if is_segment64:
                        addr, size, offset, align, reloff, nreloc, sectflags = section[2:9]
                    else:
                        addr, size, offset, align, reloff, nreloc, sectflags = section[2:9]
                    result["sections"].append(
                        {
                            "name": sectname,
                            "segment": segname,
                            "addr": addr,
                            "size": size,
                            "offset": offset,
                            "align": align,
                            "reloff": reloff,
                            "nreloc": nreloc,
                            "flags": sectflags,
                        }
                    )
        elif command_type in _MACHO_LOAD_DYLIBS:
            name_offset = _read(endian + "I", data, command_offset + 8)
            name_start = command_offset + (int(name_offset[0]) if name_offset else 0)
            if len(result["dylibs"]) >= MACHO_DYLIB_LIMIT:
                result["truncated"] = True
            else:
                result["dylibs"].append(
                    {
                        "kind": _MACHO_LOAD_DYLIBS[command_type],
                        "path": _decode_c_string(
                            data,
                            name_start,
                            command_offset + command_size,
                        ),
                    }
                )
        elif command_type in {0x0E, 0x0F}:
            name_offset = _read(endian + "I", data, command_offset + 8)
            name_start = command_offset + (int(name_offset[0]) if name_offset else 0)
            result["dylinker"] = _decode_c_string(
                data,
                name_start,
                command_offset + command_size,
            )
        elif command_type == 0x8000001C:
            path_offset = _read(endian + "I", data, command_offset + 8)
            path_start = command_offset + (int(path_offset[0]) if path_offset else 0)
            if len(result["rpaths"]) >= MACHO_RPATH_LIMIT:
                result["truncated"] = True
            else:
                result["rpaths"].append(
                    _decode_c_string(data, path_start, command_offset + command_size)
                )
        elif command_type == 0x80000028:
            main_values = _read(endian + "QQ", data, command_offset + 8)
            if main_values:
                result["entry"] = {
                    "entryoff": main_values[0],
                    "stacksize": main_values[1],
                }
        elif command_type == 0x1B and command_size >= 24:
            raw = command_slice[8:24]
            result["uuid"] = "-".join(
                (
                    raw[:4].hex(),
                    raw[4:6].hex(),
                    raw[6:8].hex(),
                    raw[8:10].hex(),
                    raw[10:].hex(),
                )
            )
        elif command_type == 0x1D:
            values = _read(endian + "II", data, command_offset + 8)
            if values:
                result["code_signature"] = {
                    "dataoff": values[0],
                    "datasize": values[1],
                }
        elif command_type == 0x2:
            values = _read(endian + "IIII", data, command_offset + 8)
            if values:
                result["symtab"] = {
                    "symoff": values[0],
                    "nsyms": values[1],
                    "stroff": values[2],
                    "strsize": values[3],
                }
        elif command_type == 0x32 and command_size >= 24:
            platform, minimum_os, sdk, tool_count = _read(
                endian + "IIII", data, command_offset + 8
            ) or (0, 0, 0, 0)
            result["build_version"] = {
                "platform": {
                    1: "macos",
                    2: "ios",
                    3: "tvos",
                    4: "watchos",
                    6: "maccatalyst",
                    7: "ios_simulator",
                    8: "tvos_simulator",
                    9: "watchos_simulator",
                }.get(platform, str(platform)),
                "min_os": _version(minimum_os),
                "sdk": _version(sdk),
                "tool_count": tool_count,
            }
        command_offset += command_size
    result["parsed_commands"] = parsed_commands
    if parsed_commands < ncmds:
        result["truncated"] = True
    result["valid"] = not result["errors"]
    return result


def _parse_macho(data: bytes) -> dict[str, Any]:
    fat_formats = {
        b"\xca\xfe\xba\xbe": (">", False),
        b"\xbe\xba\xfe\xca": ("<", False),
        b"\xca\xfe\xba\xbf": (">", True),
        b"\xbf\xba\xfe\xca": ("<", True),
    }
    magic = data[:4]
    if magic not in fat_formats:
        return _parse_macho_thin(data)
    endian, fat64 = fat_formats[magic]
    raw_count = _read(endian + "I", data, 4)
    count = int(raw_count[0]) if raw_count else 0
    if not 1 <= count <= 32:
        return {
            "format": "mach-o",
            "recognized": False,
            "valid": False,
            "errors": ["ambiguous fat Mach-O header"],
        }
    table_offset = 8
    entry_size = 32 if fat64 else 20
    slices: list[dict[str, Any]] = []
    for index in range(count):
        offset = table_offset + index * entry_size
        if fat64:
            values = _read(endian + "IIQQII", data, offset)
            if values is None:
                break
            cputype, cpusubtype, slice_offset, slice_size, align, _reserved = values
        else:
            values = _read(endian + "IIIII", data, offset)
            if values is None:
                break
            cputype, cpusubtype, slice_offset, slice_size, align = values
        if slice_offset + slice_size > len(data):
            slices.append(
                {
                    "cputype": _MACHO_CPUS.get(cputype, f"0x{cputype:08x}"),
                    "cpusubtype": cpusubtype,
                    "offset": slice_offset,
                    "size": slice_size,
                    "align": align,
                    "valid": False,
                    "errors": ["fat slice exceeds file bounds"],
                }
            )
            continue
        parsed = _parse_macho_thin(
            data[slice_offset : slice_offset + slice_size],
            base_offset=slice_offset,
            depth=1,
        )
        slices.append(
            {
                "cputype": _MACHO_CPUS.get(cputype, f"0x{cputype:08x}"),
                "cpusubtype": cpusubtype,
                "offset": slice_offset,
                "size": slice_size,
                "align": align,
                "slice": parsed,
            }
        )
    return {
        "format": "mach-o-fat",
        "recognized": True,
        "valid": len(slices) == count and all(item.get("slice", item).get("valid") for item in slices),
        "fat_bits": 64 if fat64 else 32,
        "endianness": "little" if endian == "<" else "big",
        "slice_count": len(slices),
        "slices": slices,
        "errors": [] if len(slices) == count else ["truncated fat architecture table"],
    }


def inspect_pe(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    data, source = load_binary_input(arguments, workspace, label="PE input")
    result = _parse_pe(data)
    result["source"] = source
    result["size"] = len(data)
    if not result["recognized"]:
        summary = "input does not contain a PE DOS signature"
    elif result["valid"]:
        summary = (
            f"PE {result.get('machine', 'unknown')} with "
            f"{len(result.get('sections', []))} section(s)"
        )
    else:
        summary = "PE structure parsed with errors: " + "; ".join(result["errors"][:3])
    return {"kind": "binary_pe", "status": "ok", "summary": summary, "payload": result}


def inspect_macho(arguments: Mapping[str, Any], workspace: Path) -> Mapping[str, Any]:
    data, source = load_binary_input(arguments, workspace, label="Mach-O input")
    result = _parse_macho(data)
    result["source"] = source
    result["size"] = len(data)
    if not result["recognized"]:
        summary = "input is not a recognized Mach-O binary"
    elif result.get("format") == "mach-o-fat":
        summary = f"fat Mach-O with {result.get('slice_count', 0)} slice(s)"
    elif result["valid"]:
        summary = (
            f"Mach-O {result.get('bits', 0)}-bit {result.get('cputype', 'unknown')} "
            f"{result.get('filetype', 'unknown')}"
        )
    else:
        summary = "Mach-O structure parsed with errors: " + "; ".join(result["errors"][:3])
    return {"kind": "binary_macho", "status": "ok", "summary": summary, "payload": result}


def build_binary_format_pack(workspace: Path) -> CapabilityPack:
    def pe_handler(arguments, task, provider):
        del task, provider
        return inspect_pe(arguments, workspace)

    def macho_handler(arguments, task, provider):
        del task, provider
        return inspect_macho(arguments, workspace)

    schema = {
        "path": {"type": "string", "required": False},
        "base64": {"type": "string", "required": False},
    }
    return CapabilityPack(
        CapabilityPackDefinition(
            pack_id="binary-formats",
            domains=("binary", "reverse", "pe", "mach-o"),
            description="Structured PE and Mach-O executable metadata inspection.",
            capabilities=(
                descriptor(
                    "binary.pe.inspect",
                    ("binary", "reverse", "pe"),
                    "Parse PE/COFF headers, optional header fields, data directories and sections.",
                    input_schema=schema,
                ),
                descriptor(
                    "binary.macho.inspect",
                    ("binary", "reverse", "mach-o"),
                    "Parse thin or fat Mach-O headers, segments, sections, dylibs, entry point, UUID and code-signature metadata.",
                    input_schema=schema,
                ),
            ),
        ),
        {},
        capability_handlers={
            "binary.pe.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: pe_handler,
            },
            "binary.macho.inspect": {
                CapabilityProviderKind.PYTHON_RUNTIME: macho_handler,
            },
        },
    )
