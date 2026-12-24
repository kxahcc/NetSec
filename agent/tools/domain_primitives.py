from __future__ import annotations

import base64
import gzip
import hashlib
import io
import math
import re
import tarfile
import zipfile
import zlib
from collections import Counter
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote, unquote_to_bytes

from agent.kernel.arguments import CapabilityArgumentError
from netsec_runtime_v3_contracts import CapabilityProviderKind


_MAX_INPUT_BYTES = 32 * 1024 * 1024
_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_PRINTABLE_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_FLAG_PATTERNS = (
    re.compile(rb"(?i)\b[a-z][a-z0-9_]{1,31}\{[^\r\n{}]{1,256}\}"),
    re.compile(rb"(?i)\bflag(?:\s*[:=]\s*)([a-z0-9_!@#$%^&*()+=:;,.?/\\-]{4,256})"),
)


def _read_bytes(arguments: Mapping[str, Any]) -> bytes:
    body = arguments.get("data")
    if body is not None:
        if isinstance(body, str):
            data = body.encode("utf-8")
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            raise CapabilityArgumentError("input data must be text or bytes")
    elif arguments.get("base64"):
        try:
            data = base64.b64decode(str(arguments["base64"]), validate=True)
        except (TypeError, ValueError) as exc:
            raise CapabilityArgumentError("base64 input is invalid") from exc
    else:
        raw_path = str(arguments.get("path") or "").strip()
        if not raw_path:
            raise CapabilityArgumentError(
                "input requires data, base64, or a workspace file path"
            )
        path = Path(raw_path)
        try:
            if path.is_dir():
                raise CapabilityArgumentError(
                    "input path is a directory; use discovery.source.index to enumerate a workspace directory"
                )
            data = path.read_bytes()
        except CapabilityArgumentError:
            raise
        except FileNotFoundError as exc:
            raise CapabilityArgumentError("input path does not exist") from exc
        except OSError as exc:
            raise CapabilityArgumentError(
                f"input path could not be read: {type(exc).__name__}"
            ) from exc
    if len(data) > _MAX_INPUT_BYTES:
        raise CapabilityArgumentError(
            f"input exceeds {_MAX_INPUT_BYTES} bytes"
        )
    return data


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(
        -sum((count / length) * math.log2(count / length) for count in counts.values()),
        4,
    )


def _xor_key(value: Any) -> bytes:
    if isinstance(value, int) or str(value).lstrip("-").isdigit():
        number = int(value)
        if not 0 <= number <= 255:
            raise ValueError("numeric XOR key must be in [0, 255]")
        return bytes((number,))
    text = str(value)
    if text.lower().startswith("0x") and len(text) > 2:
        return bytes.fromhex(text[2:])
    encoded = text.encode("utf-8")
    if not encoded:
        raise ValueError("XOR key cannot be empty")
    return encoded


def crypto_transform(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    operation = str(arguments["operation"]).casefold()
    data = str(arguments["data"])
    raw = data.encode("utf-8")
    if operation == "base64_decode":
        value = base64.b64decode(data, validate=False)
    elif operation == "base64_encode":
        value = base64.b64encode(raw)
    elif operation == "base32_decode":
        value = base64.b32decode(data, casefold=True)
    elif operation == "base32_encode":
        value = base64.b32encode(raw)
    elif operation == "base85_decode":
        value = base64.b85decode(data)
    elif operation == "base85_encode":
        value = base64.b85encode(raw)
    elif operation == "hex_decode":
        value = bytes.fromhex(data)
    elif operation == "hex_encode":
        value = raw.hex().encode("ascii")
    elif operation == "url_decode":
        value = unquote_to_bytes(data)
    elif operation == "url_encode":
        value = quote(data, safe="").encode("ascii")
    elif operation == "rot13":
        value = re.sub(
            r"[A-Za-z]",
            lambda match: chr(
                (ord(match.group(0)) - (ord("A") if match.group(0).isupper() else ord("a")) + 13) % 26
                + (ord("A") if match.group(0).isupper() else ord("a"))
            ),
            data,
        ).encode("utf-8")
    elif operation in {"caesar_encode", "caesar_decode"}:
        shift = int(arguments.get("shift", 3)) % 26
        if operation == "caesar_decode":
            shift = -shift
        value = re.sub(
            r"[A-Za-z]",
            lambda match: chr(
                (ord(match.group(0)) - (ord("A") if match.group(0).isupper() else ord("a")) + shift) % 26
                + (ord("A") if match.group(0).isupper() else ord("a"))
            ),
            data,
        ).encode("utf-8")
    elif operation == "xor":
        key = _xor_key(arguments.get("key", 1))
        value = bytes(byte ^ key[index % len(key)] for index, byte in enumerate(raw))
    elif operation in {"md5", "sha1", "sha256", "sha512"}:
        value = hashlib.new(operation, raw).hexdigest().encode("ascii")
    elif operation == "gzip_decompress":
        value = gzip.decompress(raw)
    elif operation == "zlib_decompress":
        value = zlib.decompress(raw)
    else:
        raise ValueError(f"unsupported crypto operation: {operation}")
    return {
        "kind": "crypto_result",
        "status": "ok",
        "summary": f"crypto operation {operation}",
        "payload": {
            "operation": operation,
            "body": value,
            "size": len(value),
            "sha256": hashlib.sha256(value).hexdigest(),
        },
    }


def _is_probable_prime(value: int) -> bool:
    if value < 2:
        return False
    for prime in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if value == prime:
            return True
        if value % prime == 0:
            return False
    odd = value - 1
    shifts = 0
    while odd % 2 == 0:
        shifts += 1
        odd //= 2
    for base in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if base % value == 0:
            continue
        current = pow(base, odd, value)
        if current in {1, value - 1}:
            continue
        for _ in range(shifts - 1):
            current = pow(current, 2, value)
            if current == value - 1:
                break
        else:
            return False
    return True


def _factor_number(number: int) -> list[int]:
    if number < 2:
        return [] if number == 0 else [number]
    factors: list[int] = []
    for prime in (2, 3, 5):
        while number % prime == 0:
            factors.append(prime)
            number //= prime
    divisor = 7
    steps = 0
    while divisor * divisor <= number and steps < 2_000_000:
        while number % divisor == 0:
            factors.append(divisor)
            number //= divisor
        divisor += 2
        steps += 1
    if number > 1:
        factors.append(number)
    return sorted(factors)


def crypto_number_theory(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    operation = str(arguments["operation"]).casefold()
    values = [int(item) for item in arguments.get("values") or ()]
    if operation == "factor" and len(values) == 1:
        result: Any = _factor_number(values[0])
        summary = f"factorization produced {len(result)} factors"
    elif operation == "gcd" and values:
        result = math.gcd(*values)
        summary = f"gcd={result}"
    elif operation == "lcm" and values:
        result = math.lcm(*values)
        summary = f"lcm={result}"
    elif operation == "modinv" and len(values) == 2:
        result = pow(values[0], -1, values[1])
        summary = "modular inverse computed"
    elif operation == "modexp" and len(values) == 3:
        result = pow(values[0], values[1], values[2])
        summary = "modular exponentiation computed"
    elif operation == "is_prime" and len(values) == 1:
        result = _is_probable_prime(values[0])
        summary = f"probable prime={str(result).lower()}"
    else:
        raise ValueError(f"invalid number theory operation or arguments: {operation}")
    return {
        "kind": "number_theory_result",
        "status": "ok",
        "summary": summary,
        "payload": {"operation": operation, "values": values, "result": result},
    }


def _file_identity(data: bytes) -> tuple[str, str]:
    signatures = (
        (b"\x7fELF", "elf", "application/x-elf"),
        (b"MZ", "pe", "application/vnd.microsoft.portable-executable"),
        (b"\xfe\xed\xfa\xce", "mach-o", "application/x-mach-binary"),
        (b"\xcf\xfa\xed\xfe", "mach-o", "application/x-mach-binary"),
        (b"\xca\xfe\xba\xbe", "java-class", "application/java-vm"),
        (b"\x00asm", "wasm", "application/wasm"),
        (b"\x89PNG\r\n\x1a\n", "png", "image/png"),
        (b"\xff\xd8\xff", "jpeg", "image/jpeg"),
        (b"GIF87a", "gif", "image/gif"),
        (b"GIF89a", "gif", "image/gif"),
        (b"%PDF-", "pdf", "application/pdf"),
        (b"PK\x03\x04", "zip", "application/zip"),
        (b"\x1f\x8b", "gzip", "application/gzip"),
        (b"7z\xbc\xaf\x27\x1c", "7z", "application/x-7z-compressed"),
        (b"Rar!\x1a\x07", "rar", "application/vnd.rar"),
        (b"SQLite format 3\x00", "sqlite", "application/vnd.sqlite3"),
    )
    for signature, name, media_type in signatures:
        if data.startswith(signature):
            return name, media_type
    return "unknown", "application/octet-stream"


def _elf_details(data: bytes) -> dict[str, Any]:
    if len(data) < 24 or not data.startswith(b"\x7fELF"):
        return {}
    byte_order = "little" if data[5] == 1 else "big"
    elf_class = {1: "32-bit", 2: "64-bit"}.get(data[4], "unknown")
    header_type = int.from_bytes(data[16:18], byte_order)
    machine = int.from_bytes(data[18:20], byte_order)
    entry_size = 8 if data[4] == 2 else 4
    entry = int.from_bytes(data[24 : 24 + entry_size], byte_order) if len(data) >= 24 + entry_size else 0
    return {
        "class": elf_class,
        "endianness": byte_order,
        "type": {1: "relocatable", 2: "executable", 3: "shared-object", 4: "core"}.get(header_type, str(header_type)),
        "machine": {3: "x86", 8: "mips", 20: "powerpc", 40: "arm", 62: "x86-64", 183: "aarch64", 243: "riscv"}.get(machine, str(machine)),
        "entry": hex(entry),
    }


def _printable_strings(data: bytes, *, minimum: int, limit: int, encoding: str) -> list[str]:
    values: list[str] = []
    if encoding in {"ascii", "both"}:
        values.extend(match.group(0).decode("ascii", "replace") for match in _PRINTABLE_ASCII.finditer(data) if len(match.group(0)) >= minimum)
    if encoding in {"utf16le", "both"}:
        values.extend(match.group(0).decode("utf-16le", "replace") for match in _PRINTABLE_UTF16.finditer(data) if len(match.group(0)) // 2 >= minimum)
    return list(dict.fromkeys(values))[: max(0, limit)]


def binary_inspect(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    data = _read_bytes(arguments)
    kind, media_type = _file_identity(data)
    return {
        "kind": "binary_summary",
        "status": "ok",
        "summary": f"binary format {kind}",
        "payload": {
            "format": kind,
            "media_type": media_type,
            "size": len(data),
            "entropy": _entropy(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(),
            "elf": _elf_details(data),
            "strings": _printable_strings(data, minimum=4, limit=64, encoding="both"),
        },
    }


def binary_strings(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    data = _read_bytes(arguments)
    values = _printable_strings(data, minimum=max(1, int(arguments.get("min_length", 4))), limit=min(1000, max(1, int(arguments.get("limit", 200)))), encoding=str(arguments.get("encoding", "both")))
    return {"kind": "binary_strings", "status": "ok", "summary": f"extracted {len(values)} printable strings", "payload": {"strings": values, "count": len(values)}}


def forensics_inspect(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    data = _read_bytes(arguments)
    kind, media_type = _file_identity(data)
    embedded = []
    for signature, name in ((b"\x89PNG\r\n\x1a\n", "png"), (b"%PDF-", "pdf"), (b"PK\x03\x04", "zip"), (b"\x7fELF", "elf"), (b"GIF89a", "gif"), (b"\xff\xd8\xff", "jpeg")):
        offset = data.find(signature, 1)
        if offset >= 0:
            embedded.append({"kind": name, "offset": offset})
    payload: dict[str, Any] = {"media_type": kind, "mime_type": media_type, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data), "entropy": _entropy(data), "embedded_signatures": embedded[:64]}
    path = str(arguments.get("path") or "")
    if path:
        stat = Path(path).stat()
        payload["mtime_ns"] = stat.st_mtime_ns
        payload["mode"] = oct(stat.st_mode)
    return {"kind": "forensics_summary", "status": "ok", "summary": f"artifact identified as {kind}", "payload": payload}


def archive_list(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    data = _read_bytes(arguments)
    entries: list[dict[str, Any]] = []
    if zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist()[:500]:
                entries.append({"name": info.filename, "size": info.file_size, "compressed_size": info.compress_size, "crc32": f"{info.CRC:08x}", "directory": info.is_dir()})
    else:
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                for info in archive.getmembers()[:500]:
                    entries.append({"name": info.name, "size": info.size, "type": "file" if info.isfile() else "other", "mtime": info.mtime})
        except tarfile.TarError as exc:
            raise CapabilityArgumentError(
                "input is neither a readable ZIP nor TAR archive"
            ) from exc
    return {"kind": "archive_listing", "status": "ok", "summary": f"listed {len(entries)} archive entries", "payload": {"entries": entries, "count": len(entries), "truncated": len(entries) >= 500}}


def ctf_flag_scan(arguments: Mapping[str, Any], task: Any, provider: CapabilityProviderKind):
    del task, provider
    data = _read_bytes(arguments)
    custom = str(arguments.get("pattern") or "").strip()
    patterns = list(_FLAG_PATTERNS)
    if custom:
        patterns.insert(0, re.compile(custom.encode("utf-8")))
    limit = min(100, max(1, int(arguments.get("limit", 32))))
    candidates: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for pattern in patterns:
        for match in pattern.finditer(data):
            value = match.group(1) if match.lastindex else match.group(0)
            if value in seen:
                continue
            seen.add(value)
            candidates.append({"value": value.decode("utf-8", "replace"), "offset": match.start(), "pattern": pattern.pattern.decode("utf-8", "replace")})
            if len(candidates) >= limit:
                break
        if len(candidates) >= limit:
            break
    return {"kind": "flag_candidates", "status": "ok", "summary": f"flag scan found {len(candidates)} candidates; external validation is still required", "payload": {"candidates": candidates, "count": len(candidates)}}


__all__ = ["archive_list", "binary_inspect", "binary_strings", "crypto_number_theory", "crypto_transform", "ctf_flag_scan", "forensics_inspect"]
