from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import re
import signal
import string
import subprocess
import sys
import tempfile
from pathlib import Path
from collections import Counter
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityPackDefinition,
    CapabilityProviderKind,
)

from agent.kernel.arguments import CapabilityArgumentError
from agent.kernel.errors import ToolTimeoutError
from agent.kernel.execution_limits import remaining_timeout_seconds
from agent.tools.capability_pack_support import bounded_int, bounded_text, descriptor
from agent.tools.capability_packs import CapabilityPack


TEXT_INPUT_LIMIT = 64_000
XOR_INPUT_LIMIT = 262_144
SMTLIB_INPUT_LIMIT = 65_536
Z3_VARIABLE_LIMIT = 256
SAGE_POLYNOMIAL_TERM_LIMIT = 64
SAGE_INTEGER_BITS_LIMIT = 256
SAGE_COEFFICIENT_BITS_LIMIT = 2048
ENGLISH_FREQUENCIES = {
    "a": 0.08167,
    "b": 0.01492,
    "c": 0.02782,
    "d": 0.04253,
    "e": 0.12702,
    "f": 0.02228,
    "g": 0.02015,
    "h": 0.06094,
    "i": 0.06966,
    "j": 0.00153,
    "k": 0.00772,
    "l": 0.04025,
    "m": 0.02406,
    "n": 0.06749,
    "o": 0.07507,
    "p": 0.01929,
    "q": 0.00095,
    "r": 0.05987,
    "s": 0.06327,
    "t": 0.09056,
    "u": 0.02758,
    "v": 0.00978,
    "w": 0.02360,
    "x": 0.00150,
    "y": 0.01974,
    "z": 0.00074,
}
_ASCII_LOWER = tuple(
    (index, ENGLISH_FREQUENCIES[chr(97 + index)])
    for index in range(26)
)
_PRINTABLE_BYTES = (9, 10, 13, *range(32, 127))
_CAESAR_TABLES = tuple(
    str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        "".join(chr((index + shift) % 26 + 97) for index in range(26))
        + "".join(chr((index + shift) % 26 + 65) for index in range(26)),
    )
    for shift in range(26)
)

_SOLVER_WORKER = r"""
import json
import sys
from pathlib import Path

repo_root = Path(sys.argv[1]).resolve()
for candidate in (repo_root / "packages" / "contracts", repo_root):
    text = str(candidate)
    if text not in sys.path:
        sys.path.insert(0, text)
result_path = Path(sys.argv[2])
try:
    request = json.loads(sys.stdin.read() or "{}")
    from agent.tools import crypto_analysis_pack as solver
    kind = str(request.get("kind") or "")
    if kind == "z3":
        import z3
        result = solver._solve_with_z3(
            z3,
            smtlib=str(request.get("smtlib") or ""),
            timeout_ms=int(request.get("timeout_ms") or 2000),
        )
    elif kind == "sage":
        import sage.all as sage_all
        result = solver._factor_with_sage(
            sage_all,
            integer_value=request.get("n"),
            polynomial=request.get("polynomial"),
            modulus=request.get("modulus"),
        )
    else:
        raise ValueError("unsupported solver kind")
    payload = {"ok": True, "result": dict(result)}
except BaseException as exc:
    payload = {
        "ok": False,
        "error_type": type(exc).__name__,
        "message": str(exc)[:4000],
    }
result_path.write_text(
    json.dumps(payload, ensure_ascii=False, default=str),
    encoding="utf-8",
)
"""


def _terminate_solver_process(process: subprocess.Popen[Any]) -> None:
    if os.name != "nt":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def _run_bounded_python(
    worker_code: str,
    request: Mapping[str, Any],
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Run one fixed Python worker in a killable subprocess."""

    budget = float(timeout_seconds)
    if budget <= 0:
        raise ToolTimeoutError("solver execution budget is exhausted")
    repo_root = Path(__file__).resolve().parents[2]
    descriptor, result_path = tempfile.mkstemp(
        prefix="netsec-solver-",
        suffix=".json",
    )
    os.close(descriptor)
    process: subprocess.Popen[Any] | None = None
    try:
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                worker_code,
                str(repo_root),
                result_path,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=str(repo_root),
            start_new_session=os.name != "nt",
        )
        try:
            _stdout, stderr = process.communicate(
                input=json.dumps(dict(request)).encode("utf-8"),
                timeout=budget,
            )
        except subprocess.TimeoutExpired as exc:
            _terminate_solver_process(process)
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            raise ToolTimeoutError(
                f"solver worker exceeded hard timeout {budget:.3f}s and was terminated"
            ) from exc
        try:
            payload = json.loads(Path(result_path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            detail = (
                stderr.decode("utf-8", errors="replace").strip()[-1200:]
                if stderr
                else ""
            )
            raise RuntimeError(
                "solver worker produced no valid result"
                + (f": {detail}" if detail else "")
            ) from exc
        if not isinstance(payload, dict):
            raise RuntimeError("solver worker returned a non-object result")
        if payload.get("ok") is not True:
            error_type = str(payload.get("error_type") or "RuntimeError")
            message = str(payload.get("message") or "solver worker failed")
            if error_type in {"ImportError", "ModuleNotFoundError"}:
                raise RuntimeError(message)
            raise RuntimeError(f"solver worker failed: {error_type}: {message}")
        result = payload.get("result")
        if not isinstance(result, dict):
            raise RuntimeError("solver worker returned an invalid result payload")
        return result
    finally:
        if process is not None and process.poll() is None:
            _terminate_solver_process(process)
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        try:
            os.unlink(result_path)
        except FileNotFoundError:
            pass


def _run_isolated_solver(
    request: Mapping[str, Any],
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    return _run_bounded_python(
        _SOLVER_WORKER,
        request,
        timeout_seconds=timeout_seconds,
    )


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(
        1
        for byte in data
        if byte in {9, 10, 13} or 32 <= byte <= 126
    )
    return printable / len(data)


def _english_score(data: bytes) -> float:
    if not data:
        return 0.0
    printable = _printable_ratio(data)
    letters = [chr(byte).lower() for byte in data if 65 <= byte <= 90 or 97 <= byte <= 122]
    spaces = data.count(b" ") + data.count(b"\n")
    if not letters:
        return min(0.25, printable * 0.25)
    counts = Counter(letters)
    total = len(letters)
    chi_square = sum(
        ((counts.get(letter, 0) / total) - expected) ** 2 / expected
        for letter, expected in ENGLISH_FREQUENCIES.items()
    )
    closeness = 1.0 / (1.0 + chi_square / 2.0)
    spacing = min(1.0, spaces / max(1.0, len(data) / 8.0))
    return round(min(1.0, 0.50 * printable + 0.35 * closeness + 0.15 * spacing), 6)


def _english_score_from_counts(
    counts: list[int],
    total: int,
    *,
    xor_key: int = 0,
) -> float:
    if total <= 0:
        return 0.0
    printable = sum(counts[index ^ xor_key] for index in _PRINTABLE_BYTES)
    printable_ratio = printable / total
    lower_counts = [
        counts[(97 + index) ^ xor_key] + counts[(65 + index) ^ xor_key]
        for index in range(26)
    ]
    letters = sum(lower_counts)
    if not letters:
        return min(0.25, printable_ratio * 0.25)
    chi_square = sum(
        ((lower_counts[index] / letters) - expected) ** 2 / expected
        for index, expected in _ASCII_LOWER
    )
    closeness = 1.0 / (1.0 + chi_square / 2.0)
    spaces = counts[32 ^ xor_key] + counts[10 ^ xor_key]
    spacing = min(1.0, spaces / max(1.0, total / 8.0))
    return round(
        min(1.0, 0.50 * printable_ratio + 0.35 * closeness + 0.15 * spacing),
        6,
    )


def _preview(data: bytes, limit: int = 256) -> str:
    text = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in data[:limit])
    return text


def _caesar_transform(text: str, shift: int) -> str:
    return text.translate(_CAESAR_TABLES[shift % 26])


def _atbash(text: str) -> str:
    output: list[str] = []
    for char in text:
        if "a" <= char <= "z":
            output.append(chr(122 - (ord(char) - 97)))
        elif "A" <= char <= "Z":
            output.append(chr(90 - (ord(char) - 65)))
        else:
            output.append(char)
    return "".join(output)


def _best_caesar_shift(text: str) -> tuple[int, float, str]:
    best_shift = 0
    best_score = -1.0
    best_text = text
    for shift in range(26):
        candidate = _caesar_transform(text, shift)
        score = _english_score(candidate.encode("utf-8", errors="ignore"))
        if score > best_score:
            best_shift, best_score, best_text = shift, score, candidate
    return best_shift, best_score, best_text


def _vigenere_key_scores(text: str, length: int) -> tuple[list[int], float, str]:
    columns = ["".join(text[index::length]) for index in range(length)]
    shifts: list[int] = []
    for column in columns:
        best_shift, _score, _candidate = _best_caesar_shift(column)
        shifts.append(best_shift)
    chars = list(text)
    for index, char in enumerate(chars):
        shift = shifts[index % length]
        if "a" <= char <= "z":
            chars[index] = chr((ord(char) - 97 - shift) % 26 + 97)
        elif "A" <= char <= "Z":
            chars[index] = chr((ord(char) - 65 - shift) % 26 + 65)
    plaintext = "".join(chars)
    score = _english_score(plaintext.encode("utf-8", errors="ignore"))
    return shifts, score, plaintext


def _decode_ciphertext(arguments: Mapping[str, Any]) -> bytes:
    raw_hex = arguments.get("ciphertext_hex")
    raw_base64 = arguments.get("ciphertext_base64")
    if bool(raw_hex) == bool(raw_base64):
        raise CapabilityArgumentError(
            "provide exactly one of ciphertext_hex or ciphertext_base64"
        )
    try:
        if raw_hex:
            data = bytes.fromhex(str(raw_hex).strip())
        else:
            data = base64.b64decode(str(raw_base64).strip(), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CapabilityArgumentError("ciphertext encoding is invalid") from exc
    if not data:
        raise CapabilityArgumentError("ciphertext must not be empty")
    if len(data) > XOR_INPUT_LIMIT:
        raise CapabilityArgumentError(
            f"ciphertext exceeds {XOR_INPUT_LIMIT} bytes"
        )
    return data


def identify_hash(value: str) -> Mapping[str, Any]:
    raw = bounded_text(value, 1024)
    if not raw:
        raise CapabilityArgumentError("hash value is required")
    candidates: list[dict[str, Any]] = []
    prefix_checks = (
        ("$2a$", "bcrypt", "bcrypt", 0.99, "bcrypt modular crypt prefix"),
        ("$2b$", "bcrypt", "bcrypt", 0.99, "bcrypt modular crypt prefix"),
        ("$2y$", "bcrypt", "bcrypt", 0.95, "bcrypt-compatible modular crypt prefix"),
        ("$argon2", "argon2", "argon2", 0.99, "Argon2 modular crypt prefix"),
        ("$pbkdf2", "pbkdf2", "pbkdf2", 0.99, "PBKDF2 modular crypt prefix"),
        ("$6$", "sha512crypt", "crypt", 0.99, "SHA-512 crypt prefix"),
        ("$5$", "sha256crypt", "crypt", 0.99, "SHA-256 crypt prefix"),
        ("$1$", "md5crypt", "crypt", 0.99, "MD5 crypt prefix"),
        ("$y$", "yescrypt", "crypt", 0.99, "yescrypt prefix"),
    )
    for prefix, algorithm, family, confidence, reason in prefix_checks:
        if raw.startswith(prefix):
            candidates.append(
                {
                    "algorithm": algorithm,
                    "family": family,
                    "confidence": confidence,
                    "reason": reason,
                }
            )
    is_hex = bool(re.fullmatch(r"[0-9a-fA-F]+", raw)) and len(raw) % 2 == 0
    if is_hex:
        by_length = {
            32: (
                ("md5", "md5", 0.86, "32 hex characters"),
                ("ntlm", "ntlm", 0.55, "32 hex characters; Windows NTLM candidate"),
                ("md4", "md4", 0.45, "32 hex characters"),
            ),
            40: (
                ("sha1", "sha1", 0.86, "40 hex characters"),
                ("ripemd160", "ripemd160", 0.55, "40 hex characters"),
            ),
            56: (("sha224", "sha2", 0.86, "56 hex characters"),),
            64: (("sha256", "sha2", 0.88, "64 hex characters"),),
            96: (("sha384", "sha2", 0.88, "96 hex characters"),),
            128: (
                ("sha512", "sha2", 0.80, "128 hex characters"),
                ("blake2b-512", "blake2", 0.60, "128 hex characters"),
                ("whirlpool", "whirlpool", 0.50, "128 hex characters"),
            ),
        }
        for algorithm, family, confidence, reason in by_length.get(len(raw), ()):
            candidates.append(
                {
                    "algorithm": algorithm,
                    "family": family,
                    "confidence": confidence,
                    "reason": reason,
                }
            )
    if not candidates:
        candidates.append(
            {
                "algorithm": "unknown",
                "family": "unknown",
                "confidence": 0.0,
                "reason": "value shape does not match a recognised hash format",
            }
        )
    return {
        "kind": "crypto_hash_analysis",
        "status": "ok" if candidates[0]["algorithm"] != "unknown" else "unknown",
        "summary": (
            f"identified {len([item for item in candidates if item['algorithm'] != 'unknown'])} hash candidate(s)"
        ),
        "payload": {
            "length": len(raw),
            "character_class": "hex" if is_hex else "modular_crypt" if raw.startswith("$") else "other",
            "candidates": candidates[:16],
            "truncated": False,
        },
    }


def analyze_classical(text: str) -> Mapping[str, Any]:
    raw = str(text or "")
    if not raw.strip():
        raise CapabilityArgumentError("classical ciphertext is required")
    if len(raw) > TEXT_INPUT_LIMIT:
        raise CapabilityArgumentError(
            f"classical ciphertext exceeds {TEXT_INPUT_LIMIT} characters"
        )
    candidates: list[dict[str, Any]] = []
    atbash_text = _atbash(raw)
    candidates.append(
        {
            "method": "atbash",
            "key": "atbash",
            "score": _english_score(atbash_text.encode("utf-8", errors="ignore")),
            "plaintext_preview": _preview(atbash_text.encode("utf-8", errors="ignore")),
        }
    )
    for shift in range(26):
        plaintext = _caesar_transform(raw, -shift)
        candidates.append(
            {
                "method": "caesar",
                "key": str(shift),
                "score": _english_score(plaintext.encode("utf-8", errors="ignore")),
                "plaintext_preview": _preview(plaintext.encode("utf-8", errors="ignore")),
            }
        )
    letters = sum(1 for char in raw if char.isalpha())
    if letters >= 40:
        for length in range(1, min(9, max(2, letters // 16))):
            shifts, score, plaintext = _vigenere_key_scores(raw, length)
            key = "".join(chr(shift + 97) for shift in shifts)
            candidates.append(
                {
                    "method": "vigenere",
                    "key": key,
                    "score": score,
                    "plaintext_preview": _preview(plaintext.encode("utf-8", errors="ignore")),
                }
            )
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    for candidate in candidates:
        key = (candidate["method"], candidate["key"])
        if key not in deduped or candidate["score"] > deduped[key]["score"]:
            deduped[key] = candidate
    ranked = sorted(
        deduped.values(),
        key=lambda item: (-item["score"], item["method"], item["key"]),
    )[:12]
    return {
        "kind": "crypto_classical_analysis",
        "status": "ok",
        "summary": f"ranked {len(ranked)} classical cipher candidate(s)",
        "payload": {
            "input_length": len(raw),
            "candidates": ranked,
            "truncated": len(candidates) > len(ranked),
        },
    }


def analyze_xor(arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    ciphertext = _decode_ciphertext(arguments)
    max_key_length = bounded_int(
        arguments,
        "max_key_length",
        default=16,
        minimum=1,
        maximum=32,
    )
    counts = [0] * 256
    for byte in ciphertext:
        counts[byte] += 1
    candidates: list[tuple[float, bytes]] = []

    for byte in range(256):
        score = _english_score_from_counts(counts, len(ciphertext), xor_key=byte)
        candidates.append((score, bytes([byte])))

    for length in range(2, max_key_length + 1):
        column_histograms = [[0] * 256 for _ in range(length)]
        for index, byte in enumerate(ciphertext):
            column_histograms[index % length][byte] += 1
        key_bytes: list[int] = []
        for offset in range(length):
            histogram = column_histograms[offset]
            column_total = sum(histogram)
            best_byte = 0
            best_score = -1.0
            for byte in range(256):
                score = _english_score_from_counts(
                    histogram,
                    column_total,
                    xor_key=byte,
                )
                if score > best_score:
                    best_byte, best_score = byte, score
            key_bytes.append(best_byte)
        key = bytes(key_bytes)
        merged = [0] * 256
        for offset, histogram in enumerate(column_histograms):
            key_byte = key_bytes[offset]
            for plaintext_byte in range(256):
                merged[plaintext_byte] += histogram[plaintext_byte ^ key_byte]
        candidates.append(
            (_english_score_from_counts(merged, len(ciphertext)), key)
        )

    ranked_pairs = sorted(
        candidates,
        key=lambda item: (-item[0], len(item[1]), item[1].hex()),
    )[:12]
    ranked: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for score, key in ranked_pairs:
        if key in seen:
            continue
        seen.add(key)
        plaintext = bytes(
            byte ^ key[index % len(key)]
            for index, byte in enumerate(ciphertext)
        )
        ranked.append(
            {
                "key_hex": key.hex(),
                "key_ascii": (
                    key.decode("ascii")
                    if all(32 <= byte <= 126 for byte in key)
                    else ""
                ),
                "key_length": len(key),
                "score": score,
                "plaintext_preview": _preview(plaintext),
                "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
            }
        )
    best = ranked[0] if ranked else None
    return {
        "kind": "crypto_xor_analysis",
        "status": "ok" if best and best["score"] > 0.35 else "unknown",
        "summary": (
            f"ranked {len(ranked)} XOR key candidate(s)"
            + (f"; best key length {best['key_length']}" if best else "")
        ),
        "payload": {
            "ciphertext_bytes": len(ciphertext),
            "max_key_length": max_key_length,
            "candidates": ranked,
            "truncated": len(candidates) > len(ranked),
        },
    }


def _solve_with_z3(
    z3_module: Any,
    *,
    smtlib: str,
    timeout_ms: int,
) -> Mapping[str, Any]:
    assertions = z3_module.parse_smt2_string(smtlib)
    solver = z3_module.Solver()
    solver.set(timeout=timeout_ms)
    solver.add(assertions)
    result = solver.check()
    if result == z3_module.sat():
        model = solver.model()
        assignments: dict[str, str] = {}
        declarations = sorted(model.decls(), key=lambda item: str(item.name()))
        truncated = len(declarations) > Z3_VARIABLE_LIMIT
        for declaration in declarations[:Z3_VARIABLE_LIMIT]:
            expression = declaration() if callable(declaration) else declaration
            value = model.eval(expression, model_completion=True)
            assignments[str(declaration.name())] = bounded_text(value, 512)
        return {
            "result": "sat",
            "status": "ok",
            "model": assignments,
            "model_variable_count": len(declarations),
            "reason": "",
            "truncated": truncated,
        }
    if result == z3_module.unsat():
        return {
            "result": "unsat",
            "status": "ok",
            "model": {},
            "model_variable_count": 0,
            "reason": "",
            "truncated": False,
        }
    reason = ""
    if callable(getattr(solver, "reason_unknown", None)):
        reason = bounded_text(solver.reason_unknown(), 512)
    return {
        "result": "unknown",
        "status": "unknown",
        "model": {},
        "model_variable_count": 0,
        "reason": reason or "solver returned unknown",
        "truncated": False,
    }


def _factor_with_sage(
    sage_module: Any,
    *,
    integer_value: int | None,
    polynomial: list[int] | None,
    modulus: int | None,
) -> Mapping[str, Any]:
    if integer_value is not None:
        value = sage_module.Integer(integer_value)
        factorization = sage_module.factor(value)
        rows = [
            {"factor": str(factor), "multiplicity": int(multiplicity)}
            for factor, multiplicity in factorization
        ]
        verified = math.prod(
            int(row["factor"]) ** int(row["multiplicity"]) for row in rows
        ) == integer_value
        return {
            "operation": "integer_factorization",
            "factors": rows,
            "verified": verified,
            "modulus": None,
            "truncated": len(rows) > 512,
        }
    assert polynomial is not None
    base = sage_module.GF(modulus) if modulus is not None else sage_module.ZZ
    ring = sage_module.PolynomialRing(base, "x")
    x_value = ring.gen()
    polynomial_value = ring(
        sum(
            ring(coefficient) * (x_value**index)
            for index, coefficient in enumerate(polynomial)
        )
    )
    factorization = polynomial_value.factor()
    rows = [
        {"factor": str(factor), "multiplicity": int(multiplicity)}
        for factor, multiplicity in factorization
    ]
    unit = factorization.unit() if callable(getattr(factorization, "unit", None)) else 1
    product = unit
    for factor, multiplicity in factorization:
        product *= factor ** int(multiplicity)
    verified = bool(product == polynomial_value)
    return {
        "operation": "polynomial_factorization",
        "factors": rows,
        "verified": bool(verified),
        "modulus": modulus,
        "truncated": len(rows) > 512,
    }


def build_crypto_analysis_packs() -> tuple[CapabilityPack, ...]:
    def hash_identify(arguments, task, provider):
        del task, provider
        return identify_hash(arguments["value"])

    def classical_analyze(arguments, task, provider):
        del task, provider
        return analyze_classical(arguments["text"])

    def xor_analyze(arguments, task, provider):
        del task, provider
        return analyze_xor(arguments)

    def z3_solve(arguments, task, provider):
        del task, provider
        smtlib = str(arguments.get("smtlib") or "")
        if not smtlib.strip():
            raise CapabilityArgumentError("smtlib is required")
        if len(smtlib) > SMTLIB_INPUT_LIMIT:
            raise CapabilityArgumentError(
                f"smtlib exceeds {SMTLIB_INPUT_LIMIT} characters"
            )
        timeout_ms = bounded_int(
            arguments,
            "timeout_ms",
            default=2000,
            minimum=100,
            maximum=10_000,
        )
        hard_timeout_seconds = min(
            timeout_ms / 1000.0 + 1.0,
            remaining_timeout_seconds(),
        )
        solved = dict(
            _run_isolated_solver(
                {
                    "kind": "z3",
                    "smtlib": smtlib,
                    "timeout_ms": timeout_ms,
                },
                timeout_seconds=hard_timeout_seconds,
            )
        )
        solved["timeout_ms"] = timeout_ms
        solved["hard_timeout_seconds"] = round(hard_timeout_seconds, 3)
        return {
            "kind": "crypto_z3_result",
            "status": solved.pop("status"),
            "summary": f"Z3 result: {solved['result']}",
            "payload": solved,
        }

    def sage_factor(arguments, task, provider):
        del task, provider
        raw_n = arguments.get("n")
        raw_poly = arguments.get("polynomial")
        raw_modulus = arguments.get("modulus")
        if (raw_n is None) == (raw_poly is None):
            raise CapabilityArgumentError(
                "provide exactly one of n or polynomial"
            )
        integer_value: int | None = None
        polynomial: list[int] | None = None
        modulus: int | None = None
        if raw_n is not None:
            if isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n <= 1:
                raise CapabilityArgumentError("n must be an integer greater than one")
            if raw_n.bit_length() > SAGE_INTEGER_BITS_LIMIT:
                raise CapabilityArgumentError(
                    f"n exceeds the {SAGE_INTEGER_BITS_LIMIT}-bit input limit"
                )
            integer_value = raw_n
        else:
            if not isinstance(raw_poly, list) or not raw_poly:
                raise CapabilityArgumentError("polynomial must be a non-empty integer list")
            if len(raw_poly) > SAGE_POLYNOMIAL_TERM_LIMIT:
                raise CapabilityArgumentError("polynomial term count exceeds the bounded limit")
            polynomial = []
            for coefficient in raw_poly:
                if isinstance(coefficient, bool) or not isinstance(coefficient, int):
                    raise CapabilityArgumentError("polynomial coefficients must be integers")
                if coefficient.bit_length() > SAGE_COEFFICIENT_BITS_LIMIT:
                    raise CapabilityArgumentError("polynomial coefficient exceeds the bounded bit limit")
                polynomial.append(coefficient)
            if raw_modulus is not None:
                if (
                    isinstance(raw_modulus, bool)
                    or not isinstance(raw_modulus, int)
                    or raw_modulus <= 1
                    or raw_modulus.bit_length() > 64
                ):
                    raise CapabilityArgumentError(
                        "modulus must be an integer between 2 and 2^64-1"
                    )
                modulus = raw_modulus
        timeout_seconds = bounded_int(
            arguments,
            "timeout_seconds",
            default=30,
            minimum=1,
            maximum=120,
        )
        hard_timeout_seconds = min(
            float(timeout_seconds) + 1.0,
            remaining_timeout_seconds(),
        )
        result = dict(
            _run_isolated_solver(
                {
                    "kind": "sage",
                    "n": integer_value,
                    "polynomial": polynomial,
                    "modulus": modulus,
                },
                timeout_seconds=hard_timeout_seconds,
            )
        )
        result["timeout_seconds"] = timeout_seconds
        result["hard_timeout_seconds"] = round(hard_timeout_seconds, 3)
        result["truncated"] = bool(result.get("truncated")) or len(result["factors"]) > 512
        result["factors"] = result["factors"][:512]
        return {
            "kind": "crypto_sage_factorization",
            "status": "ok",
            "summary": (
                f"Sage {result['operation']} completed with "
                f"{len(result['factors'])} factor(s)"
            ),
            "payload": result,
        }

    return (
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="crypto-analysis",
                domains=("cryptography", "crypto", "analysis", "hash"),
                description=(
                    "Deterministic hash identification, classical cipher ranking and "
                    "bounded repeating-key XOR analysis."
                ),
                capabilities=(
                    descriptor(
                        "crypto.hash.identify",
                        ("cryptography", "crypto", "hash"),
                        "Identify plausible hash algorithms from a bounded hash value without echoing the input.",
                        scope_type="none",
                        input_schema={"value": {"type": "string", "required": True}},
                    ),
                    descriptor(
                        "crypto.classical.analyze",
                        ("cryptography", "crypto", "classical"),
                        "Rank bounded Atbash, Caesar and Vigenere plaintext candidates using English-frequency scoring.",
                        scope_type="none",
                        input_schema={"text": {"type": "string", "required": True}},
                    ),
                    descriptor(
                        "crypto.xor.analyze",
                        ("cryptography", "crypto", "xor"),
                        "Recover plausible 1-byte and short repeating-key XOR candidates from bounded hex or base64 ciphertext.",
                        scope_type="none",
                        input_schema={
                            "ciphertext_hex": {"type": "string", "required": False},
                            "ciphertext_base64": {"type": "string", "required": False},
                            "max_key_length": {
                                "type": "integer",
                                "required": False,
                                "minimum": 1,
                                "maximum": 32,
                            },
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "crypto.hash.identify": {
                    CapabilityProviderKind.PYTHON_RUNTIME: hash_identify,
                },
                "crypto.classical.analyze": {
                    CapabilityProviderKind.PYTHON_RUNTIME: classical_analyze,
                },
                "crypto.xor.analyze": {
                    CapabilityProviderKind.PYTHON_RUNTIME: xor_analyze,
                },
            },
        ),
        CapabilityPack(
            CapabilityPackDefinition(
                pack_id="crypto-solvers",
                domains=("cryptography", "crypto", "solver", "z3", "sage"),
                description=(
                    "Optional Z3 SMT and SageMath factorization providers with honest "
                    "dependency preflight."
                ),
                capabilities=(
                    descriptor(
                        "crypto.z3.solve",
                        ("cryptography", "crypto", "solver", "z3"),
                        "Solve bounded SMT-LIB2 constraints with Z3 and return a compact model when satisfiable.",
                        scope_type="none",
                        metadata={"python_modules": ("z3",)},
                        input_schema={
                            "smtlib": {"type": "string", "required": True},
                            "timeout_ms": {
                                "type": "integer",
                                "required": False,
                                "minimum": 100,
                                "maximum": 10000,
                            },
                        },
                    ),
                    descriptor(
                        "crypto.sage.factor",
                        ("cryptography", "crypto", "solver", "sage"),
                        "Factor a bounded integer (up to 256 bits) or integer polynomial over ZZ or a finite field using SageMath.",
                        scope_type="none",
                        metadata={"python_modules": ("sage",)},
                        input_schema={
                            "n": {"type": "integer", "required": False},
                            "polynomial": {"type": "array", "required": False},
                            "modulus": {"type": "integer", "required": False},
                            "timeout_seconds": {
                                "type": "integer",
                                "required": False,
                                "minimum": 1,
                                "maximum": 120,
                            },
                        },
                    ),
                ),
            ),
            {},
            capability_handlers={
                "crypto.z3.solve": {
                    CapabilityProviderKind.PYTHON_RUNTIME: z3_solve,
                },
                "crypto.sage.factor": {
                    CapabilityProviderKind.PYTHON_RUNTIME: sage_factor,
                },
            },
        ),
    )


__all__ = [
    "analyze_classical",
    "analyze_xor",
    "build_crypto_analysis_packs",
    "identify_hash",
]
