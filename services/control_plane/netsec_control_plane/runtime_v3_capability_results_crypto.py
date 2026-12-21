"""Crypto and number-theory capability-result normalization."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from netsec_runtime_v3_contracts import (
    CapabilityAsset,
    CapabilityCoverage,
    CapabilitySignal,
    Observation,
    bounded_strings as _strings,
    bounded_text as _text,
    capability_coverage as _coverage,
    capability_signal as _signal,
    integer_or_default as _integer,
    mapping_rows as _mapping_list,
)


def _normalize_crypto(
    kind: str,
    payload: Mapping[str, Any],
    observation: Observation,
) -> tuple[list[CapabilityAsset], list[CapabilityCoverage], list[CapabilitySignal]]:
    assets: list[CapabilityAsset] = []
    coverage: list[CapabilityCoverage] = []
    signals: list[CapabilitySignal] = []
    if kind in {
        "crypto_hash_analysis",
        "crypto_classical_analysis",
        "crypto_xor_analysis",
    }:
        candidates = _mapping_list(payload.get("candidates"), limit=64)
        if kind == "crypto_hash_analysis":
            algorithms = [
                _text(item.get("algorithm"), 80)
                for item in candidates
                if _text(item.get("algorithm"), 80)
            ]
            details = {
                "candidate_count": len(candidates),
                "algorithms": algorithms[:16],
                "character_class": _text(payload.get("character_class"), 32),
            }
            signal_type = "crypto_hash_candidates"
        elif kind == "crypto_classical_analysis":
            details = {
                "input_length": _integer(payload.get("input_length"), 0),
                "candidate_count": len(candidates),
                "top_method": _text(
                    candidates[0].get("method") if candidates else "",
                    64,
                ),
                "top_score": candidates[0].get("score") if candidates else None,
                "truncated": bool(payload.get("truncated")),
            }
            signal_type = "crypto_classical_candidates"
        else:
            details = {
                "ciphertext_bytes": _integer(payload.get("ciphertext_bytes"), 0),
                "max_key_length": _integer(payload.get("max_key_length"), 0),
                "candidate_count": len(candidates),
                "top_key_length": candidates[0].get("key_length") if candidates else None,
                "top_score": candidates[0].get("score") if candidates else None,
                "truncated": bool(payload.get("truncated")),
            }
            signal_type = "crypto_xor_candidates"
        signals.append(_signal(signal_type, summary=observation.summary, details=details))
        coverage.append(
            _coverage(
                "crypto",
                observation.target or observation.source_capability or kind,
                "observed",
                summary=observation.summary,
                details={"result_kind": kind, **details},
            )
        )
        return assets, coverage, signals

    if kind == "crypto_z3_result":
        details = {
            "result": _text(payload.get("result"), 32),
            "model_variable_count": _integer(payload.get("model_variable_count"), 0),
            "timeout_ms": _integer(payload.get("timeout_ms"), 0),
            "reason": _text(payload.get("reason"), 512),
            "truncated": bool(payload.get("truncated")),
        }
        signals.append(
            _signal("crypto_smt_result", summary=observation.summary, details=details)
        )
        coverage.append(
            _coverage(
                "crypto_smt",
                observation.target or "smtlib_constraint",
                "observed" if details["result"] in {"sat", "unsat"} else "unknown",
                summary=observation.summary,
                details={"result": details["result"], "timeout_ms": details["timeout_ms"]},
            )
        )
        return assets, coverage, signals

    if kind == "crypto_sage_factorization":
        details = {
            "operation": _text(payload.get("operation"), 64),
            "factor_count": len(_mapping_list(payload.get("factors"), limit=512)),
            "verified": _optional_bool(payload.get("verified")),
            "modulus": payload.get("modulus"),
            "truncated": bool(payload.get("truncated")),
        }
        signals.append(
            _signal(
                "crypto_sage_factorization",
                summary=observation.summary,
                details=details,
            )
        )
        coverage.append(
            _coverage(
                "crypto_sage",
                observation.target or details["operation"] or "sage_factorization",
                "observed",
                summary=observation.summary,
                details=details,
            )
        )
        return assets, coverage, signals

    if kind == "crypto_rsa_analysis":
        factorization = payload.get("factorization_attempt")
        factorization = (
            factorization if isinstance(factorization, Mapping) else {}
        )
        checks = payload.get("checks")
        checks = checks if isinstance(checks, Mapping) else {}
        public_checks = checks.get("public_exponent")
        public_checks = (
            public_checks if isinstance(public_checks, Mapping) else {}
        )
        factors = _mapping_list(payload.get("factors"), limit=256)
        unresolved = _strings(payload.get("unresolved_factors"), limit=256)
        details = {
            "modulus_bits": _integer(payload.get("modulus_bits"), 0),
            "valid_rsa_candidate": _optional_bool(
                payload.get("valid_rsa_candidate")
            ),
            "two_prime_semiprime": _optional_bool(
                payload.get("two_prime_semiprime")
            ),
            "public_exponent_invertible": _optional_bool(
                payload.get("public_exponent_invertible")
            ),
            "factorization_method": _text(
                factorization.get("method"), 64
            ),
            "factorization_completed": _optional_bool(
                factorization.get("completed")
            ),
            "factor_count": len(factors),
            "unresolved_factor_count": len(unresolved),
            "checks": {
                "modulus_greater_than_one": _optional_bool(
                    checks.get("modulus_greater_than_one")
                ),
                "modulus_odd": _optional_bool(checks.get("modulus_odd")),
                "modulus_probable_prime": _optional_bool(
                    checks.get("modulus_probable_prime")
                ),
                "public_exponent_odd": _optional_bool(
                    public_checks.get("odd")
                ),
                "public_exponent_greater_than_one": _optional_bool(
                    public_checks.get("greater_than_one")
                ),
                "public_exponent_coprime_to_modulus": _optional_bool(
                    public_checks.get("gcd_with_modulus_is_one")
                ),
                "public_exponent_bits": _integer(
                    public_checks.get("bit_length"), 0
                ),
            },
        }
        signals.append(
            _signal(
                "rsa_analysis",
                summary=observation.summary,
                details=details,
            )
        )
        coverage.append(
            _coverage(
                "crypto_rsa",
                observation.target or "rsa_modulus",
                "observed",
                summary=observation.summary,
                details={
                    "modulus_bits": details["modulus_bits"],
                    "factor_count": details["factor_count"],
                    "unresolved_factor_count": details[
                        "unresolved_factor_count"
                    ],
                    "factorization_completed": details[
                        "factorization_completed"
                    ],
                },
            )
        )
        return assets, coverage, signals

    operation = _text(payload.get("operation"), 64)
    raw_values = payload.get("values")
    input_count = (
        len(raw_values) if isinstance(raw_values, (list, tuple)) else 0
    )
    result = payload.get("result")
    details = {
        "operation": operation,
        "input_count": input_count,
    }
    if isinstance(result, bool):
        details["result_kind"] = "boolean"
        details["result"] = result
    elif isinstance(result, list):
        integers = [
            item
            for item in result
            if isinstance(item, int) and not isinstance(item, bool)
        ]
        details["result_kind"] = "integer_list"
        details["result_count"] = len(result)
        details["max_result_bits"] = max(
            (max(0, int(item).bit_length()) for item in integers),
            default=0,
        )
        details["result_sha256"] = hashlib.sha256(
            str(result).encode("utf-8")
        ).hexdigest()
    elif isinstance(result, int) and not isinstance(result, bool):
        details["result_kind"] = "integer"
        details["result_bits"] = max(0, int(result).bit_length())
        details["result_sha256"] = hashlib.sha256(
            str(result).encode("utf-8")
        ).hexdigest()
    else:
        details["result_kind"] = "unknown"
    signals.append(
        _signal(
            "number_theory_result",
            summary=observation.summary,
            details=details,
        )
    )
    coverage.append(
        _coverage(
            "crypto",
            observation.target or f"number_theory:{operation or 'result'}",
            "observed",
            summary=observation.summary,
            details={
                "operation": operation,
                "input_count": input_count,
                "result_kind": details["result_kind"],
            },
        )
    )
    return assets, coverage, signals


def _optional_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None
